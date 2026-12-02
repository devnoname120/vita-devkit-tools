from importlib.util import find_spec
import json
from pathlib import Path
import socket
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch
from xml.etree import ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'devkit'))
from arm_step import next_instruction
from core_libraries import decode_libraries
from dbgp_objects import application_objects, deadlock_cycles, extended_wait_detail, process_record, thread_record
from a9_pipeline import analyze
from dbgp import (ARM_CORE_REGISTERS, ATTACH_STOP_ON_CHILD_PROCESS_LOAD, PROCESS_NOT_FOUND,
                  REPLY, DbgpError, DebugPort, lifecycle_notice)
from deci4p_wire import encode_string
from debug_memory import load_memory, nop_instructions, search_memory
from gdb_bridge import Remote, Target, serve
from gdb_multi import MultiTarget


class GdbBridgeTests(unittest.TestCase):
    def test_data_page_uses_native_read_write_allocation_and_checks_the_reply(self):
        pid, base, size = 0x50025, 0x81040000, 0x100000
        pipe = Mock(timeout=1)
        pipe.receive.return_value = REPLY.pack(1, 0x20, 0x33, 0, 0, 0, 0) + struct.pack('<II', pid, base)
        port = DebugPort(pipe, pid)
        self.assertEqual(port.allocate_data_page(size), base)
        pipe.send.assert_called_once_with(struct.pack('<4B2I', 1, 0x20, 0x32, 0, pid, size))
        with self.assertRaisesRegex(ValueError, 'multiple of 1 MiB'):
            port.allocate_data_page(4096)
        self.assertEqual(pipe.send.call_count, 1)
        pipe.receive.return_value = REPLY.pack(1, 0x20, 0x33, 0, 0, 0, 0) + struct.pack('<II', pid + 1, base)
        with self.assertRaisesRegex(ValueError, 'allocation address or process'):
            port.allocate_data_page(size)

    def test_executable_page_uses_native_read_execute_allocation_and_validates_reply(self):
        pid, base, size = 0x50025, 0x82000000, 0x100000
        pipe = Mock(timeout=1)
        reply = REPLY.pack(1, 0x20, 0x31, 0, 0, 0, 0)
        pipe.receive.return_value = reply + struct.pack('<II', pid, base)
        port = DebugPort(pipe, pid)
        self.assertEqual(port.allocate_executable_page(size), base)
        pipe.send.assert_called_once_with(struct.pack('<4B2I', 1, 0x20, 0x30, 0, pid, size))

        for payload, message in (
            (struct.pack('<I', base), 'allocation response'),
            (struct.pack('<II', pid + 1, base), 'allocation address or process'),
            (struct.pack('<II', pid, 0), 'allocation address or process'),
            (struct.pack('<II', pid, 0xfff80000), 'allocation address or process'),
        ):
            with self.subTest(payload=payload):
                pipe.receive.return_value = reply + payload
                with self.assertRaisesRegex(ValueError, message):
                    port.allocate_executable_page(size)

        pipe.receive.return_value = REPLY.pack(1, 0x20, 0x33, 0, 0, 0, 0) + struct.pack('<II', pid, base)
        with self.assertRaisesRegex(ValueError, 'Unexpected DBGP reply 0x20/0x33'):
            port.allocate_executable_page(size)

    def test_executable_page_leaves_native_refusals_to_the_target(self):
        pid = 0x50025
        pipe = Mock(timeout=1)
        port = DebugPort(pipe, pid)
        for size in (-1, 1 << 32):
            with self.subTest(size=size):
                with self.assertRaisesRegex(ValueError, 'must fit in 32 bits'):
                    port.allocate_executable_page(size)
        pipe.send.assert_not_called()

        for size, result in ((0, 1), (0x1000, 0x20055), (0x100000, 0x20011),
                             (0x100000, 0x20051), (0x100000, 0x20053), (0x100000, 0x20050),
                             (0x100000, 0x20000)):
            with self.subTest(size=size, result=result):
                pipe.send.reset_mock()
                pipe.receive.return_value = REPLY.pack(1, 0x20, 0x31, 0, 0, 0, result)
                with self.assertRaises(DbgpError) as raised:
                    port.allocate_executable_page(size)
                self.assertEqual(raised.exception.result, result)
                pipe.send.assert_called_once_with(struct.pack('<4B2I', 1, 0x20, 0x30, 0, pid, size))

    def test_monitor_allocate_executable_routes_to_the_selected_inferior(self):
        first, selected, base, size = 0x50025, 0x50027, 0x82000000, 0x100000
        pipe = Mock(timeout=1)
        remote = Mock()
        ports = {pid: DebugPort(pipe, pid) for pid in (first, selected)}
        targets = {pid: Target(port, remote) for pid, port in ports.items()}
        session = MultiTarget(targets, remote, 0x2000)
        pipe.receive.return_value = REPLY.pack(1, 0x20, 0x31, 0, 0, 0, 0) + struct.pack('<II', selected, base)
        with patch.object(session, 'collect_notices'):
            self.assertEqual(session.command(f'Hgp{selected:x}.0'.encode()), b'OK')
            command = b'allocate-executable 0x100000'
            self.assertEqual(session.command(b'qRcmd,' + command.hex().encode()), b'OK')
        pipe.send.assert_called_once_with(struct.pack('<4B2I', 1, 0x20, 0x30, 0, selected, size))
        answer, = remote.send.call_args.args
        self.assertEqual(answer[:1], b'O')
        self.assertEqual(json.loads(bytes.fromhex(answer[1:].decode())), dict(pid=selected, size=size, address=base))

    def test_dbgp_ult_records_keep_sdk_fields_and_resolve_the_fiber_index(self):
        def section(kind, count, records):
            return struct.pack('<3I', 12 + len(records), kind, count) + records

        fiber = struct.pack('<2I32si4I', 168, 0x81003120, b'worker', 2, 0x81400000, 4096, 0x81010001, 0)
        fiber_group = section(0x10, 1, bytes(4) + fiber + bytes(108))
        first = struct.pack('<2I32si6I', 68, 0x81003100, b'waiting', 3, 0x81010001, 0x55, 0, 0x89abcdef, 0, 0)
        second = struct.pack('<2I32si6I', 68, 0x81003200, b'-corrupt-', -1, 1, 2, 3, 4, 0, 0xffffffff)
        runtime = struct.pack('<2I32s3I', 52 + len(first + second), 0x81002000, b'pool', 3, 4, 2)
        header = struct.pack('<2I', 2, 0)
        runtime_group = section(0x20, 1, runtime + first + second)
        decoded = application_objects(header + runtime_group + fiber_group)
        self.assertEqual(decoded['sections'], [dict(type=0x20, sdk_type='APP_OBJECT_TYPE_RUNTIME', count=1),
                                                dict(type=0x10, sdk_type='APP_OBJECT_TYPE_FIBER', count=1)])
        row, = decoded['ult_runtimes']
        self.assertEqual((row['worker_threads'], row['capacity']), (3, 4))
        self.assertEqual(row['threads'][0], dict(address=0x81003100, name='waiting', state=3,
                                                entry=0x81010001, entry_arg=0x55, thread_id=0,
                                                exit_code=0x89abcdef, app_object_index=0, fiber_index=0,
                                                fiber_address=0x81003120))
        self.assertIsNone(row['threads'][1]['fiber_address'])
        self.assertNotIn('entry', row['threads'][1])
        invalid = struct.pack('<I', 64) + first[4:]
        with self.assertRaisesRegex(ValueError, 'ULThread record extent'):
            application_objects(header + section(0x20, 1, runtime + invalid + second) + fiber_group)

    def test_worker_context_is_exposed_only_for_running_fibers(self):
        worker = struct.pack('<I11I8Q', 112, *range(11), *range(0x100000001, 0x100000009))
        rows = b''.join(struct.pack('<2I32si4I', 280, 0x81003120 + state * 0x100, b'worker', state,
                                    0x81400000, 4096, 0x81010001, 0) + bytes(108) + worker
                        for state in (1, 2))
        packet = struct.pack('<6I', 1, 0, 16 + len(rows), 0x10, 2, 0) + rows
        running, suspended = application_objects(packet)['fibers']
        self.assertEqual(running['thread_registers'], dict(fpscr=0, r4_r11=list(range(1, 9)),
                                                         sp=9, lr=10,
                                                         d8_d15=list(range(0x100000001, 0x100000009))))
        self.assertNotIn('thread_registers', suspended)

    def test_gdb_signed_fiber_selector_reads_the_suspended_context(self):
        tid = 0x40010001
        registers = dict(r4_r11=list(range(4, 12)), d8_d15=list(range(8, 16)),
                         sp=0x81003000, lr=0x81001001, fpscr=0)
        port = Mock()
        port.threads.side_effect = lambda: {tid: 'native worker'}
        port.application_objects.return_value = dict(fibers=[
            dict(address=0x81002000, name='saved-chain', registers=registers)])
        target = Target(port, None)
        target.thread = tid
        self.assertEqual(target.command(b'qfThreadInfo'), b'm40010001,f0000000')
        self.assertEqual(target.command(b'qThreadExtraInfo,-10000000'), b'Fiber saved-chain'.hex().encode())
        self.assertEqual(target.command(b'T-10000000'), b'OK')
        self.assertEqual(target.command(b'T-10000001'), b'E01')
        self.assertEqual(target.command(b'Hg-10000000'), b'OK')
        self.assertEqual(target.command(b'p0'), b'xxxxxxxx')
        self.assertEqual(target.command(b'p4'), b'04000000')
        self.assertEqual(target.command(b'pf'), b'01100081')
        self.assertEqual(target.command(b'Hg-1'), b'OK')
        self.assertEqual(target.thread, 0xf0000000)
        port.read_registers.assert_not_called()

    def test_memory_search_handles_read_boundaries_wildcards_and_unmapped_pages(self):
        base = 0x81100000
        data = bytearray(0x13000)
        pattern = bytes.fromhex('34120a00cdab')
        for offset in (5, 0xfffe, 0x12002):
            data[offset:offset + len(pattern)] = pattern

        def read(address, size):
            offset = address - base
            if offset < 0x12000 and 0x11000 < offset + size:
                raise DbgpError(7, 0x10, 0x10, 0x20030)
            return bytes(data[offset:offset + size])

        port = SimpleNamespace(read=read, pid=7)
        report = search_memory(port, ['-uw', '-t', hex(base), 'l0x12003', '1234', '_', 'abcd'])
        self.assertEqual(report['stride'], 2)
        self.assertGreaterEqual(report['elapsed_us'], 0)
        self.assertEqual([row['address'] for row in report['matches']], [base + 0xfffe, base + 0x12002])
        self.assertTrue(all(row['data_hex'].startswith(pattern.hex()) for row in report['matches']))
        report = search_memory(port, ['-s1', hex(base), 'l8', '34', '12', '_', '_', 'cd', 'ab'])
        self.assertEqual([row['address'] for row in report['matches']], [base + 5])
        with self.assertRaisesRegex(ValueError, 'exceeds the search unit'):
            search_memory(port, [hex(base), 'l8', '100'])

    def test_monitor_save_memory_handles_paths_and_preserves_file_on_failed_read(self):
        data = bytes(range(256)) * 64
        begin = 0x81100000
        port = SimpleNamespace(pid=7, read=Mock(return_value=data))
        with tempfile.TemporaryDirectory() as temp:
            target = Target(port, Mock())
            path = Path(temp) / 'fixture range.bin'
            self.assertEqual(target.monitor(f'save-mem "{path}" {begin:x}h'), b'OK')
            port.read.assert_called_once_with(begin, 0x4000)
            self.assertEqual(path.read_bytes(), data)
            port.read.side_effect = DbgpError(7, 0x10, 0x10, 0x20030)
            with self.assertRaises(DbgpError):
                target.monitor(f'save-mem --replace "{path}" {begin:#x} l0x4000')
            self.assertEqual(path.read_bytes(), data)

    def test_memory_load_chunks_file_and_reports_confirmed_progress_on_failure(self):
        begin = 0x81100000
        payload = b'a' * 0x10000 + b'bc'
        port = SimpleNamespace(pid=7, write=Mock())
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / 'source bytes.bin'
            source.write_bytes(payload)
            report = load_memory(port, [str(source), hex(begin), 'l0x20000'])
            self.assertEqual(report['bytes'], len(payload))
            self.assertEqual(port.write.call_args_list, [call(begin, payload[:0x10000]), call(begin + 0x10000, b'bc')])
            port.write.reset_mock()
            report = load_memory(port, [str(source), hex(begin), 'l0'])
            self.assertEqual(report['bytes'], 0)
            port.write.assert_not_called()
            port.write.side_effect = [None, DbgpError(7, 0x10, 0x12, 0x20030)]
            with self.assertRaisesRegex(ValueError, '0x81110000 after 65536 bytes were confirmed'):
                load_memory(port, [str(source), hex(begin)])

    def test_thumb_nop_preserves_wide_instruction_and_uses_stopped_mode(self):
        begin = 0x81100000
        data = bytes.fromhex('052000f2231003307047')
        port = SimpleNamespace(pid=7, write=Mock(),
                               read=lambda address, count: data[address-begin:address-begin+count])
        registers = lambda: struct.pack('<17I', *([0] * 15), begin + 6, 0x30)
        result = nop_instructions(port, [hex(begin | 1), '2'], registers)
        self.assertEqual((result['address'], result['instructions'], result['bytes']), (begin, 2, 6))
        port.write.assert_called_once_with(begin, bytes.fromhex('00bfaff30080'))
        port.write.reset_mock()
        result = nop_instructions(port, [], registers)
        self.assertEqual(result['mode'], 'thumb')
        port.write.assert_called_once_with(begin + 6, bytes.fromhex('00bf'))
        port.write.reset_mock()
        with self.assertRaisesRegex(ValueError, 'Specify arm or thumb'):
            nop_instructions(port, [hex(begin)], registers)
        port.write.assert_not_called()

    @unittest.skipUnless(find_spec('capstone'), 'ELF-mapped NOPs use Capstone')
    def test_elf_mapped_nops_verify_the_stopped_process_and_whole_selection_before_one_write(self):
        link, base, pid = 0x81000000, 0x81006000, 0x50025
        original = bytes.fromhex('1eff2fe1052000f22310deadbeef')
        replacement = bytes.fromhex('00f020e300bfaff30080')
        names, mappings = b'\x00.text\x00.symtab\x00.strtab\x00.shstrtab\x00', b'\x00$a\x00$t\x00$d\x00'
        symbols = bytes(16) + b''.join(
            struct.pack('<IIIBBH', mappings.index(name), link + offset, 0, 0, 0, 1)
            for name, offset in ((b'$a', 0), (b'$t', 4), (b'$d', 10)))
        elf = bytearray(0x200 + 5 * 40)
        struct.pack_into('<16sHHIIIIIHHHHHH', elf, 0, b'\x7fELF\x01\x01\x01',
                         2, 40, 1, link, 52, 0x200, 0, 52, 32, 1, 40, 5, 4)
        struct.pack_into('<8I', elf, 52, 1, 0x100, link, link, len(original), len(original), 5, 4)
        for index, (name, kind, flags, start, offset, size, link_to, stride) in enumerate((
                (b'.text', 1, 6, link, 0x100, len(original), 0, 0),
                (b'.symtab', 2, 0, 0, 0x120, len(symbols), 3, 16),
                (b'.strtab', 3, 0, 0, 0x160, len(mappings), 0, 0),
                (b'.shstrtab', 3, 0, 0, 0x180, len(names), 0, 0)), 1):
            struct.pack_into('<10I', elf, 0x200 + index * 40, names.index(name), kind, flags,
                             start, offset, size, link_to, 0, 1, stride)
        for offset, data in ((0x100, original), (0x120, symbols), (0x160, mappings), (0x180, names)):
            elf[offset:offset + len(data)] = data

        process = dict(pid=pid, state='debug_suspended', attribute_names=['attached'], entry=base, fingerprint=13)
        segment = dict(start=base, attributes=5, size=len(original) + 16, align=4)
        module = dict(uid=25, fingerprint=13, segments=[segment])

        def setup(data=original, modules=(module,)):
            remote, port = Mock(), Mock(pid=pid)
            port.module_records.return_value = list(modules)
            port.read.side_effect = lambda address, size: data[address - base:address - base + size]
            return Target(port, remote), port, remote

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'fixture with spaces.elf'
            path.write_bytes(elf)
            prefix = f'nop-instructions --elf "{path}"'
            command = f'{prefix} --text-base {base:#x} {base:#x} 3'
            target, port, remote = setup()
            with patch('process_snapshot.snapshot', return_value=[process]) as snapshot:
                self.assertEqual(target.monitor(command), b'OK')
            self.assertEqual(snapshot.call_count, 2)
            port.write.assert_called_once_with(base, replacement)
            self.assertEqual(port.read.call_args_list, [call(base, 12), call(base, 10)])
            port.registers.assert_not_called()
            report = json.loads(b''.join(bytes.fromhex(sent.args[0][1:].decode())
                                         for sent in remote.send.call_args_list))
            self.assertEqual((report['bytes'], report['instructions'], report['original_hex'], report['replacement_hex']),
                             (10, 3, original[:10].hex(), replacement.hex()))

            overlapping = dict(uid=26, fingerprint=0, segments=[dict(segment, start=base + 4)])
            failures = (
                (command, original, (module,), dict(process, state='running'), 'debug-suspended'),
                (command, original, (module,), dict(process, attribute_names=[]), 'attached'),
                (command, original, (module,), dict(process, entry=base + 4), 'process entry'),
                (command, original, (module,), dict(process, fingerprint=14), 'fingerprints disagree'),
                (f'{prefix} --text-base {base + 4:#x} {base:#x} 3',
                 original, (module,), process, 'unique executable DBGP module segment'),
                (command, original, (module, overlapping), process, 'overlaps another native module segment'),
                (f'{prefix} --text-base {base:#x} {base:#x} 4', original, (module,), process, 'literal data'),
                (command, original[:8], (module,), process, 'Incomplete live instruction bytes'),
                (command, original[:8] + b'\x00\x00' + original[10:], (module,), process, 'disagree with'),
                (f'{prefix} --text-base {base:#x} {base | 1:#x}', original, (module,), process, 'conflicts'),
                (f'{prefix} --text-base {base:#x} {base:#x} 4097', original, (module,), process, 'Instruction count'),
            )
            for request, data, modules, proc, error in failures:
                with self.subTest(error=error):
                    target, port, remote = setup(data, modules)
                    with patch('process_snapshot.snapshot', return_value=[proc]), self.assertRaisesRegex(ValueError, error):
                        target.monitor(request)
                    port.write.assert_not_called()
                    remote.send.assert_not_called()

            target, port, _ = setup()
            port.module_records.side_effect = ([module], [dict(module, segments=[dict(segment, size=40)])])
            with (patch('process_snapshot.snapshot', return_value=[process]),
                  self.assertRaisesRegex(ValueError, 'layout changed')):
                target.monitor(command)
            port.write.assert_not_called()

            target, port, _ = setup()
            port.read.side_effect = [original[:12], b'\x00' * 10]
            with (patch('process_snapshot.snapshot', return_value=[process]),
                  self.assertRaisesRegex(ValueError, 'instructions changed')):
                target.monitor(command)
            port.write.assert_not_called()

            port = Mock(pid=pid)
            with self.assertRaisesRegex(ValueError, 'one active debugger process'):
                Target(port, Mock(), single_process=False).monitor(command)
            port.write.assert_not_called()
            port.read.assert_not_called()

    @unittest.skipUnless(find_spec('capstone'), 'pipeline analysis uses Capstone')
    def test_pipeline_monitor_matches_native_arm_and_thumb_annotations(self):
        base = 0x81000000
        arm = bytes.fromhex('810a30ee021a60ee020b21ee440812f2023821f28f0720f4040b80ec101a00ee')
        thumb = bytes.fromhex('00bf30ee810a60ee021a')
        port = Mock()
        port.read.return_value = arm
        remote = Mock()
        target = Target(port, remote)
        self.assertEqual(target.monitor(f'pipeline {base:#x} {len(arm)} arm'), b'OK')
        port.read.assert_called_once_with(base, len(arm))
        port.write.assert_not_called()
        rows = json.loads(b''.join(bytes.fromhex(sent.args[0][1:].decode()) for sent in remote.send.call_args_list))
        self.assertEqual([row['cycles'] for row in rows], [1, 3, 5, 9, 2, 2, 2, 5])
        self.assertEqual([row['depends_on'] for row in rows],
                         [None, base, base + 4, base + 8, base + 12, None, None, base + 24])
        self.assertEqual([row['address'] for row in rows if row['pipeline_flush']], [base + 12, base + 28])
        self.assertTrue(rows[6]['ambiguous_pipeline'])
        self.assertEqual(rows[6]['pipeline'], 'neon')
        rows = list(analyze(thumb, base, thumb=True))
        self.assertEqual([(row['address'], row['cycles'], row['depends_on']) for row in rows],
                         [(base + 2, 1, None), (base + 6, 3, base + 2)])

    def test_remote_binary_packet_escapes_delimiters(self):
        first, second = socket.socketpair()
        with first, second:
            Remote(first).send(b'm$#}*')
            self.assertEqual(Remote(second).receive(), b'm$#}*')
            self.assertEqual(first.recv(1), b'+')

    def test_dbgp_system_capabilities_and_thread_control(self):
        pid, tid = 0x10006, 0x40010001
        port = DebugPort(None, pid)
        port.request = Mock(side_effect=[struct.pack('<7I', 28, 7, 256, 0, 4, 3, 0x03650011),
                                         struct.pack('<III', pid, tid, 4), struct.pack('<II', pid, tid)])
        self.assertEqual(port.capabilities(), dict(software_breakpoints=256, hardware_breakpoints=0,
                                                   software_watchpoints=4, hardware_watchpoints=3,
                                                   firmware_sdk_version='0x03650011'))
        self.assertEqual(port.suspend_thread(tid), 4)
        port.resume_thread(tid)
        self.assertEqual(port.request.call_args_list, [call(0x10, 0), call(0x30, 0x10, struct.pack('<I', tid)),
                                                       call(0x30, 0x12, struct.pack('<I', tid))])

    def test_monitor_point_collections_distinguishes_a_native_empty_list_from_unsupported(self):
        pid = 0x50025

        def reply(opcode, payload=b'', result=0):
            return REPLY.pack(1, 0x10, opcode + 1, 0, 0, 0, result) + payload

        configuration = struct.pack('<7I', 28, 7, 256, 0, 0, 3, 0x03650011)
        watchpoint = struct.pack('<6I', pid, 1, 16, 0x1001, 0x81004000, 0x21)
        empty = struct.pack('<2I', pid, 0)
        pipe = Mock(timeout=1)
        pipe.receive.side_effect = [reply(0, configuration), reply(0x30, watchpoint),
                                    reply(0x38, result=8), reply(0x40, result=8), reply(0x48, empty),
                                    reply(0x48, empty), reply(0x30, watchpoint)]
        remote = Mock()
        target = Target(DebugPort(pipe, pid), remote)
        self.assertEqual(target.monitor('breakpoints --collections'), b'OK')
        result = json.loads(b''.join(bytes.fromhex(call.args[0][1:].decode()) for call in remote.send.call_args_list))
        self.assertEqual((result['pid'], result['firmware_sdk_version']), (pid, '0x03650011'))
        collections = result['collections']
        for name, command in (('software_watchpoints', '10/38'), ('hardware_breakpoints', '10/40')):
            self.assertEqual(collections[name], dict(command=command, max_slots=0, state='unsupported',
                                                     dbgp_result=8, sdk_hresult='0x80040223',
                                                     count=None, points=None))
        self.assertEqual(collections['software_breakpoints'],
                         dict(command='10/48', max_slots=256, state='available', dbgp_result=0,
                              sdk_hresult='0x00000000', count=0, points=[]))
        active = collections['hardware_watchpoints']
        self.assertEqual((active['state'], active['max_slots'], active['count']), ('available', 3, 1))
        self.assertEqual((active['points'][0]['id'], active['points'][0]['attributes']), (0x1001, 0x21))

        remote.send.reset_mock()
        self.assertEqual(target.monitor('breakpoints'), b'OK')
        original = json.loads(bytes.fromhex(remote.send.call_args.args[0][1:].decode()))
        self.assertEqual(original, dict(pid=pid, software_breakpoints=[], hardware_watchpoints=active['points']))
        self.assertEqual(pipe.send.call_args_list, [call(struct.pack('<4BI', 1, 0x10, 0, 0, pid)),
                         *(call(struct.pack('<4B2I', 1, 0x10, op, 0, pid, 0xffffffff))
                           for op in (0x30, 0x38, 0x40, 0x48, 0x48, 0x30))])

    def test_point_collections_keep_unverified_firmware_results_separate(self):
        pid = 0x50025
        port = DebugPort(None, pid)
        empty = struct.pack('<2I', pid, 0)
        port.request = Mock(side_effect=[struct.pack('<7I', 28, 7, 256, 0, 0, 3, 0x03600000), empty, empty])
        report = port.point_collections()['collections']
        self.assertEqual(report['hardware_watchpoints']['count'], 0)
        for name in ('software_watchpoints', 'hardware_breakpoints'):
            self.assertEqual(report[name]['state'], 'unverified')
            self.assertIsNone(report[name]['dbgp_result'])
            self.assertIsNone(report[name]['points'])
        selector = struct.pack('<I', 0xffffffff)
        self.assertEqual(port.request.call_args_list, [call(0x10, 0), call(0x10, 0x30, selector),
                                                       call(0x10, 0x48, selector)])

    def test_monitor_files_decodes_native_descriptor_and_bounded_paths(self):
        pid = 0x10006
        port = DebugPort(None, pid)
        opened, resolved = 'app0:/fixture data.bin', 'host0:/fixture data.bin'
        paths = encode_string(resolved) + encode_string(opened)
        record = struct.pack('<6IQQI28x', 72 + len(paths), 0x40010002, 0x12, 1, pid, 0o644,
                             0x100000001, 0x100000004, 0x44) + paths
        reply = struct.pack('<II', pid, 1) + record
        port.request = Mock(return_value=reply)
        remote = Mock()
        target = Target(port, remote)
        self.assertEqual(target.monitor('files'), b'OK')
        report = json.loads(bytes.fromhex(remote.send.call_args.args[0][1:].decode()))
        self.assertEqual(report, dict(pid=pid, files=[dict(handle=0x40010002, attributes=0x12, flags=1,
                         open_process=pid, mode=0o644, file_pointer=0x100000001, file_length=0x100000004,
                         priority=0x44, open_path=opened, resolved_path=resolved)]))
        port.request.assert_called_once_with(0x60, 2)
        with self.assertRaisesRegex(ValueError, 'different process'):
            port.request.return_value = struct.pack('<I', pid + 1) + reply[4:]
            port.open_files()
        with self.assertRaisesRegex(ValueError, 'DECI string extent'):
            port.request.return_value = reply[:80] + struct.pack('<I', len(paths) + 1) + reply[84:]
            port.open_files()

    def test_dbgp_native_memory_blocks_and_stack_usage(self):
        pid, tid, fiber = 0x10006, 0x40010001, 0x81021000
        port = DebugPort(None, pid)
        block = struct.pack('<II32s8I', 72, 0x40010002, b'fixture', 0xc20d060, 0x81010000,
                            8192, 0x72, 0, 4096, 0, 4096)
        threads = struct.pack('<5I', 1, 16, tid, 4360, 264)
        fibers = struct.pack('<6I', 1, 16, fiber, 0xffffffff, 0xffffffff, 0)
        port.request = Mock(side_effect=[struct.pack('<II', pid, 1) + block, threads, fibers])
        blocks = port.memory_blocks()
        self.assertEqual([(m['name'], m['type'], m['attributes'], m['user_id'], m['mapped_size'], m['tail_free'])
                          for m in blocks], [('fixture', 0xc20d060, 0x72, 0, 4096, 4096)])
        self.assertEqual(port.stack_usage(), dict(threads=[dict(thread_id=tid, peak_stack_use=4360,
                                                               current_stack_use=264)],
                                                fibers=[dict(fiber_id=fiber, peak_stack_use=None,
                                                             current_stack_use=None)]))
        self.assertEqual(port.request.call_args_list, [call(0x20, 0x40), call(0x30, 0x16), call(0x30, 0x32)])

    def test_thread_wait_projection_preserves_condition_id_slot_and_full_delay_width(self):
        slots = [0x9876, 2, 3, 4, 5, 6, 7, 8, 0x4567]
        self.assertEqual(extended_wait_detail(0x200, slots), dict(interface='IWaitDetailCondition',
                                                                  mutex_id=0x9876, condition_id=0x4567))
        self.assertEqual(extended_wait_detail(1, slots), dict(interface='IWaitDetailDelay', delay_time=0x200009876))
        self.assertIsNone(extended_wait_detail(1, []))
        self.assertIsNone(extended_wait_detail(0xdeadbeef, slots))

    def test_deadlock_cycles_follow_native_waiters_only_once(self):
        threads = [dict(thread_id=1, name='first', wait_type=0x40, wait_timeout=0),
                   dict(thread_id=2, name='second', wait_type=0x100000, wait_timeout=500)]
        objects = [dict(kind='mutex', id=101, name='regular', owner_tid=2, waiters=[dict(pid=10, tid=1)]),
                   dict(kind='lightweight_mutex', id=102, name='light', owner_tid=1,
                        waiters=[dict(pid=10, tid=2), dict(pid=20, tid=1)])]
        report = deadlock_cycles(10, threads, objects)
        cycle, = report['cycles']
        self.assertEqual([(edge['waiter_tid'], edge['owner_tid'], edge['object_name']) for edge in cycle],
                         [(1, 2, 'regular'), (2, 1, 'light')])
        self.assertEqual(report['ambiguous_threads'], [])
        extra = dict(objects[0], id=103, owner_tid=1)
        self.assertEqual(deadlock_cycles(10, threads, [*objects, extra]),
                         dict(cycles=[], blocked_by_cycles=[], ambiguous_threads=[1]))
        targeted = [dict(thread, wait_target=target) for thread, target in zip(threads, (101, 102))]
        self.assertEqual(deadlock_cycles(10, targeted, [*objects, extra]), report)
        without_waiters = [{key: value for key, value in obj.items() if key != 'waiters'} for obj in objects]
        self.assertEqual(deadlock_cycles(10, targeted, without_waiters), report)
        for upstream in (3, 0x100):
            blocked = dict(thread_id=upstream, name='upstream', wait_target=101, wait_type=0x40, wait_timeout=0)
            extended = deadlock_cycles(10, [*targeted, blocked], without_waiters)
            edge, = extended['blocked_by_cycles']
            self.assertEqual((edge['waiter_tid'], edge['owner_tid'], edge['object_id']), (upstream, 2, 101))
            self.assertEqual(extended['cycles'], report['cycles'])

    def test_dbgp_extended_thread_snapshot_preserves_wait_fields(self):
        pid, tid = 0x10006, 0x40010001
        port = DebugPort(None, pid)
        words = [0] * 42
        words[2] = 0x80000008
        words[11:18] = [0x70000, 0x10000, 0, 1, 0, 0x123, 1]
        words[18:23] = [20, 0x20004, 0x1234, 0xcafe, 1]
        words[33] = 14_000_000
        data = struct.pack('<4I32s42I', pid, 1, 208, tid, b'delay-fixture', *words)
        port.request = Mock(return_value=data)
        row, = port.thread_info()
        self.assertEqual((row['thread_id'], row['initial_affinity'], row['affinity']), (tid, 0x70000, 0x10000))
        self.assertEqual(row['run_clocks'], 0x100000123)
        self.assertEqual((row['status'], row['sdk_thread_state'], row['inside_syscall']),
                         (0x80000008, 'THREAD_STATUS_WAITING', True))
        self.assertEqual(row['stop_reason'], dict(code=0x20004, details=[0x1234, 0xcafe, 1],
                                                  sdk_code=0x20004, attributes=1, break_or_watch_id=0x1234,
                                                  sdk_name='STOP_REASON_SOFTWARE_BRKPT',
                                                  sdk_attribute_name='STOP_NOTIF_READON_ATTR_WRITE'))
        self.assertEqual((row['wait_type'], row['wait_details'][0]), (1, 14_000_000))
        self.assertEqual(row['sdk_wait_state'], 'WAITTYPE_DELAY')
        port.request.assert_called_once_with(0x30, 2)
        port.request.return_value = data[:-4]
        with self.assertRaisesRegex(ValueError, 'Invalid DBGP process object list'):
            port.thread_info()

    def test_thread_status_keeps_unknown_bits_and_reports_the_syscall_flag(self):
        words = [0] * 42
        for status, state, inside in ((0x1, 'THREAD_STATUS_RUNNING', False),
                                      (0x80000000, None, True), (0x80000208, None, True)):
            words[2] = status
            row = thread_record((208, 0x40010001, b'thread', *words))
            self.assertEqual((row['status'], row['sdk_thread_state'], row['inside_syscall']),
                             (status, state, inside))

    def test_wait_state_names_cover_sdk_signal_phases_and_preserve_other_raw_values(self):
        words = [0] * 42
        for wait_type, label in ((0x100, 'WAITTYPE_COND_SIGNAL'), (0x200000, 'WAITTYPE_LW_COND_SIGNAL'),
                                 (0x80000010, None)):
            words[14] = wait_type
            row = thread_record((208, 0x40010001, b'waiter', *words))
            self.assertEqual((row['wait_type'], row['sdk_wait_state'], row['extended_wait']),
                             (wait_type, label, None))

    def test_dbgp_minidump_uses_host_root_and_matches_the_started_task(self):
        pid = 0x10006

        def notice(task, path):
            text = path.encode() + b'\0'
            return (struct.pack('<BBBBHHI5I', 1, 0x80, 0x20, 0, 0, 0, 0, pid, task, 12 + len(text), 0,
                                len(text)) + text)

        replies = iter((struct.pack('<BBBBHHIII', 1, 0x80, 1, 0, 0, 0, 0, pid, 3),
                        notice(2, 'host0:/other.psp2dmp'), notice(3, 'host0:/wanted.psp2dmp')))
        sent = []
        port = DebugPort(SimpleNamespace(send=sent.append, receive=lambda _: next(replies)), pid)
        self.assertEqual(port.dump_minidump(1), 'host0:/wanted.psp2dmp')
        self.assertEqual(sent, [struct.pack('<BBBB5I', 1, 0x80, 0, 0, pid, 0, 1, 0, 1)])

    def test_monitor_holds_are_released_on_detach_even_if_a_thread_has_exited(self):
        pid, first, second = 0x10006, 0x40010001, 0x40010002
        port = Mock(pid=pid)
        port.suspend_thread.return_value = 4
        remote = Mock()
        target = Target(port, remote)
        self.assertEqual(target.monitor(f'suspend-thread {second:#x}'), b'OK')
        self.assertEqual(target.monitor(f'suspend-thread {first:#x}'), b'OK')
        target.thread = second
        with self.assertRaisesRegex(ValueError, 'before single-stepping'):
            target.step()
        port.resume_thread.side_effect = [DbgpError(pid, 0x30, 0x12, 0x20012), None]
        port.reset_mock()
        self.assertEqual(target.command(b'D'), b'OK')
        self.assertEqual(port.method_calls, [call.suspend(), call.resume_thread(first),
                                             call.resume_thread(second), call.detach(True)])
        self.assertEqual(target.held_threads, set())
        self.assertTrue(target.finished)

    def test_watchpoint_notification_uses_native_id_to_lookup_gdb_address(self):
        target = Target(SimpleNamespace(pid=0x10006), None)
        target.points[(2, 0x81002000, 4)] = 0x1001
        payload = bytearray(100)
        struct.pack_into('<II', payload, 0, 88, 0x10006)
        struct.pack_into('<II', payload, 0x44, 0x20001, 0x1001)
        struct.pack_into('<III', payload, 88, 0, 0x40010001, 0)
        self.assertEqual(target.stopped_event(0xc0, payload), b'T05thread:40010001;watch:81002000;')
        self.assertEqual(target.last_native_stop['break_or_watch_id'], 0x1001)

    def test_clear_all_points_sends_native_sentinel_for_the_requested_family(self):
        pid = 0x10006
        pipe = Mock(timeout=1)
        pipe.receive.side_effect = [REPLY.pack(1, 0x10, 0x4d, 0, 0, 0, 0),
                                    REPLY.pack(1, 0x10, 0x35, 0, 0, 0, 0)]
        target = Target(DebugPort(pipe, pid), Mock())
        watch = (2, 0x81002000, 4)
        target.points = {(0, 0x81005100, 2): 1, watch: 0x1001}
        self.assertEqual(target.monitor('clear-breakpoints'), b'OK')
        self.assertEqual(target.points, {watch: 0x1001})
        self.assertEqual(target.monitor('clear-watchpoints'), b'OK')
        self.assertEqual(target.points, {})
        self.assertEqual(pipe.send.call_args_list, [
            call(struct.pack('<4B2I', 1, 0x10, opcode, 0, pid, 0xffffffff))
            for opcode in (0x4c, 0x34)
        ])

    def test_sdk_watchpoint_mask_and_thread_breakpoint_keep_native_wire_fields(self):
        pid, tid, address = 0x10006, 0x40010003, 0x81003000
        port = DebugPort(None, pid)
        port.threads = Mock(return_value={tid: 'fixture'})
        port.request = Mock(side_effect=[struct.pack('<II', pid, 0x1000),
                                         struct.pack('<4I', pid, 0x10000, 16, 0x4770)])
        target = Target(port, Mock())
        self.assertEqual(target.monitor(f'set-watchpoint {address:#x} 0x25'), b'OK')
        self.assertEqual(target.monitor(f'set-thread-breakpoint {tid:#x} 0x81100101 thumb'), b'OK')
        self.assertEqual(port.request.call_args_list, [call(0x10, 0x32, struct.pack('<4I', 16, 0, address, 0x25)),
                                                        call(0x10, 0x4a, struct.pack('<8I', 32, 0, tid, 0x81100100,
                                                                                  1, 0, 0, 0))])
        reported = [json.loads(bytes.fromhex(row.args[0][1:].decode())) for row in target.remote.send.call_args_list]
        self.assertEqual(reported, [dict(id=0x1000, address=address, attributes=0x25),
                                    dict(id=0x10000, tid=tid, address=0x81100100,
                                         original_opcode_bits=16, original_opcode=0x4770)])
        with self.assertRaisesRegex(ValueError, 'word-aligned'):
            target.monitor('set-watchpoint 0x81003001 0x25')
        with self.assertRaisesRegex(ValueError, 'native thread'):
            target.monitor('set-thread-breakpoint 0xf0000000 0x81100101 thumb')

    def test_raw_hardware_address_mask_preserves_the_set_list_and_clear_wire_contract(self):
        pid, address, number, attributes = 0x10006, 0x81003000, 0x1001, 0x12f
        port = DebugPort(None, pid)
        port.request = Mock(side_effect=[struct.pack('<II', pid, number),
                                         struct.pack('<II', pid, 0),
                                         struct.pack('<6I', pid, 1, 16, number, address, attributes),
                                         b''])
        target = Target(port, Mock())
        self.assertEqual(target.monitor(f'set-watchpoint {address:#x} {attributes:#x}'), b'OK')
        self.assertEqual(target.monitor('breakpoints'), b'OK')
        self.assertEqual(target.monitor(f'clear-watchpoint {number:#x}'), b'OK')
        self.assertEqual(port.request.call_args_list, [call(0x10, 0x32, struct.pack('<4I', 16, 0, address, attributes)),
                                                        call(0x10, 0x48, b'\xff' * 4),
                                                        call(0x10, 0x30, b'\xff' * 4),
                                                        call(0x10, 0x34, struct.pack('<I', number))])
        _, report = [json.loads(bytes.fromhex(row.args[0][1:].decode())) for row in target.remote.send.call_args_list]
        self.assertEqual(report['hardware_watchpoints'], [dict(id=number, address=address, control=attributes,
                                                               attributes=attributes, byte_mask=0xf,
                                                               load_access=False, store_access=True)])

    def test_raw_hardware_address_mask_validation_keeps_routed_rsp_word_limits(self):
        port = DebugPort(None, 0x10006)
        port.request = Mock()
        for attributes, error in ((0x800, 'bits 0–10'), (0x6f, 'reserved'), (0xaf, 'reserved'),
                                  (0x127, 'all four byte lanes')):
            with self.subTest(attributes=attributes), self.assertRaisesRegex(ValueError, error):
                port.set_watchpoint(0x81003000, attributes)
        with self.assertRaisesRegex(ValueError, 'must fit one aligned four-byte word'):
            port.watchpoint(0x81003000, 8, 'write')
        port.request.assert_not_called()

    def test_resume_report_preserves_native_failure_threads(self):
        pid, tid = 0x10006, 0x40010003
        pipe = Mock(timeout=1)
        pipe.receive.side_effect = [REPLY.pack(1, 0x20, 0x23, 0, 0, 0, 0x20057) + struct.pack('<3I', pid, 1, tid),
                                    REPLY.pack(1, 0x20, 0x23, 0, 0, 0, 0) + struct.pack('<2I', pid, 0)]
        port = DebugPort(pipe, pid)
        with self.assertRaises(DbgpError) as failure:
            port.resume((tid,))
        self.assertEqual(failure.exception.result, 0x20057)
        self.assertEqual(port.last_resume(), dict(result=0x20057, breakpoint_thread_ids=(tid,),
                                                  failed_thread_ids=(tid,)))
        port.resume()
        self.assertEqual(port.last_resume(), dict(result=0, breakpoint_thread_ids=(), failed_thread_ids=()))

    def test_buffered_dbgp_requests_preserve_slots_and_caller_buffer_boundaries(self):
        pid, tid, address = 0x10006, 0x40010003, 0x81003000
        ids = (0x10004, 0x60000)
        registers = bytes(range(32))
        port = DebugPort(None, pid)
        port.thread_info = Mock(return_value=[dict(thread_id=tid, status=1)])
        port.request = Mock(side_effect=[struct.pack('<II', pid, 3) + b'ABC\0', struct.pack('<II', pid, 3),
                                         struct.pack('<3I', pid, tid, 2) + registers,
                                         struct.pack('<3I', pid, tid, 2)])
        buffer = bytearray(b'missing')
        view = memoryview(buffer)[2:5]
        self.assertEqual(port.read_into(address, view), 3)
        self.assertEqual(buffer, b'miABCng')
        port.write(address, view)
        output = bytearray(33)
        self.assertEqual(port.read_registers_into(tid, ids, output), 32)
        self.assertEqual(output, registers + bytes(1))
        self.assertEqual(port.write_register_buffer(tid, ids, memoryview(output)[:32]), 2)
        self.assertEqual(port.request.call_args_list, [call(0x10, 0x10, struct.pack('<II', address, 3)),
                                                      call(0x10, 0x12, struct.pack('<II', address, 3) + b'ABC'),
                                                      call(0x10, 4, struct.pack('<4I', tid, 2, *ids)),
                                                      call(0x10, 6, struct.pack('<4I', tid, 2, *ids) + registers)])
        with self.assertRaisesRegex(ValueError, 'writable'):
            port.read_into(address, b'read only')
        with self.assertRaisesRegex(ValueError, '16-byte slot'):
            port.read_registers_into(tid, ids, bytearray(31))
        with self.assertRaisesRegex(ValueError, 'unique IDs'):
            port.write_register_buffer(tid, (ids[0], ids[0]), registers)
        port.thread_info.return_value[0]['status'] |= 0x80000000
        request_count = port.request.call_count
        with self.assertRaisesRegex(ValueError, 'user mode'):
            port.write_register_buffer(tid, ids, registers)
        self.assertEqual(port.request.call_count, request_count)

    def test_module_and_library_monitor_preserve_stock_reference_and_alignment_fields(self):
        pid, uid = 0x10006, 0x40010001
        module_record = (struct.pack('<4IBxH4I28s4I', 116, uid, 0x3650011, 0x100, 0x20, 0,
                                     0x81000001, 7, 0, 0, b'test.prx', 0, 1, 0x4242, 1)
                         + struct.pack('<5I4I', 20, 5, 0x81000000, 4096, 4096, 0, 0, 0, 0))
        operands = struct.pack('<7I', 10, 0x81000000, 20, 0x81010000, 8, 24, uid)
        title = encode_string('export')
        library_record = (struct.pack('<9I', 36 + len(operands) + len(title), 3, uid, 1, 5, 1, 1, 2, 1)
                          + operands + title)
        libraries = struct.pack('<2I', pid, 1) + library_record
        port = DebugPort(None, pid)
        port.request = Mock(side_effect=[struct.pack('<2I', pid, 1) + module_record,
                                         struct.pack('<3I4s', pid, uid, 2, b'MD'), libraries])
        target = Target(port, Mock())
        self.assertEqual(target.monitor(f'modules {uid:#x}'), b'OK')
        module, = json.loads(bytes.fromhex(target.remote.send.call_args.args[0][1:].decode()))['modules']
        self.assertEqual((module['reference_count'], module['metadata_hex'], module['segments'][0]['align']),
                         (7, b'MD'.hex(), 4096))
        self.assertEqual(target.monitor('libraries'), b'OK')
        library, = json.loads(bytes.fromhex(target.remote.send.call_args.args[0][1:].decode()))['libraries']
        self.assertEqual((library['reference_count'], library['tls_offsets'], library['importers']), (5, [8, 24], [uid]))
        self.assertEqual(library['variables'], [[20, 0x81010000]])
        with self.assertRaisesRegex(ValueError, 'run past'):
            malformed = libraries[:36] + struct.pack('<I', 0x10000) + libraries[40:]
            decode_libraries(malformed, expected_pid=pid)

    def test_vcont_holds_only_unselected_threads_and_preserves_existing_holds(self):
        selected, peer, held, external = range(1, 5)
        port = Mock(pid=0x10006)
        port.threads.return_value = dict.fromkeys(range(1, 5))
        port.suspend_thread.side_effect = [4, DbgpError(port.pid, 0x30, 0x10, 0x20061)]
        target = Target(port, Mock())
        target.held_threads.add(held)
        target.wait = Mock(return_value=b'S02')
        self.assertEqual(target.command(b'vCont;c:1'), b'S02')
        self.assertEqual(port.method_calls, [call.threads(), call.suspend_thread(peer),
                                             call.suspend_thread(external), call.resume(), call.resume_thread(peer)])
        self.assertEqual(target.held_threads, {held})
        port.reset_mock()
        with self.assertRaisesRegex(ValueError, 'explicitly suspended'):
            target.run((held,))
        self.assertEqual(port.method_calls, [call.threads()])
        port.reset_mock()
        self.assertEqual(target.command(f'vCont;c:{selected:x};c'.encode()), b'S02')
        self.assertEqual(port.method_calls, [call.resume()])

    def test_selective_continue_releases_preparation_holds_if_resume_fails(self):
        port = Mock(pid=0x10006)
        port.threads.return_value = {1: 'selected', 2: 'peer'}
        port.resume.side_effect = DbgpError(port.pid, 0x20, 0x22, 0x20050)
        target = Target(port, Mock())
        with self.assertRaises(DbgpError):
            target.command(b'vCont;c:1')
        port.resume_thread.assert_called_once_with(2)
        self.assertEqual(target.held_threads, set())

    def test_dbgp_process_snapshot_exposes_sdk_stop_fields_and_completeness(self):
        path = b'host0:fixture.self\0'
        record = bytearray(88)
        struct.pack_into('<III', record, 0, 88 + (len(path) + 3 & ~3), 0x10006, 0)
        struct.pack_into('<6I', record, 64, 20, 0x50001, 0, 0xcafe, 1, len(path))
        record.extend(path)
        record.extend(bytes(-len(record) % 4))
        row, end = process_record(record)
        self.assertEqual(end, len(record))
        self.assertTrue(row['is_process_info_complete'])
        self.assertEqual(row['stop_reason'], dict(reason=0x50001, data=0, sdk_code=0x70000, attributes=1,
                                                  sdk_name='STOP_REASON_GPU_EXCEPTION',
                                                  sdk_attribute_name='STOP_NOTIF_READON_ATTR_WRITE'))

    def test_prx_load_stop_releases_the_loader_before_detach(self):
        pid, tid, module = 0x10006, 0x40010001, 0x40010002
        target = Target(Mock(pid=pid), Mock())
        target.port.threads.return_value = {tid: 'fixture'}
        payload = bytearray(100)
        struct.pack_into('<II', payload, 0, 88, pid)
        struct.pack_into('<II', payload, 0x44, 0x20006, module)
        struct.pack_into('<III', payload, 88, 0, 0xffffffff, 0)
        self.assertEqual(target.stopped_event(0xc0, payload), b'T05thread:40010001;')
        self.assertEqual(target.last_native_stop, dict(reason=0x20006, detail=module,
                                                      tid=0xffffffff, module_id=module, sdk_code=0x20006,
                                                      prx_module_id=module, attributes=0,
                                                      sdk_name='STOP_REASON_PRX_STOP_INIT',
                                                      sdk_attribute_name='STOP_NOTIF_REASON_ATTR_READ'))
        self.assertEqual(target.command(b'D'), b'OK')
        self.assertEqual(target.port.method_calls, [call.threads(), call.resume(), call.detach(True)])

    def test_appmgr_resume_notice_does_not_interrupt_a_debugger_request(self):
        pid = 0x10006
        event = struct.pack('<IQ', pid, 700)
        pipe = Mock(timeout=1)
        pipe.receive.side_effect = [REPLY.pack(1, 0x10, 0xd1, 0, 0, 0, 0) + event,
                                    REPLY.pack(1, 0x20, 0x11, 0, 0, 0, 0)]
        port = DebugPort(pipe, pid)
        port.attach()
        self.assertEqual(list(port.events), [(0xd1, event)])
        self.assertIsNone(Target(port, None).stopped_event(*port.events.popleft()))

    def test_appmgr_exec_rebinds_to_the_stopped_replacement(self):
        parent, child, tid = 0x10006, 0x10007, 0x40010001
        port = DebugPort(None, parent)
        new = Mock(pid=child)
        new.threads.return_value = {tid: 'child'}
        new.suspend.return_value = False
        target = Target(port, None, attach_flags=4 | ATTACH_STOP_ON_CHILD_PROCESS_LOAD)
        target.points[(0, 0x81000000, 2)] = 1
        self.assertIsNone(target.stopped_event(0xd4, struct.pack('<IQI', parent, 100, child)))
        self.assertIsNone(target.stopped_event(0xca, struct.pack('<IQ', parent, 110)))
        self.assertFalse(target.finished)
        with patch('gdb_bridge.DebugPort', return_value=new):
            stop = target.stopped_event(0xc6, struct.pack('<IIQ', parent, child, 120))
        self.assertEqual(stop, b'T05thread:40010001;')
        new.attach.assert_called_once_with(4 | ATTACH_STOP_ON_CHILD_PROCESS_LOAD)
        self.assertEqual(target.last_native_stop, dict(kind='appmgr_load_exec', parent_pid=parent, pid=child,
                                                       tid=tid, request_ticks_us=100, start_ticks_us=120,
                                                       held_on_entry=True))
        self.assertEqual(target.points, {})
        self.assertIs(new.events, port.events)
        target.wait = Mock(return_value=b'S02')
        self.assertEqual(target.run(), b'S02')
        new.resume.assert_called_once_with((tid,))

    def test_child_load_follows_the_native_entry_stop_and_releases_the_parent(self):
        parent, child, tid, entry = 0x10006, 0x10007, 0x40010003, 0x81005101
        old = Mock(pid=parent, events=[])
        new = Mock(pid=child)
        new.thread_info.return_value = [dict(thread_id=0x40020003, entry=0x81001001),
                                        dict(thread_id=tid, entry=entry)]
        new.registers.return_value = bytes(60) + struct.pack('<I', entry & ~1)
        process = dict(pid=child, parent_pid=parent, state='debug_suspended', entry=entry,
                       stop_reason={'reason': 0x10001}, attribute_names=['debuggable'])
        target = Target(old, None, attach_flags=ATTACH_STOP_ON_CHILD_PROCESS_LOAD)
        target.points[(0, entry, 2)] = 1
        target.held_threads.add(0x40030003)
        with (patch('gdb_bridge.snapshot', return_value=[process]) as snapshot,
              patch('gdb_bridge.DebugPort', return_value=new)):
            self.assertIsNone(target.stopped_event(0xc6, struct.pack('<IIQ', parent + 2, child, 119)))
            snapshot.assert_not_called()
            stop = target.stopped_event(0xc6, struct.pack('<IIQ', parent, child, 120))
        self.assertEqual(stop, b'T05thread:40010003;')
        snapshot.assert_called_once_with(old.pipe, events=old.events)
        self.assertEqual(old.method_calls, [call.suspend(), call.resume_thread(0x40030003), call.detach(True)])
        new.attach.assert_called_once_with(2)
        self.assertIs(new.events, old.events)
        self.assertEqual(target.last_native_stop, dict(kind='child_load', parent_pid=parent, pid=child,
                                                       tid=tid, start_ticks_us=120, held_on_entry=True))
        self.assertEqual(target.points, {})
        self.assertFalse(target.finished)
        target.wait = Mock(return_value=b'S02')
        self.assertEqual(target.run(), b'S02')
        new.resume.assert_called_once_with((tid,))
        self.assertEqual(target.command(b'D'), b'OK')
        new.detach.assert_called_once_with(True)

    def test_child_load_ignores_running_children_and_suspended_children_past_entry(self):
        parent, child, tid, entry = 0x10006, 0x10007, 0x40010003, 0x81005101
        parent_port = Mock(pid=parent)
        child_port = Mock(pid=child)
        child_port.thread_info.return_value = [dict(thread_id=tid, entry=entry)]
        child_port.registers.return_value = bytes(60) + struct.pack('<I', entry + 3)
        process = dict(pid=child, parent_pid=parent, state='running', entry=entry,
                       stop_reason={'reason': 0}, attribute_names=['debuggable'])
        target = Target(parent_port, None, attach_flags=ATTACH_STOP_ON_CHILD_PROCESS_LOAD)
        notice = struct.pack('<IIQ', parent, child, 100)
        with (patch('gdb_bridge.snapshot', return_value=[process]),
              patch('gdb_bridge.DebugPort', return_value=child_port) as new_port):
            self.assertIsNone(target.stopped_event(0xc6, notice))
            new_port.assert_not_called()
            process.update(state='debug_suspended', stop_reason={'reason': 0x10001})
            self.assertIsNone(target.stopped_event(0xc6, notice))
        child_port.detach.assert_called_once_with(False)
        parent_port.detach.assert_not_called()
        self.assertIs(target.port, parent_port)

    def test_disconnect_releases_a_followed_entry_stop(self):
        parent_port = Mock()
        parent_port.suspend.return_value = False
        target = Target(parent_port, None, attach_flags=ATTACH_STOP_ON_CHILD_PROCESS_LOAD)
        child_port = Mock()

        def follow(_):
            target.replace_process(child_port)
            return b'T05thread:40010003;'

        target.command = Mock(side_effect=follow)
        remote = Mock()
        remote.receive.side_effect = [b'c', EOFError()]
        with (patch('gdb_bridge.Target', return_value=target), patch('gdb_bridge.Remote', return_value=remote)):
            serve(None, parent_port, attach_flags=ATTACH_STOP_ON_CHILD_PROCESS_LOAD)
        child_port.detach.assert_called_once_with(True)

    def test_dbgp_lifecycle_preserves_module_metadata_and_thread_exit(self):
        pid, module, ticks = 0x10006, 0x40010008, 123456
        payload = struct.pack('<IIQH26sII', pid, module, ticks, 0x100, b'fixture', 0x12345678, 4)
        payload += struct.pack('<5I', 20, 5, 0x81000000, 0x1000, 0x1000)
        payload += struct.pack('<5I', 20, 0, 0, 0, 0) * 3
        payload += encode_string('host0:/fixture.suprx') + struct.pack('<I', 3) + b'abc\0'
        entry = lifecycle_notice(0xcc, payload)
        self.assertEqual(entry['action'], 0)
        self.assertEqual(entry['path'], 'host0:/fixture.suprx')
        self.assertEqual(entry['segments'][0], dict(attributes=5, start=0x81000000, size=0x1000, align=0x1000))
        self.assertEqual(entry['metadata_hex'], '616263')
        self.assertEqual(len(entry['segments']), 4)
        with self.assertRaisesRegex(ValueError, 'metadata extent'):
            lifecycle_notice(0xcc, payload[:-1])
        self.assertEqual(lifecycle_notice(0xc4, struct.pack('<IIiQ', pid, module, -9, ticks)),
                         dict(kind='dbgp_thread_exited', pid=pid, tid=module, exit_code=-9,
                              sdk_exit_code=0xfffffff7, ticks_us=ticks))
        self.assertEqual(lifecycle_notice(0xc6, struct.pack('<IIQ', 0x10005, pid, ticks)),
                         dict(kind='dbgp_process_started', action=0, parent_pid=0x10005, pid=pid, ticks_us=ticks))

    def test_native_fault_notice_uses_the_corresponding_gdb_signal(self):
        pid, tid = 0x10006, 0x40010001
        target = Target(SimpleNamespace(pid=pid), None)
        payload = bytearray(100)
        struct.pack_into('<II', payload, 0, 88, pid)
        struct.pack_into('<III', payload, 88, 0, tid, 0)
        for reason, signal in ((0x30002, 4), (0x30003, 11), (0x30004, 11), (0x60080, 8),
                               (0x10005, 5), (0x20007, 5), (0x40001, 5), (0x40002, 5),
                               (0x50001, 5), (0x80001, 5)):
            with self.subTest(reason=reason):
                struct.pack_into('<I', payload, 0x44, reason)
                self.assertEqual(target.stopped_event(0xc0, payload),
                                 f'T{signal:02x}thread:{tid:x};'.encode())
                self.assertEqual(target.last_native_stop['reason'], reason)

    def test_process_exit_uses_full_native_word_for_a_capable_gdb(self):
        pid, ticks = 0x10006, 123456
        for features, replies in ((b'', (b'W7a', b'Wff')),
                                  (b':multiprocess+;swbreak+', (b'W1234567a', b'Wfffffeff'))):
            for code, reply in zip((0x1234567a, -257), replies):
                with self.subTest(features=features, code=code):
                    target = Target(SimpleNamespace(pid=pid), None)
                    target.command(b'qSupported' + features)
                    payload = struct.pack('<IiQ', pid, code, ticks)
                    self.assertEqual(lifecycle_notice(0xc8, payload),
                                     dict(kind='dbgp_process_exited', pid=pid, exit_code=code,
                                          sdk_exit_code=code & 0xffffffff, ticks_us=ticks, action=0))
                    self.assertEqual(target.stopped_event(0xc8, payload), reply)
                    self.assertTrue(target.finished)

    def test_legacy_dbgp_process_exit_keeps_the_sdk_word_and_marks_missing_ticks(self):
        pid, code = 0x10006, -257
        payload = struct.pack('<Ii', pid, code)
        self.assertEqual(lifecycle_notice(0xc8, payload), dict(kind='dbgp_process_exited', pid=pid, exit_code=code,
                                                              sdk_exit_code=0xfffffeff, ticks_us=0, action=0,
                                                              timestamp_recorded=False))
        with self.assertRaisesRegex(ValueError, 'notice length'):
            lifecycle_notice(0xc8, payload + bytes(4))
        self.assertEqual(lifecycle_notice(0xca, struct.pack('<IQ', pid, 456)),
                         dict(kind='dbgp_process_killed', pid=pid, ticks_us=456, action=0))

    def test_vfp_write_preserves_other_half_of_dbpg_quad(self):
        original = bytes(range(16))
        port = SimpleNamespace(read_registers=Mock(return_value=(original,)), write_registers=Mock())
        target = Target(port, None)
        target.thread = 0x40010003
        self.assertEqual(target.command(b'P12=efcdab9078563412'), b'OK')
        port.read_registers.assert_called_once_with(target.thread, (0x60000,))
        port.write_registers.assert_called_once_with(target.thread,
                                                     {0x60000: original[:8] + bytes.fromhex('efcdab9078563412')})

    def test_opt_in_system_registers_use_read_only_single_register_packets(self):
        pid, tid = 0x10006, 0x40010001
        port = DebugPort(None, pid)

        def request(group, opcode, body):
            self.assertEqual((group, opcode), (0x10, 4))
            thread, count, *ids = struct.unpack(f'<{len(body) // 4}I', body)
            self.assertEqual((thread, count), (tid, len(ids)))
            return struct.pack('<III', pid, thread, count) + b''.join(
                struct.pack('<I', reg) + b'\xff' * 12 for reg in ids)

        port.request = Mock(side_effect=request)
        default = Target(port, None)
        target = Target(port, None, system_registers=True)
        default.thread = target.thread = tid
        packet = b'qXfer:features:read:target.xml:0,2000'
        normal = ET.fromstring(default.command(packet)[1:])
        extended = ET.fromstring(target.command(packet)[1:])
        self.assertEqual(len(normal.findall('.//reg')), 50)
        self.assertEqual(list(map(ET.tostring, extended[:-1])), list(map(ET.tostring, normal)))
        ids = (0x20002, 0x30000, 0x30001, 0x30002, 0x30003, 0x40000, 0x40001, 0x40002, 0x40003, 0x40004)
        names = ('FPEXC', 'TPIDRURO', 'TPIDRURW', 'CPACR', 'DACR', 'DBGDSCR', 'IFSR', 'IFAR', 'DFSR', 'DFAR')
        self.assertEqual([node.attrib for node in extended[-1]],
                         [{'name': f'REG_{name}', 'bitsize': '32', 'type': 'uint32', 'group': 'general',
                           'save-restore': 'no'} for name in names])

        base = default.command(b'g')
        self.assertEqual(len(base), 656)
        self.assertEqual(target.command(b'g'), base)
        self.assertEqual(port.request.call_args_list, [port.request.call_args] * 2)
        port.request.reset_mock()
        for index, register in enumerate(ids, 50):
            packet = f'p{index:x}'.encode()
            self.assertEqual(default.command(packet), b'E01')
            self.assertEqual(target.command(packet), struct.pack('<I', register).hex().encode())
            self.assertEqual(target.command(f'P{index:x}=00000000'.encode()), b'E01')
        self.assertEqual(target.command(b'p3c'), b'E01')
        self.assertEqual(target.command(b'G' + base + b'00' * 4 * len(ids)), b'E01')
        self.assertEqual(port.request.call_args_list,
                         [call(0x10, 4, struct.pack('<III', tid, 1, reg)) for reg in ids])

    def test_memory_writes_accept_binary_and_reject_size_mismatch(self):
        target = Target(SimpleNamespace(write=Mock()), None)
        self.assertEqual(target.command(b'X81000000,4:$#}:4'), b'E01')
        self.assertEqual(target.command(b'X81000000,4:$#}:'), b'OK')
        target.port.write.assert_called_once_with(0x81000000, b'$#}:')

    def test_auxv_transfer_exposes_runtime_entry_for_inferior_calls(self):
        port = SimpleNamespace(
            pid=0x52d07,
            thread_info=Mock(return_value=[
                dict(name='SceKernelProcessPreload', entry=0x81000001),
                dict(name='LEVL00001', entry=0x81014151),
            ]),
        )
        target = Target(port, None)
        self.assertIn(b'qXfer:auxv:read+', target.command(b'qSupported'))
        reply = target.command(b'qXfer:auxv:read::0,100')
        self.assertEqual(reply, b'l' + struct.pack('<IIII', 9, 0x81014151, 0, 0))
        empty_target = Target(SimpleNamespace(pid=0x52d07, thread_info=Mock(return_value=[])), None)
        self.assertEqual(empty_target.command(b'qXfer:auxv:read::0,100'), b'l')

    @unittest.skipUnless(find_spec('capstone'), 'software stepping uses Capstone')
    def test_step_returning_svc_keeps_native_stop_identity_and_cleans_up_the_point(self):
        pid, tid, pc, point = 0x10006, 0x40010001, 0x81000000, 7

        def packet(group, opcode, data=b'', result=0):
            return REPLY.pack(1, group, opcode, 0, 0, 0, result) + data

        def stop(reason, detail, thread):
            data = bytearray(100)
            struct.pack_into('<II', data, 0, 88, pid)
            struct.pack_into('<II', data, 0x44, reason, detail)
            struct.pack_into('<III', data, 88, 0, thread, 0)
            return packet(0x10, 0xc0, data)

        outcomes = (
            (stop(0x20004, point, tid), b'T05thread:40010001;', 0),
            (stop(0x20004, point, tid + 1), b'T05thread:40010002;swbreak:;', 0),
            (stop(0x30003, 0, tid), b'T0bthread:40010001;', 0),
            (stop(0x30003, 0, tid), b'T0bthread:40010001;', PROCESS_NOT_FOUND),
            (packet(0x10, 0xc8, struct.pack('<IiQ', pid, 37, 9000)), b'W25', None),
        )
        for thumb, code in ((False, bytes.fromhex('000000ef')), (True, bytes.fromhex('00df'))):
            for notice, expected, cleanup in outcomes:
                with self.subTest(thumb=thumb, reply=expected, cleanup=cleanup):
                    words = [0] * 15 + [pc, 0x30 if thumb else 0x10]
                    registers = struct.pack('<III', pid, tid, len(words)) + b''.join(
                        struct.pack('<I12x', word) for word in words)
                    replies = [packet(0x10, 0x05, registers),
                               packet(0x10, 0x11, struct.pack('<II', pid, len(code)) + code),
                               packet(0x10, 0x4b, struct.pack('<4I', pid, point, len(code) * 8, 0)),
                               notice, packet(0x20, 0x23, struct.pack('<II', pid, 0))]
                    if cleanup is not None:
                        replies.append(packet(0x10, 0x4d, result=cleanup))
                    pipe = Mock(timeout=1)
                    pipe.receive.side_effect = replies
                    target = Target(DebugPort(pipe, pid), None)
                    target.thread = tid
                    self.assertEqual(target.command(b'vCont;s'), expected)

                    requests = [call.args[0] for call in pipe.send.call_args_list]
                    header = struct.Struct('<4BI')
                    self.assertEqual([(row[1], row[2]) for row in requests],
                                     [(0x10, 4), (0x10, 0x10), (0x10, 0x4a), (0x20, 0x22)]
                                     + ([(0x10, 0x4c)] if cleanup is not None else []))
                    self.assertEqual(struct.unpack_from('<19I', requests[0], header.size),
                                     (tid, len(ARM_CORE_REGISTERS), *ARM_CORE_REGISTERS))
                    self.assertEqual(struct.unpack_from('<8I', requests[2], header.size),
                                     (32, 0, tid, pc + len(code), int(thumb), 0, 0, 0))
                    if cleanup is not None:
                        self.assertEqual(struct.unpack_from('<I', requests[-1], header.size), (point,))

    @unittest.skipUnless(find_spec('capstone'), 'software stepping uses Capstone')
    def test_step_rejects_invalid_state_or_unreadable_data_before_resuming(self):
        pc = 0x81000000
        cases = (
            (pc, 0x10, 'feffffea', 'cannot stop on the instruction'),
            (pc, 0x30, 'fee7', 'cannot stop on the instruction'),
            (pc, 0x13, '000000ef', 'Unsupported single-step.*svc'),
            (pc, 0x10, '700040e1', 'Unsupported single-step.*hvc'),
            (pc, 0x10, '700060e1', 'Unsupported single-step.*smc'),
            (pc | 2, 0x10, '0000a0e1', 'Misaligned stopped ARM'),
            (pc, 0x30, 'd0e8', 'Incomplete single-step memory'),
            (pc, 0x30, 'd0e811f0', 'Incomplete single-step memory'),
            (pc, 0x10, '00f090e5', 'Incomplete single-step memory'),
        )
        for current, cpsr, code, message in cases:
            with self.subTest(pc=current, cpsr=cpsr, code=code):
                data = bytes.fromhex(code)
                port = Mock()
                port.registers.return_value = struct.pack('<17I', 0x82000000, *([0] * 14), current, cpsr)
                port.read.side_effect = lambda address, size: data[address - pc:address - pc + size]
                target = Target(port, None)
                target.thread = 0x40010001
                with self.assertRaisesRegex(ValueError, message):
                    target.command(b's')
                port.breakpoint.assert_not_called()
                port.resume.assert_not_called()

    @unittest.skipUnless(find_spec('capstone'), 'software stepping uses Capstone')
    def test_software_step_uses_cpsr_data_order_for_saved_pc_loads_and_tables(self):
        pc, base = 0x4000, 0x5800
        cases = (('A32 LDR', False, '00f090e5', base, 4, 0x6801, (0x6800, True)),
                 ('A32 LDM', False, '008090e8', base, 4, 0x6801, (0x6800, True)),
                 ('Thumb POP', True, '00bd', base, 4, 0x6800, (0x6800, False)),
                 ('Thumb LDR.W', True, 'd0f800f0', base, 4, 0x6801, (0x6800, True)),
                 ('Thumb TBH', True, 'd0e811f0', base + 4, 2, 3, (0x400a, True)),
                 ('Thumb TBB', True, 'd0e801f0', base + 2, 1, 3, (0x400a, True)))
        for name, thumb, opcode, data_address, width, value, target in cases:
            instruction = bytes.fromhex(opcode)
            for big in (False, True):
                with self.subTest(instruction=name, big_endian=big):
                    cpsr = 0x10 | (0x20 if thumb else 0) | (0x200 if big else 0)
                    registers = struct.pack('<17I', base, 2, *([0] * 11), base, 0, pc, cpsr)
                    data = value.to_bytes(width, 'big' if big else 'little')

                    def read(address, size):
                        if pc <= address < pc + len(instruction):
                            offset = address - pc
                            return instruction[offset:offset + size]
                        self.assertEqual((address, size), (data_address, width))
                        return data

                    self.assertEqual(next_instruction(registers, read), target)

    @unittest.skipUnless(find_spec('capstone'), 'software stepping uses Capstone')
    def test_arm_step_handles_data_dependent_pc_and_load_multiple_address_modes(self):
        pc, base, target = 0x81000000, 0x81001000, 0x81002001
        registers = struct.pack('<17I', 7, base, *([0] * 13), pc, 0x10)
        for opcode, delta in ((0xe8918001, 4), (0xe9918001, 8), (0xe8118001, 0), (0xe9118001, -4)):
            with self.subTest(opcode=opcode):
                memory = {pc: opcode, base + delta: target}
                self.assertEqual(next_instruction(registers, lambda addr, size: struct.pack('<I', memory[addr])),
                                 (target & ~1, True))
        # ADD pc, pc, r0, LSL #2 reads PC+8 in ARM state.
        self.assertEqual(next_instruction(registers, lambda *_: struct.pack('<I', 0xe08ff100)),
                         (pc + 8 + 7 * 4, False))

    @unittest.skipUnless(find_spec('capstone'), 'software stepping uses Capstone')
    def test_software_step_handles_add_with_carry_ror_extend_and_thumb_pc_add(self):
        base = 0x4000
        words = [0] * 15 + [base, 0x20000010]
        words[1:3] = [0x3300, 0x53]
        self.assertEqual(next_instruction(struct.pack('<17I', *words), lambda *_: struct.pack('<I', 0xe0a1f002)),
                         (0x3354, False))
        words[2] = 0x80
        self.assertEqual(next_instruction(struct.pack('<17I', *words), lambda *_: struct.pack('<I', 0xe1a0f062)),
                         (0x80000040, False))
        with self.assertRaisesRegex(ValueError, 'Unsupported single-step'):
            next_instruction(struct.pack('<17I', *words), lambda *_: struct.pack('<I', 0xe1a0f332))
        words[2] = 2
        with self.assertRaisesRegex(ValueError, 'Misaligned ARM'):
            next_instruction(struct.pack('<17I', *words), lambda *_: struct.pack('<I', 0xe1a0f002))
        words[0] = 0x49
        words[-1] |= 0x20
        self.assertEqual(next_instruction(struct.pack('<17I', *words), lambda *_: struct.pack('<H', 0x4487)),
                         (0x404c, True))

    @unittest.skipUnless(find_spec('capstone'), 'software stepping uses Capstone')
    def test_software_step_rejects_rfe_before_installing_a_breakpoint(self):
        pc = 0x81000000
        port = Mock()
        target = Target(port, None)
        target.thread = 0x40010001
        forms = ((False, '000a3df8'), (False, '000a3df9'), (False, '000abdf8'), (False, '000abdf9'),
                 (True, 'bde900c0'), (True, '3de800c0'))
        for thumb, encoded in forms:
            with self.subTest(thumb=thumb, encoded=encoded):
                data = bytes.fromhex(encoded)
                port.registers.return_value = struct.pack('<17I', *([0] * 15), pc, 0x30 if thumb else 0x10)
                port.read.side_effect = lambda address, size: data[address - pc:address - pc + size]
                with self.assertRaisesRegex(ValueError, 'Unsupported single-step.*rfe'):
                    target.command(b's')
        port.breakpoint.assert_not_called()
        port.resume.assert_not_called()

    @unittest.skipUnless(find_spec('capstone'), 'software stepping uses Capstone')
    def test_thumb_step_follows_conditional_branch_or_fallthrough(self):
        pc = 0x81000000
        words = [0] * 15 + [pc, 0x20]

        def read(address, size):
            self.assertEqual((address, size), (pc, 2))
            return b'\x01\xd0'  # beq to PC + 6

        self.assertEqual(next_instruction(struct.pack('<17I', *words), read), (pc + 2, True))
        words[-1] |= 1 << 30
        self.assertEqual(next_instruction(struct.pack('<17I', *words), read), (pc + 6, True))

    @unittest.skipUnless(find_spec('capstone'), 'software stepping uses Capstone')
    def test_thumb_step_uses_the_saved_it_predicate_for_a_branch(self):
        pc = 0x81000000
        words = [0] * 15 + [pc, 0x20]
        # IT EQ itself advances to the first member of the block.
        self.assertEqual(next_instruction(struct.pack('<17I', *words), lambda *_: b'\x08\xbf'),
                         (pc + 2, True))
        # B +6 is unconditionally encoded when it is the last member of IT EQ.
        words[-1] |= 8 << 8
        self.assertEqual(next_instruction(struct.pack('<17I', *words), lambda *_: b'\x01\xe0'),
                         (pc + 2, True))
        words[-1] |= 1 << 30
        self.assertEqual(next_instruction(struct.pack('<17I', *words), lambda *_: b'\x01\xe0'),
                         (pc + 6, True))


if __name__ == '__main__':
    unittest.main()
