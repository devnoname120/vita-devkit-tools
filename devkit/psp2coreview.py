#!/usr/bin/env python3
"""Run PSP2CoreView commands against saved Vita core dumps."""
import argparse
from contextlib import ExitStack
from fnmatch import fnmatchcase
from hashlib import sha256
from io import BytesIO
from itertools import islice
import json
import os
from pathlib import Path
import re
from secrets import token_hex
import shlex
import shutil
import struct
import subprocess
import tempfile
import sys
import termios
import tty

from parse_core import (Core, Elf, SAVED_OBJECT_COLLECTIONS, THREAD_STATUS, Symbols,
                        decode, load_command, object_summary, saved_deadlocks, saved_objects, to_json, user_data,
                        write_gdb_core)
from core_exceptions import describe_stop, select_exception_thread
from core_fibers import saved_registers as saved_fiber_registers, write_unwind_elf
from coreview_gdb import MAX_PROPERTY_CHILDREN, MAX_STACK_FRAMES
from coreview_gdb import (WATCH_ENUM_FORMAT, WATCH_FLOAT, WATCH_INTEGER, WATCH_MEMORY, WATCH_MEMORY_GROUPS,
                          WATCH_SIGNED, WATCH_STRING,
                          dwarf_address_source, gdb_symbol_file, sdk_error_table,
                          stock_frame_sources, stock_linked_inline_scopes,
                          watch_character, watch_expression, watch_float, watch_integer, watch_memory_text,
                          watch_source_function)
from coreview_gdb import command as gdb_query_command, result as gdb_query_result
from dbgp_objects import format_sdk_table
from tm_targets import HARDWARE_ID


COMMANDS = {
    'coredump': ('load', 'target', 'delete', 'status', 'info', 'applications', 'budgets', 'devices', 'event-log', 'gpu',
                 'userdata', 'memory-coverage', 'add-sympath', 'load-symbols'),
    'process': ('status', 'external', 'files', 'memory-blocks', 'objects', 'object-summary', 'deadlock', 'heap', 'vmem',
                'load-symbols', 'analysis', 'source', 'disassembly', 'console-output', 'save-mem', 'search-memory'),
    'module': ('list', 'info', 'libraries', 'metadata'),
    'thread': ('list', 'info', 'select'),
    'fiber': ('list', 'info', 'registers', 'stack'),
    'ult': ('list', 'info', 'thread', 'fiber'),
    'stack': ('list', 'frames', 'context', 'source', 'evaluate', 'current', 'frame', 'up', 'down', 'top', 'bottom', 'auto'),
    'locals': ('list', 'info', 'item'),
    'var': ('EXPRESSION', 'info', 'children', 'child', 'pid', 'tid'),
    'registers': ('[GROUP]',),
}
SHORTCUTS = {'|': 'process status', '||': 'coredump status', '~': 'thread list',
             'lm': 'module list', 'k': 'stack list'}
ALIASES = {'tty': 'console-output', 'write-mem': 'save-mem', 'analyse': 'analysis', 'analyze': 'analysis',
           'eval': 'evaluate'}
SYSTEM_COMMANDS = ('.quit', '.exit', '.help', '.echo', '.echo-command', '.pause', '.verbose', '.chainscript')
REGISTER_ALIASES = {'sp': 'r13', 'lr': 'r14', 'pc': 'r15'}
SYSTEM_REGISTERS = ('fpexc', 'tpidruro', 'tpidrurw', 'cpacr', 'user_dacr', 'saved_control',
                    'ifsr', 'ifar', 'dfsr', 'dfar')
REGISTER_EXPRESSION = re.compile(r'^\$(?:pc|sp|lr|cpsr|fpscr|[rdsq]\d+|'
                                 + '|'.join(SYSTEM_REGISTERS) + r')\b', re.I)
NEGATIVE_ZERO_LITERAL = re.compile(r'-\s*(?:0+(?:\.0*)?|\.0+)(?:[eE][+-]?\d+)?[fFlL]?')
INSTRUCTION = re.compile(r'^\s*(=>)?\s*(0x[0-9a-f]+)(?:\s+<[^\r\n]*>)?:\s*(\S+)(?:\s+(.*))?$')
SAVED_COLLECTIONS = {
    ('coredump', 'info'): ('COREFILE_INFO', 'APP_INFO', 'SYSTEM_INFO', 'HW_INFO', 'BUILD_VER_INFO'),
    ('coredump', 'budgets'): ('BUDGET_INFO',),
    ('coredump', 'devices'): ('DEVICE_INFO', 'SYS_DEVICE_INFO'),
    ('coredump', 'gpu'): ('GPU_INFO', 'GPU_ACT_INFO'),
    ('process', 'files'): ('FILE_INFO',),
}


def unquote(text):
    if len(text) >= 2 and text[0] == text[-1] and text[0] in '\'"':
        return text[1:-1]
    return text


def arguments(text):
    return [unquote(word) for word in shlex.split(text, posix=False)]


def first_debug_frame(frames):
    return next((frame['index'] for frame in frames
                 if frame['index'] is not None and frame['has_debug_info']), 0)


def disassembly_rows(listing):
    rows = []
    for line in listing.splitlines():
        match = INSTRUCTION.match(line)
        if match:
            selected, address, opcode, operands = match.groups()
            rows.append(dict(address=int(address, 16), opcode=opcode, operands=operands or '', selected=bool(selected)))
    return rows


def number(text):
    if re.fullmatch(r'[a-fA-F0-9]+[hH]', text):
        return int(text[:-1], 16)
    if text.lower().lstrip('+-').startswith('0x'):
        return int(text, 16)
    return int(text, 10)


def register_hex(name, value, width):
    return f'{value:#0{10 if name == "fpscr" else 2 + 2 * width}x}'


def unwind_function_start(core, unwind, segment, address):
    exidx_start, exidx_end = unwind.get('exidx_start', 0), unwind.get('exidx_end', 0)
    if not 0 < exidx_start < exidx_end or (exidx_end - exidx_start) % 8:
        return None
    table = core.read(exidx_start, exidx_end - exidx_start)
    if table is None:
        return None
    candidate = None
    for offset, (relative, _) in enumerate(struct.iter_unpack('<II', table)):
        # Each EHABI index entry carries a signed PREL31 function address.
        displacement = (relative & 0x3fffffff) - (relative & 0x40000000)
        start = (exidx_start + offset * 8 + displacement) & 0xfffffffe
        if start > address:
            return candidate
        if segment['start'] <= start:
            candidate = start
    return None


def split_paths(text):
    return [Path(item.strip().strip('"')).expanduser() for item in text.split(';') if item.strip()]


def stock_corefile_version(path):
    """Read the separately installed SDK component's PE product version."""
    try:
        import pefile
    except ImportError as error:
        raise ValueError('Reading the SDK CoreFile API version requires the pefile Python package') from error
    try:
        with pefile.PE(str(path), fast_load=True) as image:
            image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']])
            descriptions = (table.entries.get(b'ProductName') for group in getattr(image, 'FileInfo', ())
                            for item in group for table in getattr(item, 'StringTable', ()))
            if b'PSP2 ProDG CoreFile API' not in descriptions:
                raise ValueError('Expected a stock PSP2 ProDG CoreFile API DLL')
            versions = {(version.ProductVersionMS, version.ProductVersionLS)
                        for version in getattr(image, 'VS_FIXEDFILEINFO', ())}
    except pefile.PEFormatError as error:
        raise ValueError(f'Cannot read SDK CoreFile API version from {path}') from error
    if len(versions) != 1:
        raise ValueError('The SDK CoreFile API DLL does not contain one product version')
    high, low = versions.pop()
    return '.'.join(str(part) for part in (high >> 16, high & 0xffff, low >> 16, low & 0xffff))


class DumpView:
    def __init__(self, scratch, output, symbol_paths, elf, mirror=None, source_paths=(), load_events=None, *,
                 sdk_load_events=None):
        self.scratch = scratch
        self.output = output
        self.mirror = mirror
        self.symbol_paths = list(symbol_paths)
        self.source_paths = [Path(path).resolve() for path in source_paths]
        self.elf = elf
        self.load_events = load_events
        self.sdk_load_events = sdk_load_events
        self.sdk_errors = {}
        self.core = None
        self.info = None
        self.target_id = None
        self.dump_targets = {}
        self.thread = 0
        self.frame = None
        self.group = None
        self.verbose = False
        self.echo = False
        self.scripts = set()
        self.symbols = []
        self.module_symbols = {}
        self.symbol_search = {}
        self.symbol_history = {}
        self.gdb_path = None
        self.gdb_threads = []
        self.gdb_unwind = {}
        self.gdb_symbol_files = {}
        self.instruction_stream = None

    def show(self, text, *, flush=False):
        print(text, file=self.output, flush=flush)
        if self.mirror is not None:
            print(text, file=self.mirror, flush=flush)

    def show_json(self, value):
        self.show(json.dumps(to_json(value), indent=2))

    def read_snapshot(self, path, target_id):
        if self.load_events is None and self.sdk_load_events is None:
            return path.read_bytes(), None
        with path.open('rb') as stream:
            size = os.fstat(stream.fileno()).st_size
            if self.sdk_load_events is not None:
                self.sdk_load_progress(target_id, path, 'stream_start', 0)
            if self.load_events is None:
                return stream.read(), None
            with BytesIO() as buffer:
                event = dict(kind='coredump_load_progress', task='LoadCoreDump',
                             hardware_id=target_id, path=str(path), total_bytes=size)
                percent = 0
                self.load_events(dict(event, percent=percent, bytes_read=0))
                while chunk := stream.read(1 << 20):
                    buffer.write(chunk)
                    size_read = buffer.tell()
                    current = min(99, size_read * 100 // max(size, 1))
                    if current > percent:
                        percent = current
                        self.load_events(dict(event, percent=percent, bytes_read=size_read))
                return buffer.getvalue(), event

    def sdk_load_progress(self, target_id, path, phase, percent, **fields):
        self.sdk_load_events(dict(kind='sdk_target_progress', task='Loading', request_id=0, phase=phase,
                                  percent=percent, hardware_id=target_id, path=str(path), **fields))

    def load_snapshot(self, path, target_id, expected_sha256=None):
        path = path.resolve()
        captured, progress = self.read_snapshot(path, target_id)
        digest = sha256(captured).hexdigest()
        if expected_sha256 is not None and digest != expected_sha256:
            raise ValueError(f'Saved dump changed after registration: {path}')
        def sdk_progress(phase, percent, **fields):
            self.sdk_load_progress(target_id, path, phase, percent, **fields)

        core = Core(captured, sdk_progress=sdk_progress if self.sdk_load_events is not None else None)
        info = decode(core)
        symbols = self.find_symbols(info)
        fault = select_exception_thread(info['threads'])
        thread = info['threads'].index(fault) if fault is not None else 0
        self.core, self.info = core, info
        self.dump_path, self.dump_sha256, self.target_id = path, digest, target_id
        self.symbols, self.module_symbols, self.symbol_search, self.symbol_history = symbols
        self.gdb_path = None
        self.gdb_threads = []
        self.gdb_unwind.clear()
        self.gdb_symbol_files.clear()
        self.instruction_stream = None
        self.thread = thread
        self.frame = None
        if expected_sha256 is None:
            self.dump_targets[target_id] = dict(hardware_id=target_id, path=str(path), sha256=digest,
                                                pid=info.get('PROCESS_INFO', {}).get('pid'))
        if progress is not None:
            self.load_events(dict(progress, percent=100, bytes_read=len(captured), total_bytes=len(captured)))
            if fault is not None:
                registers = fault['registers']
                pc = registers['r'][15] if registers else fault['pc']
                self.load_events(dict(kind='saved_core_stop', hardware_id=target_id, path=str(path),
                                      pid=info.get('PROCESS_INFO', {}).get('pid'), tid=fault['uid'],
                                      pc=pc, reason=fault['stop_reason']))

    @staticmethod
    def dump_target_id(text):
        if not HARDWARE_ID.fullmatch(text):
            raise ValueError('Expected a 32-digit hexadecimal saved target ID')
        return text.lower()

    def load(self, path, hardware_id=None):
        target_id = token_hex(16) if hardware_id is None else self.dump_target_id(hardware_id)
        if target_id in self.dump_targets:
            raise ValueError(f'Saved target {target_id} is already registered')
        self.load_snapshot(path, target_id)

    def saved_target(self, action, argument):
        if action == 'target' and not argument:
            self.show_json(dict(active=self.target_id, targets=list(self.dump_targets.values())))
            return
        target_id = self.dump_target_id(argument)
        target = self.dump_targets.get(target_id)
        if target is None:
            raise ValueError(f'No saved target with ID {target_id}')
        if action == 'delete':
            del self.dump_targets[target_id]
            if target_id == self.target_id:
                self.core = self.info = self.target_id = self.gdb_path = self.instruction_stream = None
                self.symbols, self.module_symbols, self.symbol_search, self.symbol_history = [], {}, {}, {}
                self.gdb_threads = []
                self.gdb_unwind.clear()
                self.gdb_symbol_files.clear()
            return
        if target_id != self.target_id:
            self.load_snapshot(Path(target['path']), target_id, target['sha256'])
        self.show_json(target)

    def find_symbols(self, info):
        found, module_symbols, symbol_search, symbol_history = [], {}, {}, {}
        modules = info['modules']
        if self.elf is not None and self.elf.is_file():
            matching = [m for m in modules if Path(m['name']).stem.lower() == self.elf.stem.lower()]
            candidates = matching or modules
            try:
                symbols = Symbols(self.elf, candidates)
            except (ValueError, struct.error, IndexError) as error:
                raise ValueError(f'Invalid symbol ELF {self.elf}') from error
            for module in candidates:
                if (symbols.ranges and module['segments']
                        and symbols.ranges[0][0] == module['segments'][0]['start']):
                    found.append((self.elf, symbols))
                    module_symbols[module['uid']] = self.elf
                    symbol_history[module['uid']] = [dict(path=str(self.elf), result='loaded')]
                    break
        for module in modules:
            uid = module['uid']
            if uid in module_symbols:
                continue
            name = module['name'].replace('\\', '/').rsplit('/', 1)[-1]
            names = dict.fromkeys((name, Path(name).stem + '.elf'))
            candidates = [directory / candidate for directory in self.symbol_paths for candidate in names]
            symbol_search[uid] = candidates
            attempts = symbol_history[uid] = []
            for file in candidates:
                if not file.is_file():
                    attempts.append(dict(path=str(file), result='not_found'))
                    continue
                try:
                    symbols = Symbols(file, [module])
                except (ValueError, struct.error, IndexError):
                    attempts.append(dict(path=str(file), result='invalid_elf'))
                    continue
                if symbols.ranges:
                    found.append((file, symbols))
                    module_symbols[uid] = file
                    attempts.append(dict(path=str(file), result='loaded'))
                    break
                attempts.append(dict(path=str(file), result='no_matching_segments'))
        return found, module_symbols, symbol_search, symbol_history

    def load_symbols(self):
        self.symbols, self.module_symbols, self.symbol_search, self.symbol_history = self.find_symbols(self.info)
        self.gdb_symbol_files.clear()
        self.instruction_stream = None

    def attached_thread(self):
        try:
            return self.info['threads'][self.thread]
        except IndexError as error:
            raise ValueError('No selected thread in the dump') from error

    def select(self, rows, selector, label, identity='uid'):
        by_id = selector.lower().startswith('id:')
        try:
            value = number(selector[3:] if by_id else selector)
        except ValueError:
            named = [index for index, row in enumerate(rows) if row['name'].casefold() == selector.casefold()]
            if not by_id and len(named) == 1:
                return named[0]
            if not by_id and named:
                raise ValueError(f'Multiple {label}s match {selector!r}; select a numeric ID') from None
            raise ValueError(f'No {label} matches {selector!r}') from None
        if not by_id and 0 <= value < len(rows):
            return value
        for index, row in enumerate(rows):
            if row[identity] == value:
                return index
        raise ValueError(f'No {label} matches {selector!r}')

    def select_thread(self, selector):
        if selector == '.':
            self.attached_thread()
            return
        if selector == '#':
            fault = select_exception_thread(self.info['threads'])
            if fault is None:
                raise ValueError('The dump has no faulting thread')
            self.thread = self.info['threads'].index(fault)
        else:
            self.thread = self.select(self.info['threads'], selector, 'thread')
        self.frame = None

    def gdb(self, *commands, at_frame=False, thread=None, frame=None, fiber=None):
        gdb = shutil.which('gdb-multiarch') or shutil.which('arm-vita-eabi-gdb')
        if gdb is None:
            raise ValueError('Stack and variable commands require gdb-multiarch or arm-vita-eabi-gdb')
        fiber_marker = '__PSP2COREVIEW_FIBER_READY__'
        preamble = ['set pagination off', 'set auto-load off']
        for path in reversed(self.source_paths):
            preamble.append('directory ' + json.dumps(str(path), ensure_ascii=False))
        if Path(gdb).name == 'gdb-multiarch':
            preamble.append('set osabi GNU/Linux')
        for index, (elf, symbols) in enumerate(self.symbols):
            if elf not in self.gdb_symbol_files:
                private = self.scratch / f'linked-debug-{index}.elf'
                self.gdb_symbol_files[elf] = gdb_symbol_file(elf, private)
            command = load_command(self.gdb_symbol_files[elf], symbols)
            preamble.append(command.replace('file "', 'add-symbol-file "', 1) if index else command)
        for module in self.info['modules']:
            uid = module['uid']
            if uid in self.module_symbols:
                continue
            if uid not in self.gdb_unwind:
                unwind_file = self.scratch / f"unwind-{uid:08x}.elf"
                self.gdb_unwind[uid] = unwind_file if write_unwind_elf(self.core, module, unwind_file) else None
            if self.gdb_unwind[uid] is not None:
                preamble.append(load_command(self.gdb_unwind[uid], None).replace('file "', 'add-symbol-file "', 1))
        if fiber is None:
            if self.gdb_path is None:
                self.gdb_path = self.scratch / 'core.arm'
                self.gdb_threads = write_gdb_core(self.core, self.info, self.gdb_path)
            thread = self.attached_thread() if thread is None else thread
            if thread not in self.gdb_threads:
                raise ValueError('The selected thread has no saved register state')
            index = self.gdb_threads.index(thread) + 1
            preamble += [f'core-file {self.gdb_path}', f'thread {index}']
        else:
            command = shlex.join([sys.executable, '-B', str(Path(__file__).with_name('core_fibers.py').resolve()),
                                  str(self.dump_path), self.dump_sha256, hex(fiber['address'])])
            preamble += ['set trust-readonly-sections on', f'target remote | {command}',
                         f'python import gdb; print({fiber_marker!r}) if gdb.selected_thread() else None']
        preamble.append(f'set print max-depth {10 if self.verbose else 1}')
        if at_frame:
            preamble.append(f'frame {self.current_frame() if frame is None else frame}')
        argv = [gdb, '-nx', '-batch']
        output_marker = '__PSP2COREVIEW_OUTPUT__'
        for item in [*preamble, f'echo {output_marker}\\n', *commands]:
            argv.extend(('-ex', item))
        result = subprocess.run(argv, capture_output=True, text=True, check=False,
                                env={**os.environ, 'LC_ALL': 'C'})
        before, marker, output = result.stdout.partition(output_marker + '\n')
        text = ((output if marker else before) + result.stderr).strip()
        if fiber is not None and fiber_marker not in before.splitlines():
            raise ValueError(result.stderr.strip() or 'GDB could not open the saved fiber context')
        if result.returncode:
            if self.verbose and marker:
                text = (before + text).strip()
            raise ValueError(text or f'GDB exited with status {result.returncode}')
        return text

    def default_frame(self, *, thread=None, listing=None):
        try:
            return first_debug_frame(self.frame_rows(thread=thread))
        except ValueError:
            if listing is None:
                listing = self.gdb('backtrace', thread=thread)
            frame = re.search(r'^#(\d+)\s[^\n]*\sat .+:\d+', listing, re.M)
            return int(frame[1]) if frame else 0

    def current_frame(self, frames=None, *, listing=None):
        if self.frame is None:
            self.frame = self.default_frame(listing=listing) if frames is None else first_debug_frame(frames)
        return self.frame

    def gdb_query(self, mode, *, thread=None, fiber=None, **params):
        if params.get('sdk_text') or params.get('indirect_hex'):
            ranges = []
            for segment in sorted(self.core.unique_segments(), key=lambda item: item.address):
                start, end = segment.address, segment.address + len(segment.data)
                if ranges and start <= ranges[-1][1]:
                    ranges[-1] = (ranges[-1][0], max(ranges[-1][1], end))
                elif start < end:
                    ranges.append((start, end))
            params['saved_ranges'] = ranges
        output = self.gdb(gdb_query_command(mode, **params), at_frame=mode != 'frames', thread=thread, fiber=fiber)
        return gdb_query_result(output)

    def module_at(self, address):
        address &= ~1
        for module in self.info['modules']:
            for segment in module['segments']:
                if segment['start'] <= address < segment['start'] + segment['size']:
                    return module, segment
        return None, None

    def linked_symbol_pc(self, module, address):
        path = self.module_symbols.get(module.get('uid'))
        pc = address & ~1
        delta = next((bias for elf, symbols in self.symbols if elf == path
                      for start, end, bias in symbols.ranges if start <= pc < end), None)
        return path, address + delta if delta is not None else None

    def sdk_unwind_function_name(self, address):
        module, segment = self.module_at(address)
        if module is not None:
            start = unwind_function_start(self.core, module['unwind'], segment, address & ~1)
            if start is not None:
                return f'function_starting_at_0x{start:08X}'
        return None

    def module_frame_support(self, module):
        sections = {}
        path = self.module_symbols.get(module['uid'])
        if path:
            try:
                with path.open('rb') as stream:
                    header = stream.read(18)
                sections = Elf(path, struct.unpack_from('<H', header, 16)[0]).sections
            except (OSError, ValueError, struct.error):
                pass
        debug = any(sections[name].size for name in ('.debug_info', '.zdebug_info') if name in sections)
        if sections.get('.ARM.exidx') and sections['.ARM.exidx'].size:
            return debug, True
        unwind = module.get('unwind', {})
        start, end = (unwind.get('exidx_' + field, 0) for field in ('start', 'end'))
        table = unwind.get('extab_start', 0), unwind.get('extab_end', 0)
        captured = (0 < start < end and self.core.read(start, end - start) is not None
                    and (table[0] == table[1] or 0 < table[0] < table[1]
                         and self.core.read(table[0], table[1] - table[0]) is not None))
        return debug, captured

    def linked_inline_frame(self, frame, module, scopes, *, return_address):
        path, linked = self.linked_symbol_pc(module, frame['pc'])
        if linked is None:
            return None
        if path not in scopes:
            scopes[path] = stock_linked_inline_scopes(path)
        pc = linked & ~1
        matches = [(name, lines) for start, end, name, lines in scopes[path]
                   if start <= pc < end and (not return_address or pc != start)]
        if len(matches) != 1:
            return None
        name, lines = matches[0]
        slide = frame['pc'] - linked
        source = next((dict(filename=filename, local_file=None, line=line,
                            pc_start=begin + slide, pc_end=end + slide)
                       for begin, end, filename, line in lines if begin <= pc < end), None)
        return dict(index=None, pc=frame['pc'], frame_type='INLINE_FRAME', function=name,
                    source=source, flags=0, annotation=None, has_debug_info=True,
                    has_source_line=source is not None, module=frame['module'],
                    sdk_function_name='[Inline Function] ' + name)

    def frame_rows(self, *, thread=None, fiber=None):
        frames = self.gdb_query('frames', thread=thread, fiber=fiber)
        support = {}
        scopes = {}
        extra_inline = 0
        rows = []
        warned = fiber is not None
        for count, frame in enumerate(frames, 1):
            frame_type = frame.get('frame_type')
            module, segment = self.module_at(frame['pc']) if frame['pc'] is not None else (None, None)
            debug, unwind = False, False
            if module is not None:
                uid = module['uid']
                if uid not in support:
                    support[uid] = self.module_frame_support(module)
                debug, unwind = support[uid]
                frame['module'] = dict(self.module_details(module), segment=segment['index'],
                                       offset=(frame['pc'] & ~1) - segment['start'])
            previous = frames[count - 2] if count > 1 else {}
            has_inline = (previous.get('frame_type') == 'INLINE_FRAME'
                          and previous.get('pc') == frame['pc'])
            if (fiber is None and debug and not has_inline and frame_type == 'NORMAL_FRAME'
                    and frame['source'] is None and count + extra_inline < MAX_STACK_FRAMES):
                inline = self.linked_inline_frame(frame, module, scopes, return_address=count > 1)
                if inline is not None:
                    rows.append(dict(inline, sdk_index=len(rows)))
                    extra_inline += 1
            if frame_type == 'INLINE_FRAME' and frame['function']:
                frame['sdk_function_name'] = '[Inline Function] ' + frame['function']
            frame.update(sdk_index=len(rows), flags=0, annotation=None,
                         has_debug_info=debug, has_source_line=frame['source'] is not None)
            rows.append(frame)
            if count + extra_inline == MAX_STACK_FRAMES:
                rows.append(dict(index=None, sdk_index=len(rows), flags=1, has_debug_info=False,
                                 annotation='The number of frames has been limited for performance reasons.'))
                break
            if not warned and not (debug or unwind):
                annotation = ('[Frames below may be incorrect and/or missing, no symbols loaded for '
                              + module['name'] + ']') if module else '[Frames below may be incorrect and/or missing]'
                rows.append(dict(index=None, sdk_index=len(rows), flags=1, has_debug_info=False, annotation=annotation))
                warned = True
        return rows

    def stack_frames(self):
        frames = self.frame_rows()
        selected = self.current_frame(frames)
        for frame in frames:
            frame['selected'] = frame['index'] == selected
        self.show_json(dict(count=len(frames), frames=frames))

    def fiber(self, action, argument):
        rows = self.info.get('FIBER_INFO', [])
        if not isinstance(rows, list):
            raise ValueError('The saved fiber note could not be decoded')
        if action == 'list' and not argument:
            self.show_json(dict(count=len(rows), fibers=rows))
            return
        if action == 'list' or not argument:
            raise ValueError('Use fiber list or fiber info|registers|stack SELECTOR')
        fiber = rows[self.select(rows, unquote(argument), 'fiber', 'address')]
        if action == 'info':
            self.show_json(fiber)
            return
        if fiber['state'] == 1:
            thread = next((thread for thread in self.info['threads'] if thread['uid'] == fiber['thread']), None)
            if thread is None or not thread['registers']:
                raise ValueError('The running fiber has no saved worker registers')
            if action == 'registers':
                self.show_json(dict(thread=thread['uid'], registers=thread['registers']))
            else:
                rows = self.frame_rows(thread=thread)
                self.show_json(dict(fiber=fiber['address'], thread=thread['uid'], count=len(rows), frames=rows))
            return
        registers = saved_fiber_registers(fiber)
        if action == 'registers':
            self.show_json(registers)
            return
        frames = self.frame_rows(fiber=fiber)
        resume = frames[0] if frames else None
        if resume is not None:
            # The stock fiber view uses an annotation in place of the
            # initial suspended context. Keep the decoded resume PC too.
            frames[0] = dict(index=None, sdk_index=0, flags=1, has_debug_info=False,
                             annotation='[suspended, LRT : 0x0000]')
        self.show_json(dict(fiber=fiber['address'], resume_address=registers['lr'], thread_return_address=None,
                            resume_frame=resume, count=len(frames), frames=frames))

    def ult(self, action, argument):
        rows = self.info.get('ULT_INFO', [])
        if not isinstance(rows, list):
            raise ValueError('The saved ULT note could not be decoded')
        fields = arguments(argument)
        required = {'list': 0, 'info': 1, 'thread': 2, 'fiber': 2}[action]
        if len(fields) != required:
            raise ValueError('Use ult list, ult info RUNTIME, or ult thread|fiber RUNTIME THREAD')
        if action == 'list':
            self.show_json(dict(count=len(rows), runtimes=rows))
            return
        runtime = rows[self.select(rows, fields[0], 'ULT runtime', 'address')]
        if action == 'info':
            self.show_json(runtime)
            return
        threads = runtime['threads']
        thread = threads[self.select(threads, fields[1], 'ULThread', 'address')]
        if action == 'thread':
            self.show_json(thread)
            return
        fibers = self.info.get('FIBER_INFO', [])
        if not isinstance(fibers, list):
            raise ValueError('The saved fiber note could not be decoded')
        address = thread['fiber']
        matches = [fiber for fiber in fibers if address and fiber['address'] == address]
        if len(matches) != 1:
            raise ValueError('No unique saved fiber for the selected ULThread')
        self.show_json(matches[0])

    def local_source_file(self, filename, local_file):
        recorded = filename.replace('\\', '/')
        candidates = []
        if local_file:
            candidates.append(Path(local_file))
        basename = Path(recorded).name
        relative = not recorded.startswith('/') and not re.match(r'^[A-Za-z]:', recorded)
        for directory in self.source_paths:
            if relative and basename != recorded:
                candidates.append(directory / recorded)
            candidates.append(directory / basename)
        path = next((candidate for candidate in candidates if candidate.is_file()), None)
        return str(path) if path is not None else None

    def process_source(self, argument):
        fields = arguments(argument)
        if len(fields) != 1:
            raise ValueError('Expected process source ADDRESS')
        address = self.address(fields[0])
        if not 0 <= address <= 0xffffffff:
            raise ValueError('A source lookup requires a 32-bit address')
        module, _ = self.module_at(address)
        path, linked = self.linked_symbol_pc(module, address) if module is not None else (None, None)
        source = dwarf_address_source(path, linked) if linked is not None else None
        if source is not None:
            local = self.local_source_file(source['filename'], source['filename'])
            source = dict(source, local_file=local, file_available=local is not None)
        self.show_json(dict(address=address, source=source))

    def stack_document(self, *, sdk_text=False):
        location = self.gdb_query('source')
        if location is None:
            raise ValueError('The selected frame has no source-line information')
        local = self.local_source_file(location['filename'], location['local_file'])
        resolved = dict(location, local_file=local, file_available=local is not None,
                        document=dict(filename=location['filename'], local_file=local))
        if sdk_text:
            frames = self.frame_rows()
            selected = self.current_frame(frames)
            for index, frame in enumerate(frames):
                if frame['index'] != selected:
                    continue
                # The preceding inline row distinguishes its physical caller.
                context = frames[max(0, index - 1):index + 1]
                source = self.sdk_stack_sources(context).get(frame['sdk_index'])
                if source is not None:
                    resolved['sdk_source'] = source
                break
        return resolved

    def stack_source(self, argument):
        fields = arguments(argument)
        sdk_text = fields[:1] == ['--sdk-text']
        if sdk_text:
            fields = fields[1:]
        if len(fields) not in (0, 2):
            raise ValueError('Expected stack source [--sdk-text] [FIRST COUNT]')
        location = self.stack_document(sdk_text=sdk_text)
        focus = location.get('sdk_source', location)['line']
        first, count = map(number, fields) if fields else (max(1, focus - 5), 10)
        if first < 1 or not 0 <= count <= 10000:
            raise ValueError('Source lines are one-based and a query can read up to 10,000 lines')
        lines = []
        if location['local_file'] is not None:
            with Path(location['local_file']).open(encoding='utf-8-sig', errors='replace') as stream:
                lines = [dict(line=index, text=line.rstrip('\n'))
                         for index, line in enumerate(islice(stream, first - 1, first - 1 + count), first)]
        self.show_json(dict(location, first=first, count=len(lines), lines=lines))

    def stack(self, action, argument):
        if action == 'evaluate':
            fields = argument.split(None, 1)
            if fields and fields[0] == '--sdk-text':
                if len(fields) == 1:
                    raise ValueError('Expected stack evaluate --sdk-text EXPRESSION')
                self.show_property_value(self.value_property(fields[1], sdk_text=True), sdk_text=True)
            else:
                self.evaluate(argument, frame_registers=True)
            return
        if action == 'list':
            listing = self.gdb('backtrace')
            marker = f'#{self.current_frame(listing=listing)}'
            self.show(re.sub(rf'(?m)^{re.escape(marker)}(?=\s)', '* ' + marker, listing))
            return
        if action == 'frames':
            self.stack_frames()
            return
        if action == 'context':
            if argument not in ('', '--sdk-text'):
                raise ValueError('Expected stack context [--sdk-text]')
            self.show_json(self.stack_document(sdk_text=bool(argument)))
            return
        if action == 'source':
            self.stack_source(argument)
            return
        if action == 'current' or action == 'frame' and not argument:
            self.show(self.gdb(f'frame {self.current_frame()}'))
            return
        if action == 'frame' and argument.startswith('sdk:'):
            index = number(argument[4:])
            rows = self.frame_rows()
            if not 0 <= index < len(rows):
                raise ValueError(f'Unavailable SDK stack index {index}')
            row = rows[index]
            if row['index'] is None:
                self.show_json(row)
                return
            argument = str(row['index'])
        listing = self.gdb('backtrace')
        frames = [int(n) for n in re.findall(r'^#(\d+)\s', listing, re.M)]
        if not frames:
            raise ValueError('No stack frames were reconstructed')
        current = self.current_frame(listing=listing)
        next_frame = {'up': current + 1, 'down': current - 1,
                      'top': 0, 'bottom': max(frames)}.get(action)
        if action == 'frame':
            next_frame = int(argument, 0)
        elif action == 'auto':
            next_frame = self.default_frame(listing=listing)
        if next_frame not in frames:
            raise ValueError(f'Unavailable stack frame {next_frame}')
        self.frame = next_frame
        self.show(self.gdb(f'frame {self.frame}'))

    def register_groups(self):
        regs = self.attached_thread()['registers']
        if regs is None:
            raise ValueError('The selected thread has no saved registers')
        core = {f'r{i}': word for i, word in enumerate(regs['r'])}
        core['cpsr'] = regs['cpsr']
        groups = [('core', 4, core)]
        if regs['d']:
            vfp = {f'd{i}': word for i, word in enumerate(regs['d'])}
            vfp['fpscr'] = regs['fpscr']
            groups.append(('vfp', 8, vfp))
        system = {name: regs[name] for name in SYSTEM_REGISTERS if regs.get(name) is not None}
        if system:
            groups.append(('system', 4, system))
        return groups

    def registers(self, selector):
        groups = self.register_groups()
        if not selector:
            self.show(f'{len(groups)} register groups')
            return
        group = next((group for index, group in enumerate(groups)
                      if selector.lower() in (str(index), group[0])), None)
        if group is None:
            raise ValueError('The selected register group was not saved')
        _, width, registers = group
        self.show_json({name: register_hex(name, value, width) for name, value in registers.items()})

    def evaluate(self, expression, *, frame_registers=False):
        expression = unquote(expression)
        if not expression:
            raise ValueError('Supply a variable expression')
        if watch_expression(expression)[1] is not None:
            self.show_property_value(self.value_property(expression))
            return
        selector = expression.lower()
        if selector in ('pid', 'tid'):
            value = self.info.get('PROCESS_INFO', {}).get('pid') if selector == 'pid' else self.attached_thread()['uid']
            self.show(hex(value) if value is not None else '<unknown>')
            return
        if REGISTER_EXPRESSION.fullmatch(expression):
            name = REGISTER_ALIASES.get(selector[1:], selector[1:])
            if frame_registers and re.fullmatch(r'r(?:[0-9]|1[0-5])', name):
                register = next((alias for alias, raw in REGISTER_ALIASES.items() if raw == name), name)
                self.show(register_hex(name, self.address(f'${register}') & 0xffffffff, 4))
                return
            for _, width, fields in self.register_groups():
                if name in fields:
                    self.show(register_hex(name, fields[name], width))
                    return
        self.show(self.gdb('print ' + expression, at_frame=True))

    def show_property_value(self, row, *, sdk_text=False):
        value = row['value']
        if value is not None and row.get('format') in WATCH_STRING:
            value = json.dumps(value, ensure_ascii=False)
        self.show(value if value is not None else '<unavailable>')

        def show_children(children):
            for child in children:
                value = child['value'] if child['value'] is not None else '<unavailable>'
                self.show(f"  {child['name']}: {value}")

        show_children(row['children'])
        total = row['child_count']
        shown = len(row['children'])
        if not row['available'] or shown >= total:
            return
        if sdk_text and 'format' not in row:
            for first in range(shown, total, MAX_PROPERTY_CHILDREN):
                count = min(total - first, MAX_PROPERTY_CHILDREN)
                page = self.gdb_query('children', expression=row['name'], first=first, count=count, sdk_text=True)
                if page['count'] != total or page['first'] != first or len(page['children']) != count:
                    raise ValueError('The saved property children changed during rendering')
                show_children(page['children'])
            return
        self.show(f'  {total - shown} more children (use var children)')

    def watch_string(self, address, encoding, *, extent=None):
        data = bytearray()
        expected = address
        limit = 1 << 32 if extent is None else address + extent
        for start, block in self.core.memory_chunks(address, limit):
            if start != expected:
                break
            text, end, _ = block.tobytes().partition(b'\0')
            data.extend(text)
            if end:
                return data.decode(encoding, errors='replace')
            expected += len(block)
        if extent is not None and expected == limit:
            return data.decode(encoding, errors='replace')
        raise ValueError(f'No complete saved string at {address:#010x}')

    def watch_utf8_property(self, expression, specifier, radix):
        row = self.gdb_query('watch-utf8', expression=expression)
        row['format'] = specifier
        if 'scalar' in row:
            row['value'] = watch_character(row.pop('scalar'), row.pop('character_signed'), radix)
            row['format'] = 'c'
        elif 'string_address' in row:
            address, extent = row.pop('string_address'), row.pop('string_extent')
            index = row.pop('first_index')
            signed, type_ = row.pop('character_signed'), row.pop('character_type')
            row['value'] = self.watch_string(address, WATCH_STRING[specifier], extent=extent)
            count = row['child_count'] if extent is None else min(row['child_count'], extent)
            for offset in range(min(count, MAX_PROPERTY_CHILDREN)):
                char_address = address + offset
                raw = self.core.read(char_address, 1)
                value = watch_character(raw[0], signed, radix) if raw is not None else None
                row['children'].append(dict(index=offset, name='*' if index is None else f'[{index + offset}]',
                                            type=type_, address=char_address, value=value,
                                            available=raw is not None, child_count=0, children=[]))
        return row

    def watch_utf16_property(self, expression, radix):
        row = self.gdb_query('watch-utf16', expression=expression)
        row['format'] = 'su'
        if not row['available']:
            return row
        address, extent = row.pop('string_address'), row.pop('string_extent')
        first = row.pop('first_index')
        type_ = row.pop('character_type')
        row.pop('character_signed')
        row['type'] = row['type'].replace(' *', '*').replace(' [', '[')
        if not address:
            row.update(value='<Bad Ptr>', child_count=0)
            return row

        limit = address + min(400, extent) if extent is not None else address + 400
        parts = []
        expected = address
        for start, block in self.core.memory_chunks(address, limit):
            if start != expected:
                break
            parts.append(block)
            expected += len(block)
        data = b''.join(parts)
        units = [number for number, in struct.iter_unpack('<H', data[:len(data) & ~1])]
        if not units:
            raise ValueError(f'No saved wide-string units at {address:#010x}')
        terminator = units.index(0) if 0 in units else None
        length = len(units) if terminator is None else terminator
        text = data[:length * 2].decode('utf-16-le')
        row['value'] = '"' + text + ('...' if terminator is None else '"')
        for offset, number in enumerate(units[:min(row['child_count'], MAX_PROPERTY_CHILDREN)]):
            value = f'0x{number:04X}' if radix == 16 else str(number)
            available = not 0xd800 <= number <= 0xdfff
            if number and available:
                value += f" L'{chr(number)}'"
            row['children'].append(dict(index=offset, name='*' if first is None else f'[{first + offset}]',
                                        type=type_, address=address + offset * 2,
                                        value=value if available else None, available=available,
                                        child_count=0, children=[]))
        return row

    def watch_stacktrace(self, value, *, no_auto_expand=False):
        address = value & 0xffffffff
        text = f'0x{address:08x}'
        if no_auto_expand:
            return text
        module, _ = self.module_at(address)
        if module is None:
            return text
        path, linked = self.linked_symbol_pc(module, address)
        function = watch_source_function(path, linked) if linked is not None else None
        function = function or self.sdk_unwind_function_name(address)
        return f"{text} {{{module['name']}!{function}}}" if function is not None else text

    def value_property(self, argument, radix=10, *, sdk_text=False, no_auto_expand=False):
        expression, specifier = watch_expression(unquote(argument), sdk_text=sdk_text)
        if specifier is None:
            presentation = {'sdk_text': True} if sdk_text else {}
            if no_auto_expand:
                presentation['no_auto_expand'] = True
            row = self.gdb_query('value', expression=expression, depth=1, radix=radix, **presentation)
            reference = row.pop('sdk_function', None)
            if reference is None or reference[0] == 0 or no_auto_expand:
                return row
            address, parameters = reference
            module, _ = self.module_at(address & ~1)
            if module is None:
                return row
            path, linked = self.linked_symbol_pc(module, address)
            if linked is not None:
                function = watch_source_function(path, linked, parameters=parameters, include_line=False)
                if function is not None:
                    row['value'] += f' {{{function}}}'
            return row
        if specifier in ('s', 's8'):
            return self.watch_utf8_property(expression, specifier, radix)
        if specifier == 'su':
            return self.watch_utf16_property(expression, radix)
        scalar = 'float' if specifier in WATCH_FLOAT else 'integer'
        if specifier in WATCH_SIGNED:
            scalar = 'signed_integer'
        elif specifier == 'c':
            scalar = 'character'
        elif specifier in WATCH_STRING:
            scalar = 'character_or_pointer'
        presentation = {'enum_format': specifier} if sdk_text and specifier in WATCH_ENUM_FORMAT else {}
        if sdk_text and specifier == 'x':
            presentation['indirect_hex'] = True
        row = self.gdb_query('value', expression=expression, depth=0, radix=radix, scalar=scalar, **presentation)
        row['format'] = specifier
        if row.pop('indirect_formatted', False) or not row['available'] or row.pop('enum_formatted', False):
            return row
        value, size, pointer = row.pop('scalar'), row.pop('byte_size'), row.pop('pointer')
        if specifier in WATCH_INTEGER:
            row['value'] = watch_integer(value, size, specifier)
            if specifier == 'hr':
                matches = self.sdk_errors.get(value & 0xffffffff, ())
                if matches:
                    row['error_codes'] = matches
                    row['value'] = f"{matches[0]['name']} ({row['value']})"
        elif specifier in WATCH_FLOAT:
            if row.pop('float_bits', False):
                bits = (value & ((1 << (size * 8)) - 1)).to_bytes(size, 'little')
                value, = struct.unpack({2: '<e', 4: '<f', 8: '<d'}[size], bits)
            elif value == 0 and NEGATIVE_ZERO_LITERAL.fullmatch(expression.strip()):
                # GDB can canonicalize a negated floating-point zero literal.
                value = -0.0
            row['value'] = watch_float(value, WATCH_FLOAT[specifier], specifier)
        elif specifier == 'c':
            row['value'] = watch_character(value, row.pop('character_signed'), radix)
        elif specifier == 'stacktrace':
            row['value'] = self.watch_stacktrace(value, no_auto_expand=no_auto_expand)
        elif specifier in WATCH_STRING:
            if not pointer:
                row['value'] = watch_character(value, row.pop('character_signed'), radix, number_only=no_auto_expand)
                row['format'] = 'c'
                return row
            row['value'] = self.watch_string(value, WATCH_STRING[specifier])
            first = self.core.read(value, 1)
            if first is not None:
                character = first.decode('cp1252', errors='replace')
                with_code = f'{int.from_bytes(first, "little", signed=True)} {character!r}'
                row['children'] = [dict(index=0, name='*', type='char', address=value, value=with_code,
                                        available=True, child_count=0, children=[])]
                row['child_count'] = 1
        else:
            data = b''
            limit = value + (64 if specifier == 'ma' else 16)
            if specifier in WATCH_MEMORY_GROUPS:
                limit = min(limit, 1 << 32) if 0 <= value < 1 << 32 else value
            for start, part in self.core.memory_chunks(value, limit):
                if start != value + len(data):
                    break
                data += part
            if specifier in WATCH_MEMORY_GROUPS:
                row['value'] = watch_memory_text(value, data, specifier)
                return row
            if len(data) != 16:
                raise ValueError(f'No complete saved floating-point memory range at {value:#010x}')
            layout, precision = WATCH_MEMORY[specifier]
            numbers = ', '.join(watch_float(item, precision) for item in struct.unpack(layout, data))
            row['value'] = f'0x{value:08X} {numbers}'
        return row

    def property_children(self, action, argument):
        fields = arguments(argument)
        if action == 'child':
            if len(fields) != 2:
                raise ValueError('Expected var child EXPRESSION INDEX')
            self.show_json(self.gdb_query('child', expression=fields[0], first=number(fields[1])))
            return
        if len(fields) not in (1, 3):
            raise ValueError('Expected var children EXPRESSION [FIRST COUNT]')
        first, count = map(number, fields[1:]) if len(fields) == 3 else (0, MAX_PROPERTY_CHILDREN)
        if not 0 <= count <= MAX_PROPERTY_CHILDREN:
            raise ValueError(f'Property queries can return up to {MAX_PROPERTY_CHILDREN} children per page')
        self.show_json(self.gdb_query('children', expression=fields[0], first=first, count=count))

    def address(self, expression):
        try:
            return number(expression)
        except ValueError:
            text = self.gdb(f'printf "__psp2_value__=%llx\\n", (unsigned long long)({expression})', at_frame=True)
            value = re.search(r'^__psp2_value__=([0-9a-fA-F]+)$', text, re.M)
            if value is None:
                raise ValueError(f'Cannot evaluate {expression!r} as a memory address') from None
            return int(value[1], 16)

    def save_memory(self, argument, directory):
        fields = arguments(argument)
        replace = bool(fields and fields[0] == '--replace')
        if replace:
            fields.pop(0)
        if len(fields) not in (2, 3):
            raise ValueError('Expected process save-mem [--replace] FILE BEGIN [END|lSIZE]')
        output, start = directory / fields[0], self.address(fields[1])
        if len(fields) == 2:
            end = start + 0x4000
        elif re.fullmatch(r'l[0-9a-fhx]+', fields[2], re.I):
            end = start + self.address(fields[2][1:])
        else:
            end = self.address(fields[2])
        if not 0 <= start < end <= 1 << 32:
            raise ValueError('Invalid saved memory range')
        at = start
        with tempfile.TemporaryDirectory(dir=output.parent, prefix='.psp2mem-') as scratch:
            staged = Path(scratch) / 'range.bin'
            with os.fdopen(os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
                for segment in sorted(self.core.segments, key=lambda entry: entry.address):
                    stop = min(end, segment.address + len(segment.data))
                    if segment.address <= at < stop:
                        stream.write(memoryview(segment.data)[at - segment.address:stop - segment.address])
                        at = stop
                    if at == end:
                        break
                if at != end:
                    raise ValueError(f'Memory at {at:#010x} is absent from the dump')
            if replace:
                os.replace(staged, output)
            else:
                os.link(staged, output)
        self.show(f'Wrote {end - start} bytes to {output}')

    def module_details(self, module):
        uid = module['uid']
        symbols = self.module_symbols.get(uid)
        return dict(module, symbol_file=str(symbols) if symbols else None,
                    symbol_search_paths=[str(candidate) for candidate in self.symbol_search.get(uid, ())],
                    symbol_search_history=self.symbol_history.get(uid, []))

    def module_info(self, argument):
        modules = self.info['modules']
        selectors = arguments(argument)
        if not selectors:
            raise ValueError('Expected one or more module selectors')
        for selector in selectors:
            if '*' in selector or '?' in selector:
                matches = [module for module in modules if fnmatchcase(module['name'].lower(), selector.lower())]
                if not matches:
                    raise ValueError(f'No module matches {selector!r}')
            else:
                matches = [modules[self.select(modules, selector, 'module')]]
            for module in matches:
                self.show_json(self.module_details(module))

    def sdk_process(self):
        if self.info is None:
            self.show('No core file loaded.')
            return None
        process = self.info.get('PROCESS_INFO', {})
        if 'pid' not in process:
            self.show('No active process.')
            return None
        return process

    def sdk_status(self, group):
        process = self.sdk_process()
        if process is None:
            return
        path = process.get('path', '')
        if group == 'coredump':
            rows = [('Path',), (path,)]
        else:
            rows = [('ID', 'Name', 'Path'), (f"0x{process['pid']:X}", process.get('name', ''), path)]
        self.show(format_sdk_table(rows, pad_right=True, pad_last=False))

    def sdk_threads(self):
        if self.sdk_process() is None:
            return
        threads = self.info['threads']
        rows = [('', '#', 'ID', 'Name', 'Location')]
        fault = select_exception_thread(threads)
        pcs = [thread['registers']['r'][15] if thread['registers'] else (thread['pc'] or thread['entry'])
               for thread in threads]
        names = {pc: name for _, symbols in reversed(self.symbols)
                 for pc, name in symbols.lookup(pcs).items() if name and name != '??'}
        for index, (thread, pc) in enumerate(zip(threads, pcs)):
            mark = '*' if index == self.thread else '#' if thread is fault else ''
            location = names.get(pc) or self.sdk_unwind_function_name(pc) or f'0x{pc:X}'
            rows.append((mark, str(index), f"0x{thread['uid']:X}", thread['name'], location))
        self.show(format_sdk_table(rows, pad_right=True, pad_last=False))

    def sdk_modules(self):
        if self.sdk_process() is None:
            return
        rows = [('#', 'ID', 'Name', 'Load Address', 'Size', 'Symbols')]
        for index, module in enumerate(self.info['modules']):
            symbols = self.module_symbols.get(module['uid'])
            rows.append((str(index), str(module['uid']), module['name'],
                         f"0x{module['load_address']:016X}", f"0x{module['span_size']:08X}",
                         str(symbols) if symbols else ''))
        self.show(format_sdk_table(rows, pad_right=True, pad_last=False))

    def sdk_stack_sources(self, frames):
        requests = {}
        previous = {}
        for frame in frames:
            source, module, pc = frame.get('source'), frame.get('module'), frame.get('pc')
            if source is not None and module is not None and pc is not None:
                path, linked = self.linked_symbol_pc(module, pc)
                if linked is not None:
                    basename = source['filename'].replace('\\', '/').rsplit('/', 1)[-1]
                    inline = frame.get('frame_type') == 'INLINE_FRAME'
                    inline_child = previous.get('frame_type') == 'INLINE_FRAME' and previous.get('pc') == pc
                    older = (frame.get('index') or 0) > 0
                    requests.setdefault(path, {})[frame['sdk_index']] = (linked & ~1, basename,
                                                                         inline, inline_child, older)
            previous = frame
        sources = {}
        for path, locations in requests.items():
            sources.update(stock_frame_sources(path, locations))
        return sources

    def sdk_stack(self):
        if self.sdk_process() is None:
            return
        if not 0 <= self.thread < len(self.info['threads']):
            self.show('No thread selected.')
            return
        frames = self.frame_rows()
        selected = self.current_frame(frames)
        sources = self.sdk_stack_sources(frames)
        rows = [('', '#', 'Address', 'Function')]
        for frame in frames:
            index = str(frame['sdk_index'])
            if frame['flags'] & 1:
                rows.append(('', index, '', frame['annotation']))
                continue
            pc = frame['pc']
            address = f'0x{pc:X}' if pc is not None else ''
            module = frame.get('module')
            function = frame.get('sdk_function_name') or frame['function']
            if not function and module is not None and pc is not None:
                function = self.sdk_unwind_function_name(pc)
            if not function:
                function = f'0x{pc:016X}' if pc is not None else ''
            if module is not None:
                function = module['name'] + '!' + function
            source = sources.get(frame['sdk_index'], frame['source'])
            if source is not None:
                function += f" @ {source['filename']}({source['line']})"
            rows.append(('*' if frame['index'] == selected else '', index, address, function))
        self.show(format_sdk_table(rows, pad_right=True, pad_last=False))

    def saved_info(self, notes):
        recorded = {name: self.info[name] for name in notes if name in self.info}
        if len(notes) == 1 and recorded:
            self.show_json(recorded[notes[0]])
        elif recorded:
            self.show_json(recorded)
        else:
            raise ValueError(f"The dump did not save {', '.join(notes)}")

    def saved_memory_coverage(self):
        segments = self.core.segments
        declared = sum(segment.file_size if segment.file_size is not None else len(segment.data)
                       for segment in segments)
        coverage = dict(segments=len(segments), recorded_bytes=sum(len(segment.data) for segment in segments),
                        declared_file_bytes=declared)
        summary_note = self.core.note('SUMMARY_INFO')
        summary = self.info.get('SUMMARY_INFO')
        memory = None
        if isinstance(summary, list) and summary_note is not None and int.from_bytes(summary_note[:4], 'little') == 17:
            levels = {0x4002: 'mini', 0x4003: 'full'}
            memory = [dict(level=levels[row['type']], native_type=row['type'],
                           planned_bytes=row['size'], written_bytes=row['saved'])
                      for row in summary if row['type'] in levels]
        self.show_json(dict(pt_load=coverage, native_summary=memory))

    def saved_event_log(self, argument, directory):
        from xml.etree.ElementTree import ParseError

        from event_schema import EventSchema

        if not argument:
            self.saved_info(('EVENT_LOG_INFO',))
            return
        fields = arguments(argument)
        if len(fields) != 2 or fields[0] != '--schema':
            raise ValueError('Expected coredump event-log [--schema FILE]')
        log = self.info.get('EVENT_LOG_INFO')
        if log is None:
            raise ValueError('The dump did not save EVENT_LOG_INFO')
        if 'error' in log:
            self.show_json(log)
            return
        try:
            schema = EventSchema((directory / fields[1]).read_bytes())
        except (ParseError, LookupError, ValueError) as error:
            raise ValueError(f'Invalid Event Viewer schema: {error}') from error
        events = []
        for row in log['events']:
            try:
                decoded = schema.decode_payload(row['category'], row['type'], row['payload'], 'cp1252')
            except (LookupError, ValueError, RecursionError) as error:
                decoded = dict(decode_error=str(error))
            events.append({**row, **decoded})
        self.show_json(dict(log, events=events))

    def export_saved_bytes(self, payload, output):
        with tempfile.NamedTemporaryFile(dir=output.parent, prefix='.psp2-export-') as staged:
            staged.write(payload)
            staged.flush()
            os.link(staged.name, output)
        self.show(f"Wrote {len(payload)} bytes to {output}")

    def saved_userdata(self, argument, directory):
        data = self.core.note('USER_INFO')
        if data is None:
            raise ValueError('The dump did not save USER_INFO')
        payload = user_data(data)
        if argument:
            self.export_saved_bytes(payload, directory / unquote(argument))
        else:
            self.show_json(dict(size=len(payload), data_hex=payload.hex()))

    def saved_process_collection(self, note, argument, label, identity):
        if not argument:
            self.saved_info((note,))
            return
        selectors = arguments(argument)
        if len(selectors) != 1:
            raise ValueError(f'Expected one {label} selector')
        rows = self.info.get(note)
        if not isinstance(rows, list):
            raise ValueError(f'The dump has no readable {note} collection')
        selector = selectors[0]
        if selector.casefold().startswith('pid:'):
            pid = number(selector[4:])
            matches = [row for row in rows if row.get('pid') == pid]
            if not matches:
                raise ValueError(f'No {label} matches {selector!r}')
            if len(matches) > 1:
                raise ValueError(f'Multiple {label} records match {selector!r}; select an index')
            self.show_json(matches[0])
        else:
            self.show_json(rows[self.select(rows, selector, label, identity)])

    def saved_object_info(self, argument):
        selectors = arguments(argument)
        if len(selectors) > 2:
            raise ValueError('Expected process objects [COLLECTION [INDEX|id:ID|NAME]]')
        if not selectors:
            collections = {name: saved_objects(self.info, name) for name in SAVED_OBJECT_COLLECTIONS}
            self.show_json({name: dict(count=len(rows), objects=rows) for name, rows in collections.items()})
            return
        collection = next((name for name in SAVED_OBJECT_COLLECTIONS
                           if name.casefold() == selectors[0].casefold()), None)
        if collection is None:
            raise ValueError(f'Unknown saved object collection {selectors[0]!r}')
        rows = saved_objects(self.info, collection)
        if len(selectors) == 2:
            identity = 'address' if collection.startswith('Ult') else 'uid'
            self.show_json(rows[self.select(rows, selectors[1], 'object', identity)])
        else:
            self.show_json(dict(collection=collection, count=len(rows), objects=rows))

    def saved_libraries(self, argument):
        if 'LIBRARY_INFO' not in self.info:
            raise ValueError('The dump did not save LIBRARY_INFO')
        libraries = self.info['LIBRARY_INFO']
        if argument and isinstance(libraries, list):
            modules = self.info['modules']
            module = modules[self.select(modules, unquote(argument), 'module')]
            libraries = [library for library in libraries if library['module'] == module['uid']]
        self.show_json(libraries)

    def saved_module_metadata(self, argument, directory):
        args = arguments(argument)
        if len(args) not in (1, 2):
            raise ValueError('Expected module metadata SELECTOR [OUTPUT]')
        modules = self.info['modules']
        module = modules[self.select(modules, args[0], 'module')]
        records = self.info.get('META_DATA_INFO')
        if not isinstance(records, list):
            raise ValueError('The dump has no readable META_DATA_INFO')
        record = next((row for row in records if row['module'] == module['uid']), None)
        if record is None:
            raise ValueError(f"No recorded debugger metadata for {module['name']}")
        if len(args) == 1:
            self.show_json(record)
            return
        self.export_saved_bytes(record['data'], directory / args[1])

    def analysis(self):
        thread = select_exception_thread(self.info['threads'])
        if thread is None:
            self.show('The dump has no saved threads.')
            return
        registers = thread['registers']
        pc = registers['r'][15] if registers else thread['pc']
        reason = thread['stop_reason']
        module, _ = self.module_at(pc) if pc is not None else (None, None)
        modules = self.info['modules']
        primary = next((item for item in modules if item.get('path')), modules[0] if modules else {})
        instruction = None
        thumb = None
        if pc is not None and reason in (0x20004, 0x30003):
            from core_disassembly import CodeMemory
            try:
                memory = CodeMemory(self.core, self.symbols)
                instruction, _ = memory.read(pc & ~1, 4)
            except (OSError, ValueError):
                pass
            else:
                if registers:
                    thumb = bool(registers['cpsr'] & 0x20)
                elif pc & 1:
                    thumb = True
                else:
                    region = memory.region(pc)
                    if region and region.mode in ('arm', 'thumb'):
                        thumb = region.mode == 'thumb'
        exception = describe_stop(reason, pc, (module or primary).get('name', ''), instruction, thumb)
        if exception['code'] != reason:
            exception['raw_code'] = reason
        self.show('Exception')
        self.show_json(dict(thread=thread['uid'], name=thread['name'], pc=pc, **exception))
        if module:
            self.show('Faulting module')
            self.show_json(self.module_details(module))
        self.show('Stack')
        try:
            listing = self.gdb('backtrace', thread=thread)
            self.show(listing)
        except ValueError as error:
            self.show(str(error))
            return
        frame = self.default_frame(thread=thread, listing=listing)
        self.show('Source')
        try:
            self.show(self.gdb('list', at_frame=True, thread=thread, frame=frame))
        except ValueError as error:
            self.show(str(error))
        self.show('Disassembly')
        try:
            rows, from_elf = self.disassembly(thread=thread, frame=frame)
            if from_elf:
                self.show('Disassembly from the symbol ELF')
            self.print_disassembly(rows)
        except ValueError as error:
            self.show(str(error))

    def disassembly(self, *, thread=None, frame=None):
        """Match Core View's five-instruction look-back within the selected function."""
        attempts = [()]
        if self.symbols:
            attempts.append(('set trust-readonly-sections on',))
        for initial in attempts:
            try:
                rows = disassembly_rows(self.gdb(*initial, 'disassemble', at_frame=True,
                                                 thread=thread, frame=frame))
                for index, row in enumerate(rows):
                    if row['selected']:
                        return rows[max(0, index - 5):index + 5], bool(initial)
            except ValueError:
                # A symbol may be absent or the function may extend into uncaptured memory.
                pass
            try:
                rows = disassembly_rows(self.gdb(*initial, 'x/10i $pc', at_frame=True, thread=thread, frame=frame))
                if rows:
                    return rows, bool(initial)
            except ValueError:
                pass
        raise ValueError('No disassembly available at the selected stack frame')

    def print_disassembly(self, rows):
        for row in rows:
            prefix = '=>' if row['selected'] else '  '
            self.show(f'{prefix} {row["address"]:#010x}:\t{row["opcode"]}\t{row["operands"]}')

    def disassembly_stream(self, argument):
        from core_disassembly import CodeMemory, DisassemblyStream

        operation, *fields = arguments(argument)
        operation = operation.lower()
        mapping_only = operation == 'open' and fields[:1] == ['--mapping-only']
        if mapping_only:
            fields = fields[1:]
        if operation == 'open' and len(fields) <= 2:
            address = self.address(fields[0]) if fields else None
            mode = fields[1].lower() if len(fields) == 2 else None
            if mode is not None and mode not in ('arm', 'thumb'):
                raise ValueError('Expected ARM or Thumb instruction mode')
            if address is None and self.frame not in (None, 0):
                frames = self.gdb_query('frames')
                if not 0 <= self.frame < len(frames):
                    raise ValueError('The selected frame has no saved PC')
                address = frames[self.frame]['pc']
            else:
                threads = self.info['threads']
                thread = threads[self.thread] if 0 <= self.thread < len(threads) else {}
                registers = thread.get('registers')
                pc = registers['r'][15] if registers else thread.get('pc') or thread.get('entry')
                if address is None:
                    address = pc
                if registers and address == (pc & ~1) and mode is None:
                    mode = 'thumb' if registers['cpsr'] & 0x20 else 'arm'
            if address is None:
                raise ValueError('Supply an address or select a thread with a saved PC')
            memory = CodeMemory(self.core, self.symbols, mapping_only=mapping_only)
            self.instruction_stream = DisassemblyStream(memory, address, mode)
            self.show_json(dict(address=self.instruction_stream.address))
            return
        if operation in ('read', 'backwards', 'forwards', 'address'):
            stream = self.instruction_stream
            if stream is None:
                raise ValueError('Open a saved disassembly stream first')
            if operation == 'read' and len(fields) <= 1:
                self.show_json(stream.read(number(fields[0]) if fields else 10))
                return
            if operation == 'backwards' and len(fields) == 1:
                self.show_json(dict(address=stream.move_backwards(number(fields[0]))))
                return
            if operation == 'forwards' and len(fields) == 1:
                self.show_json(dict(address=stream.move_forwards(number(fields[0]))))
                return
            if operation == 'address' and not fields:
                self.show_json(dict(address=stream.address))
                return
        raise ValueError('Expected disassembly open [--mapping-only] [ADDRESS [arm|thumb]], read [COUNT], '
                         'backwards COUNT, forwards COUNT or address')

    def help(self, argument):
        fields = arguments(argument.lower())
        if not fields:
            for group, actions in COMMANDS.items():
                self.show(f'{group}  ' + ' | '.join(actions))
            self.show(' '.join(SYSTEM_COMMANDS))
            self.show('Shortcuts  | || ~ lm k ?EXPRESSION $EXPRESSION $registers')
            return
        group = 'coredump' if fields[0] == 'corefile' else fields[0]
        if group in SYSTEM_COMMANDS and len(fields) == 1:
            self.show(group)
        elif group in COMMANDS and len(fields) == 1:
            self.show(f'{group}  ' + ' | '.join(COMMANDS[group]))
        elif group in COMMANDS and len(fields) == 2 and fields[1] in COMMANDS[group]:
            formats = {('process', 'save-mem'): ' [--replace] FILE BEGIN [END|lSIZE]',
                       ('process', 'search-memory'): ' [-s N] [-t] [-u b|w|d|q] BEGIN END|lSIZE PATTERN...',
                       ('process', 'disassembly'): (' [open [--mapping-only] [ADDRESS [arm|thumb]] | read [COUNT] |'
                                                    ' backwards COUNT | forwards COUNT | address]'),
                       ('process', 'status'): ' [--sdk-text]',
                       ('process', 'source'): ' ADDRESS',
                       ('coredump', 'status'): ' [--sdk-text]',
                       ('coredump', 'event-log'): ' [--schema FILE]',
                       ('coredump', 'userdata'): ' [OUTPUT]',
                       ('coredump', 'applications'): ' [INDEX|id:APPID|pid:PID|NAME]',
                       ('process', 'external'): ' [INDEX|pid:PID|NAME]',
                       ('process', 'memory-blocks'): ' [INDEX|id:UID|NAME]',
                       ('process', 'objects'): ' [COLLECTION [INDEX|id:ID|NAME]]',
                       ('process', 'heap'): (' [view|check|bins] [MSPACE_ADDRESS] |'
                                             ' --sdk-text [view|check|both] [MSPACE_ADDRESS]'),
                       ('thread', 'select'): ' INDEX|id:ID|NAME|.|#', ('module', 'info'): ' SELECTOR ...',
                       ('thread', 'list'): ' [--sdk-text]', ('module', 'list'): ' [--sdk-text]',
                       ('fiber', 'info'): ' INDEX|id:ADDRESS|NAME', ('fiber', 'registers'): ' SELECTOR',
                       ('fiber', 'stack'): ' SELECTOR',
                       ('ult', 'info'): ' RUNTIME', ('ult', 'thread'): ' RUNTIME THREAD',
                       ('ult', 'fiber'): ' RUNTIME THREAD',
                       ('module', 'metadata'): ' SELECTOR [OUTPUT]', ('module', 'libraries'): ' [SELECTOR]',
                       ('stack', 'context'): ' [--sdk-text]', ('stack', 'source'): ' [--sdk-text] [FIRST COUNT]',
                       ('locals', 'info'): ' [DEPTH]',
                       ('locals', 'item'): ' INDEX',
                       ('var', 'info'): ' [--sdk-text [--no-auto-expand]] [--radix 10|16] EXPRESSION',
                       ('var', 'children'): ' EXPRESSION [FIRST COUNT]', ('var', 'child'): ' EXPRESSION INDEX',
                       ('stack', 'list'): ' [--sdk-text]', ('stack', 'evaluate'): ' [--sdk-text] EXPRESSION',
                       ('coredump', 'load'): ' [--hardware-id ID] FILE', ('coredump', 'target'): ' [ID]',
                       ('coredump', 'delete'): ' ID'}
            self.show(' '.join(fields) + formats.get((group, fields[1]), ''))
        else:
            raise ValueError('Unknown PSP2CoreView help topic')

    def execute(self, group, rest, directory):
        tokens = rest.split(None, 1)
        action = tokens[0].lower() if tokens else ''
        action = ALIASES.get(action, action)
        argument = tokens[1].strip() if len(tokens) == 2 else ''
        if group == 'coredump' and action == 'load':
            if not argument:
                raise ValueError('Supply a core dump filename')
            if argument.split(None, 1)[0] == '--hardware-id':
                fields = arguments(argument)
                if len(fields) != 3:
                    raise ValueError('Expected coredump load --hardware-id ID FILE')
                self.load(directory / fields[2], fields[1])
            else:
                self.load(directory / unquote(argument))
            return
        if group == 'coredump' and action in ('target', 'delete'):
            self.saved_target(action, argument)
            return
        if group == 'coredump' and action == 'add-sympath':
            self.symbol_paths.extend(directory / path for path in split_paths(argument))
            return
        if action == 'status' and group in ('coredump', 'process') and argument == '--sdk-text':
            self.sdk_status(group)
            return
        if action == 'list' and argument == '--sdk-text':
            render = {'thread': self.sdk_threads, 'module': self.sdk_modules, 'stack': self.sdk_stack}.get(group)
            if render is not None:
                render()
                return
        if self.info is None:
            raise ValueError('Load a coredump first')
        if action == 'load-symbols' and group in ('coredump', 'process'):
            self.load_symbols()
        elif group == 'coredump' and action == 'status':
            self.show(self.info.get('PROCESS_INFO', {}).get('path', '<unknown>'))
        elif group == 'coredump' and action == 'userdata':
            self.saved_userdata(argument, directory)
        elif group == 'coredump' and action == 'memory-coverage':
            if argument:
                raise ValueError('Expected coredump memory-coverage')
            self.saved_memory_coverage()
        elif group == 'coredump' and action == 'event-log':
            self.saved_event_log(argument, directory)
        elif (group, action) in SAVED_COLLECTIONS:
            self.saved_info(SAVED_COLLECTIONS[group, action])
        elif group == 'coredump' and action == 'applications':
            self.saved_process_collection('APP_LIST_INFO', argument, 'application', 'app_id')
        elif group == 'process' and action == 'external':
            self.saved_process_collection('EXTNL_PROC_INFO', argument, 'external process', 'pid')
        elif group == 'process' and action == 'memory-blocks':
            self.saved_process_collection('MEM_BLK_INFO', argument, 'memory block', 'uid')
        elif group == 'process' and action == 'objects':
            self.saved_object_info(argument)
        elif group == 'process' and action == 'object-summary':
            if argument:
                raise ValueError('process object-summary takes no arguments')
            self.show(object_summary(self.info))
        elif group == 'process' and action == 'deadlock':
            if argument:
                raise ValueError('process deadlock takes no arguments')
            self.show_json(saved_deadlocks(self.info))
        elif group == 'process' and action == 'heap':
            from core_heap import heap_report, mspace_address
            from core_heap_text import SDK_HEAP_MODES, heap_sdk_text

            fields = arguments(argument)
            sdk_text = bool(fields and fields[0] == '--sdk-text')
            if sdk_text:
                fields.pop(0)
            modes = SDK_HEAP_MODES if sdk_text else ('view', 'check', 'bins')
            mode = 'both' if sdk_text else 'view'
            if fields and fields[0].lower() in modes:
                mode = fields.pop(0).lower()
            if len(fields) > 1:
                raise ValueError('Expected process heap [view|check|bins] [MSPACE_ADDRESS]'
                                 ' or process heap --sdk-text [view|check|both] [MSPACE_ADDRESS]')
            address = mspace_address(fields[0], allow_zero=sdk_text) if fields else None
            libraries = self.info.get('LIBRARY_INFO')
            if sdk_text:
                self.show(heap_sdk_text(self.core, libraries, address, mode=mode).removesuffix('\n'))
            else:
                self.show_json(heap_report(self.core, libraries, address, check=mode == 'check', bins=mode == 'bins'))
        elif group == 'process' and action == 'status':
            self.show_json(self.info.get('PROCESS_INFO', {}))
        elif group == 'process' and action == 'vmem':
            self.show_json([dict(address=segment.address, size=len(segment.data), flags=segment.flags,
                                 mapped_size=segment.memory_size, recorded_size=segment.file_size,
                                 permissions=''.join(letter if segment.flags & bit else '-'
                                                     for letter, bit in zip('rwx', (4, 2, 1))))
                            for segment in self.core.segments])
        elif group == 'process' and action == 'analysis':
            self.analysis()
        elif group == 'process' and action == 'source':
            self.process_source(argument)
        elif group == 'process' and action == 'disassembly':
            if argument:
                self.disassembly_stream(argument)
            else:
                rows, from_elf = self.disassembly()
                self.show_json(dict(source='symbol ELF' if from_elf else 'dump', instructions=rows))
        elif group == 'process' and action == 'save-mem':
            self.save_memory(argument, directory)
        elif group == 'process' and action == 'search-memory':
            from debug_memory import search_saved_memory

            pid = self.info.get('PROCESS_INFO', {}).get('pid')
            self.show_json(search_saved_memory(self.core, pid, arguments(argument), resolve=self.address))
        elif group == 'process' and action == 'console-output':
            outputs = [self.info.get(name) for name in ('TTY_INFO', 'TTY_INFO2')]
            saved = list(dict.fromkeys(text for text in outputs if isinstance(text, str) and text))
            self.show('\n'.join(text.rstrip('\n') for text in saved) if saved else 'No console output was saved.')
        elif group == 'thread' and action == 'list':
            fault = select_exception_thread(self.info['threads'])
            for index, row in enumerate(self.info['threads']):
                mark = '*' if index == self.thread else '#' if row is fault else ' '
                pc = row['registers']['r'][15] if row['registers'] else (row['pc'] or row['entry'])
                state = THREAD_STATUS.get(row['status'] & 0xffff, f'{row["status"]:#x}')
                self.show(f'{mark} {index}: {row["uid"]:#010x} {row["name"]} {pc:#010x} '
                          f'state={state} priority={row["priority"]} affinity={row["affinity"]:#x}')
        elif group == 'thread' and action == 'select':
            self.select_thread(argument)
        elif group == 'thread' and action == 'info':
            rows = self.info['threads']
            row = rows[self.select(rows, unquote(argument), 'thread')] if argument else self.attached_thread()
            self.show_json(row)
        elif group == 'fiber' and action in COMMANDS['fiber']:
            self.fiber(action, argument)
        elif group == 'ult' and action in COMMANDS['ult']:
            self.ult(action, argument)
        elif group == 'module' and action == 'list':
            for index, row in enumerate(self.info['modules']):
                self.show(f'{index}: {row["uid"]:#010x} {row["name"]} {row["load_address"]:#010x}')
        elif group == 'module' and action == 'info':
            self.module_info(argument)
        elif group == 'module' and action == 'libraries':
            self.saved_libraries(argument)
        elif group == 'module' and action == 'metadata':
            self.saved_module_metadata(argument, directory)
        elif group == 'stack' and action in COMMANDS['stack']:
            self.stack(action, argument)
        elif group == 'locals' and action == 'list':
            self.show(self.gdb('info locals', at_frame=True))
        elif group == 'locals' and action == 'info':
            depth = number(argument) if argument else 1
            if not 0 <= depth <= 3:
                raise ValueError('Locals depth must be between 0 and 3')
            values = self.gdb_query('locals', depth=depth)
            self.show_json(dict(count=len(values), variables=values))
        elif group == 'locals' and action == 'item':
            if not argument:
                raise ValueError('Expected locals item INDEX')
            self.show_json(self.gdb_query('local', index=number(argument), depth=1))
        elif group == 'var' and action == 'info':
            radix = 10
            option = argument.split(None, 1)
            sdk_text = bool(option and option[0] == '--sdk-text')
            if sdk_text:
                argument = option[1] if len(option) == 2 else ''
            option = argument.split(None, 1)
            no_auto_expand = bool(sdk_text and option and option[0] == '--no-auto-expand')
            if no_auto_expand:
                argument = option[1] if len(option) == 2 else ''
            fields = argument.split(None, 2)
            if fields and fields[0] == '--radix':
                if len(fields) != 3 or fields[1] not in ('10', '16'):
                    raise ValueError('Expected var info --radix 10|16 EXPRESSION')
                _, base, argument = fields
                radix = int(base)
            if not argument:
                raise ValueError('Expected var info EXPRESSION')
            self.show_json(self.value_property(argument, radix, sdk_text=sdk_text, no_auto_expand=no_auto_expand))
        elif group == 'var' and action in ('children', 'child'):
            self.property_children(action, argument)
        elif group == 'registers':
            self.registers(rest)
        elif group == 'var':
            self.evaluate(rest)
        else:
            raise ValueError(f'Unknown PSP2CoreView command {group} {action}')

    def run(self, line, directory):
        line = line.strip()
        if not line or line.startswith(('#', '//')):
            return True
        if self.echo:
            self.show(line)
        tokens = line.split(None, 1)
        group = tokens[0].lower()
        rest = tokens[1].strip() if len(tokens) == 2 else ''
        if group in ('q', 'quit', 'exit', '.quit', '.exit'):
            return False
        if group == '.chainscript':
            if not rest:
                raise ValueError('Expected .chainscript FILENAME')
            return self.script(directory / unquote(rest))
        if group == '.help':
            self.help(rest)
            return True
        if group == '.echo':
            message = ' '.join(arguments(rest))
            if message.lower() in ('on', 'off'):
                self.echo = message.lower() == 'on'
            else:
                self.show(message)
            return True
        if group in ('.echo-command', '.verbose'):
            rest = rest.lower()
            if rest not in ('', 'on', 'off'):
                raise ValueError(f'Expected {group} on or off')
            attr = 'echo' if group == '.echo-command' else 'verbose'
            setattr(self, attr, rest == 'on' if rest else not getattr(self, attr))
            return True
        if group == '.pause':
            if rest:
                raise ValueError('.pause takes no arguments')
            if sys.stdin.isatty():
                fd = sys.stdin.fileno()
                saved = termios.tcgetattr(fd)
                try:
                    tty.setcbreak(fd, termios.TCSANOW)
                    self.show('Press a key to continue.', flush=True)
                    reply = sys.stdin.read(1)
                finally:
                    termios.tcsetattr(fd, termios.TCSANOW, saved)
            else:
                self.show('Press Enter to continue.', flush=True)
                reply = sys.stdin.readline()
            if not reply:
                raise ValueError('.pause reached the end of standard input')
            return True
        if group in SHORTCUTS:
            group, action = SHORTCUTS[group].split(None, 1)
            rest = f'{action} {rest}' if rest else action
        elif group == 'corefile':
            group = 'coredump'
        elif group == '$registers':
            group = 'registers'
        elif group.startswith('?'):
            group, rest = 'stack', 'evaluate ' + line[1:].lstrip()
        elif group.startswith('$'):
            group, rest = 'var', line if REGISTER_EXPRESSION.match(line) else line[1:].strip()
        elif group not in COMMANDS and self.group is not None:
            group, rest = self.group, line
        self.execute(group, rest, directory)
        self.group = group
        return True

    def script(self, path):
        path = path.resolve()
        if path in self.scripts:
            raise ValueError(f'Recursive script {path}')
        self.scripts.add(path)
        try:
            for number, line in enumerate(path.read_text(encoding='utf-8-sig').splitlines(), 1):
                try:
                    if not self.run(line, path.parent):
                        return False
                except ValueError as error:
                    raise ValueError(f'{path}:{number}: {error}') from error
            return True
        finally:
            self.scripts.remove(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dumpfile', type=Path, nargs='?')
    parser.add_argument('--hardware-id', help='32-digit hexadecimal saved target ID for the initial dump')
    parser.add_argument('--progress', action='store_true', help='write saved-load progress and stop events to stderr as JSON lines')
    parser.add_argument('--sdk-progress', action='store_true',
                        help='write verified SDK stream and ELF progress phases to stderr')
    parser.add_argument('--script', type=Path)
    parser.add_argument('--sympath', type=split_paths, default=[])
    parser.add_argument('--source-path', type=Path, action='append', default=[],
                        help='search this local directory for source files')
    parser.add_argument('--elf', type=Path, help='exact program ELF for symbols')
    parser.add_argument('--sdk-error-table', type=Path, help='error_table.csv from the SDK for Watch hr formatting')
    parser.add_argument('-o', '--outfile', type=Path)
    parser.add_argument('-q', action='store_true', help='exit after executing the script')
    parser.add_argument('-v', '--version', action='store_true', help='print the repository revision and exit')
    parser.add_argument('--sdk-corefile-api', type=Path, help='include this SDK DLL\'s version in --version')
    args = parser.parse_args()
    if args.hardware_id is not None and args.dumpfile is None:
        parser.error('--hardware-id requires a core dump')
    if args.sdk_corefile_api is not None and not args.version:
        parser.error('--sdk-corefile-api requires --version')
    if args.version:
        sdk_version = stock_corefile_version(args.sdk_corefile_api) if args.sdk_corefile_api is not None else None
        git = shutil.which('git')
        revision = ''
        if git:
            result = subprocess.run([git, 'describe', '--always', '--dirty'], cwd=Path(__file__).resolve().parents[1],
                                    capture_output=True, text=True, check=False)
            if result.returncode == 0:
                revision = result.stdout.strip()
        print(f'psp2coreview {revision or "source revision unavailable"}')
        if sdk_version is not None:
            print(f'psp2corefileapi Version : {sdk_version}')
        return
    with ExitStack() as stack:
        scratch = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='psp2coreview-')))
        mirror = stack.enter_context(args.outfile.open('x')) if args.outfile else None
        def load_event(event):
            print(json.dumps(event), file=sys.stderr, flush=True)

        view = DumpView(scratch, sys.stdout, args.sympath, args.elf, mirror, args.source_path,
                        load_event if args.progress else None, sdk_load_events=load_event if args.sdk_progress else None)
        if args.sdk_error_table is not None:
            view.sdk_errors = sdk_error_table(args.sdk_error_table)
        if args.dumpfile:
            view.load(args.dumpfile, args.hardware_id)
        if args.script and not view.script(args.script):
            return
        if not args.q and (args.script is None or sys.stdin.isatty()):
            for line in sys.stdin:
                if not view.run(line, Path.cwd()):
                    break


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, EOFError) as error:
        sys.exit(f'psp2coreview: {error}')
