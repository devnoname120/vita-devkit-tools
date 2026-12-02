"""Adapter over psp2_core_parse and psp2_gpucrash_parse for Vita DevKit tools.

All .psp2dmp / .spsp2dmp container reading (gzip, encrypted FACECS containers,
ELF32 program headers, PT_LOAD segments, PT_NOTE records) and standard Vita
note decoding are delegated directly to the submoduled ``psp2_core_parse`` and
``psp2_gpucrash_parse`` packages. This module projects those decoded objects
into the views needed by PSP2CoreView, GDB core export, Target Manager reports,
crash_server, heapdump, and fiber serving, plus ARM ELF symbol helpers.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from typing import Optional
import zlib

_REPO_ROOT = Path(__file__).resolve().parents[1]
for _extra in (
    _REPO_ROOT / 'profile',
    _REPO_ROOT / 'third_party' / 'psp2_core_parse',
    _REPO_ROOT / 'third_party' / 'psp2_gpucrash_parse',
):
    if _extra.is_dir() and str(_extra) not in sys.path:
        sys.path.insert(0, str(_extra))

from psp2_core_parse.core import CoreDump, ParseError, _decompress_gzip
from psp2_core_parse.execution import (
    ModuleInfo,
    ProcessInfo,
    StackInfo,
    ThreadInfo,
    ThreadRegisterInfo,
)
from psp2_core_parse.kernel import PARSERS as KERNEL_PARSERS
from psp2_core_parse.metadata import NOTE_TYPE_NAMES, SummaryInfo
from psp2_core_parse.spsp2dmp import MAGIC as SPSP2DMP_MAGIC, decrypt_container
from psp2_core_parse import support as core_support
from psp2_core_parse.tty import TtyInfo
from psp2_gpucrash_parse.activity import GpuActivityInfo
from psp2_gpucrash_parse.gpu import GpuInfo
from psp2_gpucrash_parse.registers import RegisterDatabase

from core_exceptions import select_exception_thread
from core_libraries import decode_libraries
from dbgp import STOP_SIGNALS
from dbgp_objects import (
    MEMORY_BLOCK,
    OBJECT_SUMMARY_TYPES,
    SDK_WAIT_TYPES,
    deadlock_cycles,
    extended_wait_detail,
    format_object_summary,
    memory_block,
)
from elf32 import Elf


# SceThreadStatus (psp2/kernel/threadmgr.h).
THREAD_STATUS = {
    1: 'running', 2: 'ready', 4: 'standby', 8: 'waiting', 16: 'dormant',
    32: 'deleted', 64: 'dead', 128: 'stagnant', 256: 'suspended',
}

NOTE_TYPES = {
    **NOTE_TYPE_NAMES,
    0x100e: 'VPL_INFO',
    0x100f: 'FPL_INFO',
    0x1012: 'THREAD_EVENT_HANDLER_INFO',
}

# Target Manager ISyncPrimitiveInfo and ISyncPrimitiveInfo2 collections with saved notes.
SAVED_OBJECT_COLLECTIONS = {
    'Semaphores': 'SEMAPHORE_INFO',
    'Events': 'EVENTFLAG_INFO',
    'Mutexes': 'MUTEX_INFO',
    'LightWeightMutexes': 'LWMUTEX_INFO',
    'VariableLengthPools': 'VPL_INFO',
    'FixedLengthPools': 'FPL_INFO',
    'MessagePipes': 'MESG_PIPE_INFO',
    'Callbacks': 'CALLBACK_INFO',
    'ThreadEventHandlers': 'THREAD_EVENT_HANDLER_INFO',
    'RWLocks': 'RWLOCK_INFO',
    'ConditionalVariables': 'CONDVAR_INFO',
    'LightWeightConditionalVariables': 'LWCONDVAR_INFO',
    'Timers': 'TIMER_INFO',
    'SimpleEvents': 'SMPL_EVENT_INFO',
    'UltSemaphores': 'ULT_SEMA_INFO',
    'UltMutexes': 'ULT_MUTEX_INFO',
    'UltQueueDataResourcePools': 'ULT_Q_POOL_INFO',
    'UltWaitingQueueResourcePools': 'ULT_WQPOOL_INFO',
    'UltQueues': 'ULT_QUEUE_INFO',
    'UltRWLocks': 'ULT_RWLOCK_INFO',
    'UltConditionalVariables': 'ULT_COND_INFO',
}

DEVICE_OWNER_FIELDS = (
    ('exclusive_sound_pid', 'pid'), ('main_audio_pid', 'pid'), ('background_audio_pid', 'pid'),
    ('voice_audio_pid', 'pid'), ('audio_input_pid', 'pid'), ('back_port_owner_pid', 'pid'),
    ('input_owner_pid', 'pid'), ('bluetooth_remote_controller_app_id', 'app_id'),
    ('shell_pid', 'pid'), ('active_app_id', 'app_id'), ('display_owner_0', 'pid'),
    ('display_owner_1', 'pid'), ('system_chat_app_id', 'app_id'), ('background_render_app_id', 'app_id'),
)
DEVICE_OWNER_PID_LISTS = ('rendering_pids', 'touch_pids')

_GPU_REGISTER_DB: Optional[RegisterDatabase] = None


def _gpu_db() -> RegisterDatabase:
    global _GPU_REGISTER_DB
    if _GPU_REGISTER_DB is None:
        _GPU_REGISTER_DB = RegisterDatabase.load()
    return _GPU_REGISTER_DB


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from('<I', data, offset)[0]


def _s32(value: int) -> int:
    return value - 0x100000000 if value >= 0x80000000 else value


def _s64(low: int, high: int) -> int:
    value = low | (high << 32)
    return value - (1 << 64) if value >= (1 << 63) else value


def _c_string(data: bytes, offset: int, size: int, *, encoding: str = 'utf-8') -> str:
    return data[offset:offset + size].split(b'\0', 1)[0].decode(encoding, errors='replace')


def _words(data: bytes) -> list[int]:
    return list(struct.unpack_from('<%dI' % (len(data) // 4), data))


@dataclass
class Note:
    name: str
    type: int
    data: bytes


@dataclass
class Segment:
    address: int
    data: bytes
    flags: int
    memory_size: Optional[int] = None
    file_size: Optional[int] = None


def parse_core_dump_bytes(raw: bytes | bytearray | memoryview, path: Path = Path('<memory>')) -> CoreDump:
    """Parse raw .psp2dmp / .spsp2dmp bytes using psp2_core_parse.CoreDump."""
    raw_bytes = bytes(raw)
    issues = []
    payload = raw_bytes
    encryption = None
    if raw_bytes.startswith(SPSP2DMP_MAGIC):
        payload, encryption = decrypt_container(raw_bytes, issues)
    compressed = payload.startswith(b'\x1f\x8b')
    if compressed:
        image, compression_complete = _decompress_gzip(payload, issues)
        if not image:
            gzip_err = next((item for item in issues if item.code == 'gzip-error'), None)
            if gzip_err is not None:
                raise zlib.error(gzip_err.message)
    else:
        image, compression_complete = payload, True
    dump = CoreDump._from_elf(path, raw_bytes, image, compressed, compression_complete, issues)
    dump.encryption = encryption
    if dump.elf_type != 4 or dump.machine != 40:
        raise ValueError('not a little-endian ARM ELF32 core dump')
    return dump


class Core:
    """Thin compatibility view around ``psp2_core_parse.CoreDump``."""

    def __init__(self, raw, *, include_segments: bool = True, sdk_progress=None, path: Path = Path('<memory>')):
        self.dump = parse_core_dump_bytes(raw, path=path)
        self.issues = list(self.dump.issues)
        self.complete = self.dump.complete
        self.notes = [
            Note(n.name or NOTE_TYPES.get(n.note_type, hex(n.note_type)), n.note_type, n.description)
            for n in self.dump.notes
        ]
        self.segments = (
            [Segment(s.virtual_address, s.data, s.flags, s.memory_size, s.file_size) for s in self.dump.loads]
            if include_segments else []
        )
        self.by_name: dict[str, Note] = {}
        for note in self.notes:
            self.by_name.setdefault(note.name, note)
        if sdk_progress is not None and self.complete:
            sdk_progress('stream_complete', 50)
            sdk_progress('program_headers', 100)

    def note(self, name: str) -> Optional[bytes]:
        note = self.by_name.get(name)
        return note.data if note else None

    def read(self, address: int, size: int) -> Optional[bytes]:
        for segment in self.segments:
            if segment.address <= address and address + size <= segment.address + len(segment.data):
                start = address - segment.address
                return segment.data[start:start + size]
        return None

    def memory_chunks(self, begin: int, end: int):
        """Iterate captured intervals in address order without duplicate bytes."""
        for segment in sorted(self.segments, key=lambda row: row.address):
            start = max(begin, segment.address)
            stop = min(end, segment.address + len(segment.data))
            if start < stop:
                yield start, memoryview(segment.data)[start - segment.address:stop - segment.address]
                begin = stop
            if begin == end:
                break

    def unique_segments(self):
        seen = set()
        for segment in self.segments:
            key = (segment.address, len(segment.data))
            if key not in seen:
                seen.add(key)
                yield segment


# Execution projections (backed by psp2_core_parse.execution)


def _unwind_from_words(four_words) -> dict[str, int]:
    return dict(zip(('exidx_start', 'exidx_end', 'extab_start', 'extab_end'), four_words))


def decode_process(data: bytes) -> dict:
    proc = ProcessInfo.parse(data)
    w30 = proc.producer_words_0x30
    w44 = proc.producer_words_0x44
    result = {
        'pid': proc.process_id,
        'flags': proc.process_flags,
        'name': proc.name,
        'cpu_affinity': w30[1],
        'entry': w30[2],
        'fingerprint': w30[3],
        'parent_pid': proc.parent_process_id,
        'stop_reason': w44[1],
        'stop_reason_detail': w44[2],
        'path': proc.path,
        'words': _words(data[8:]),
    }
    if len(proc.footer_words) == 4:
        result['unwind'] = _unwind_from_words(proc.footer_words)
    if proc.accounting_value is not None:
        result['process_time_us'] = None if proc.accounting_value == 0xffffffffffffffff else proc.accounting_value
    return result


def module_version_string(version: int, sdk_version: int) -> str:
    sdk = f'{sdk_version >> 24:x}.{(sdk_version >> 12) & 0xfff:03x}' if sdk_version else 'Unavailable'
    return f'{version >> 8}.{version & 0xff} (SDK {sdk})'


def decode_modules(core: Core) -> list[dict]:
    data = next((note.data for note in core.notes if note.type == 0x1005), None)
    if data is None:
        data = core.note('MODULE_INFO')
    if data is None:
        return []
    info = ModuleInfo.parse(data, salvage=False)
    if info.format_version != 1:
        raise ValueError('Unsupported MODULE_INFO layout')
    if not info.complete:
        raise ValueError('Truncated saved module record')
    modules = []
    for mod in info.modules:
        hw = mod.header_words
        sdk_version = hw[2]
        version = hw[3] & 0xffff
        type_and_flags = hw[4]
        segments = [
            {
                'index': seg.number,
                'attributes': seg.attributes,
                'start': seg.start,
                'size': seg.size,
                'align': seg.alignment,
            }
            for seg in mod.segments
        ]
        base = min((s['start'] for s in segments if s['start']), default=0xffffffffffffffff)
        end = max((s['start'] + s['size'] for s in segments), default=0)
        raw_header = struct.pack('<20I', *hw)
        name = _c_string(raw_header, 0x24, 26, encoding='utf-8')
        modules.append({
            'uid': mod.uid,
            'name': name,
            'fingerprint': hw[18],
            'sdk_version': sdk_version,
            'version': version,
            'module_version': [version & 0xff, (version >> 8) & 0xff],
            'version_major': (version >> 8) & 0xff,
            'version_minor': version & 0xff,
            'type': type_and_flags & 0xff,
            'flags': (type_and_flags >> 16) & 0xffff,
            'status': hw[17],
            'start_entry': hw[5],
            'reference_count': hw[6],
            'stop_entry': hw[7],
            'exit_entry': hw[8],
            'segments': segments,
            'header': list(hw),
            'unwind': _unwind_from_words(mod.footer_words if len(mod.footer_words) == 4 else (0, 0, 0, 0)),
            'footer': list(mod.footer_words),
            'load_address': base,
            'span_size': (end - base) & 0xffffffff,
            'mapped_size': sum(s['size'] for s in segments),
            'version_string': module_version_string(version, sdk_version),
        })
    return modules


def assign_saved_module_paths(modules: list[dict], process: dict) -> None:
    path = process.get('path')
    if not path:
        return
    entry = process.get('entry', 0) & ~1
    if entry:
        for module in modules:
            if any(seg['attributes'] & 1 and seg['start'] <= entry < seg['start'] + seg['size']
                   for seg in module['segments']):
                module['path'] = path
                module['sdk_path'] = path[6:].replace('/', '\\') if path.startswith('host0:') else path
                return
    if process.get('fingerprint'):
        main = [m for m in modules if m['fingerprint'] == process['fingerprint']]
        if len(main) == 1:
            main[0]['path'] = path


def decode_threads(core: Core) -> list[dict]:
    data = core.note('THREAD_INFO')
    if not data:
        return []
    tinfo = ThreadInfo.parse(data, salvage=False)
    if not tinfo.complete:
        raise ValueError('Truncated THREAD_INFO')
    threads = []
    for t in tinfo.threads:
        w78 = t.producer_words_0x78
        thread = {
            'uid': t.uid,
            'name': t.name,
            'initial_attributes': t.attributes,
            'attributes': t.producer_word_0x2c,
            'status': t.status_word,
            'entry': t.entry,
            'stack_base': t.stack_base,
            'stack_size': t.stack_size,
            'argument_size': t.producer_words_0x40[1],
            'arguments': t.producer_words_0x40[2],
            'initial_priority': t.initial_priority & 0xffffffff,
            'priority': t.current_priority & 0xffffffff,
            'initial_affinity': t.initial_cpu_affinity,
            'affinity': t.current_cpu_affinity,
            'last_cpu': t.current_cpu_id,
            'wait_type': t.wait_type,
            'wait_id': t.wait_id,
            'run_clocks': t.run_clocks,
            'stop_reason': t.stop_reason,
            'stop_reason_detail': w78[0] if w78 else 0,
            'pc': t.recorded_pc if len(t.raw) >= 0xa0 else None,
            'words': _words(t.raw),
        }
        if len(t.raw) >= 0xc8:
            thread.update({
                'exit_status': _s32(w78[3]),
                'interrupt_preemptions': w78[4],
                'thread_preemptions': w78[5],
                'thread_releases': w78[6],
                'cpu_changes': w78[7],
                'wait_timeout': t.producer_word_0xa0,
                'wait_detail': list(t.extended_context_words_0xa4),
            })
        threads.append(thread)

    registers = {}
    reg_data = core.note('THREAD_REG_INFO')
    if reg_data:
        rinfo = ThreadRegisterInfo.parse(reg_data, salvage=True)
        for reg in rinfo.records:
            sys_words = list(reg.producer_system_words)
            entry = {
                'r': list(reg.gpr),
                'cpsr': reg.cpsr,
                # Offsets 0x4c and 0x50 hold FPSCR and TPIDRURO; 0x154..0x164 hold FPEXC..SAVED_CONTROL.
                'fpscr': reg.tpidrurw,
                'tpidruro': reg.producer_word_0x50,
                'd': list(reg.vfp_d),
                'extra': [*sys_words, reg.ifsr, reg.ifar, reg.dfsr, reg.dfar],
                'dfsr': reg.dfsr,
                'dfar': reg.dfar,
            }
            if len(sys_words) >= 5:
                entry.update(zip(('fpexc', 'tpidrurw', 'cpacr', 'user_dacr', 'saved_control'), sys_words))
                entry.update(ifsr=reg.ifsr, ifar=reg.ifar)
            registers[reg.thread_uid] = entry
        for partial in rinfo.partial_records:
            summary = partial.summary()
            uid = summary.get('thread_uid')
            if uid is not None and len(summary['gpr_prefix']) == 16 and summary['cpsr'] is not None:
                registers[uid] = {
                    'r': summary['gpr_prefix'],
                    'cpsr': summary['cpsr'],
                    'fpscr': summary['tpidrurw'] or 0,
                    'tpidruro': summary['producer_word_0x50'] or 0,
                    'd': summary['vfp_d_prefix'],
                    'extra': [],
                    'dfsr': summary['dfsr'],
                    'dfar': summary['dfar'],
                }

    stacks = {}
    stack_data = core.note('STACK_INFO')
    if stack_data:
        sinfo = StackInfo.parse(stack_data)
        if not sinfo.complete:
            raise ValueError('Saved stack records exceed STACK_INFO')
        for rec in sinfo.records:
            stacks[rec.thread_uid] = {'peak_used': rec.producer_word_0x08, 'used': rec.producer_word_0x0c}

    for thread in threads:
        thread['registers'] = registers.get(thread['uid'])
        thread['stack'] = stacks.get(thread['uid'])
    return threads


# Support & kernel object projections (backed by psp2_core_parse.support / kernel / tty / metadata)


def _common_event_fields(pattern: int, low: int, high: int) -> dict:
    return {'pattern': pattern, 'user_data': [low, high], 'event_user_data': low | (high << 32)}


def decode_corefile(data: bytes) -> dict:
    if len(data) < 40:
        raise ValueError('Unsupported COREFILE_INFO layout')
    cf = core_support.decode_corefile(data)
    if cf['format_version'] != 1:
        raise ValueError('Unsupported COREFILE_INFO layout')
    if cf['producer_subtype'] >= 4:
        raise ValueError('Invalid COREFILE_INFO program class')
    return {
        'version': 1,
        'format_version': list(cf['producer_kind'].to_bytes(4, 'little')),
        'program_class': cf['producer_subtype'],
    }


def decode_system(data: bytes) -> dict:
    if len(data) < 72:
        raise ValueError('Unsupported SYSTEM_INFO layout')
    raw = core_support.decode_system(data)
    if raw['format_version'] not in (1, 4):
        raise ValueError('Unsupported SYSTEM_INFO layout')
    rw = raw['raw_words']
    version = rw[2]
    info = {
        'version': raw['format_version'],
        'firmware': '%x.%02x' % (version >> 24, (version >> 16) & 0xff),
        'firmware_word': version,
        'kernel_firmware_word': rw[4],
        'hardware_type': rw[10],
        'dipsw': rw[11],
        'flags': rw[12],
        'is_dolce': bool(rw[13] & 0xffff),
        'words': rw[2:],
    }
    if len(data) >= 80:
        info['timestamp'] = rw[18] | (rw[19] << 32)
    if len(data) >= 84:
        info['qa_enabled'] = bool(rw[20])
    for index, name in enumerate(('vsh_build_number', 'gpi', 'grown_physical_memory')):
        word_index = 21 + index
        if len(rw) > word_index:
            info[name] = rw[word_index]
    if 'open_psid' in raw:
        info['open_psid'] = raw['open_psid']
    return info


def build_version(data: bytes) -> dict:
    if len(data) < 220:
        raise ValueError('Unsupported BUILD_VER_INFO layout')
    bv = core_support.decode_build(data)
    if bv['format_version'] != 6:
        raise ValueError('Unsupported BUILD_VER_INFO layout')
    revisions = bv['header_words'][2:5]
    builds = dict(zip(('system', 'shell', 'security'), revisions))
    sources = {
        key: _c_string(data, 20 + index * 64, 64, encoding='latin-1')
        for index, key in enumerate(builds)
    }
    return {
        'revisions': builds,
        'repositories': sources,
        'sdk_build_number': _u32(data, 212),
        'shell_build_number': _u32(data, 216),
        'numbers': revisions,
        'branch': sources['system'],
    }


def hardware_info(data: bytes) -> dict:
    if len(data) != 128:
        raise ValueError('Unsupported HW_INFO layout')
    hw = core_support.decode_hardware(data)
    if hw['format_version'] != 4:
        raise ValueError('Unsupported HW_INFO layout')
    return {
        'product_code': hw['hardware_revision_word'],
        'product_subcode': hw['hardware_flags_word'],
        'qa_flags': hw['raw_words'][4:8],
        'qa_profile': _c_string(data, 32, 16, encoding='latin-1'),
    }


def app_info(data: bytes) -> dict:
    if len(data) < 260:
        raise ValueError('Unsupported APP_INFO layout')
    ai = core_support.decode_application(data)
    if ai['format_version'] != 6:
        raise ValueError('Unsupported APP_INFO layout')
    return {
        'title_id': ai['title_id'],
        'name': ai['title_name'],
        'app_version': _c_string(data, 146, 6, encoding='latin-1'),
        'sdk_version': _u32(data, 152),
        'strings': [s for s in (ai['title_id'], ai['title_name'], ai['title_version']) if s],
    }


def app_list(data: bytes) -> list[dict]:
    al = core_support.decode_app_list(data)
    if al['format_version'] != 6:
        raise ValueError('Unsupported APP_LIST_INFO layout')
    if not al['complete']:
        raise ValueError('APP_LIST_INFO records exceed the note')
    rows = []
    for rec in al['records']:
        pw = rec['producer_words_0x34']
        rows.append({
            'app_id': rec['producer_word_1'],
            'parent_app_id': rec['producer_word_2'],
            'pid': rec['process_id'],
            'parent_pid': rec['producer_word_4'],
            'launch_source_app_id': _s32(rec['producer_word_2']),
            'launch_source_pid': _s32(rec['producer_word_4']),
            'name': rec['title_id'],
            'budget_id': pw[0],
            'launch_mode': pw[1],
            'process_attributes': pw[2],
            'fd_limit': pw[3],
            'directory_limit': pw[4],
            'path': rec['path'],
        })
    return rows


def external_processes(data: bytes) -> list[dict]:
    ep = core_support.decode_external_processes(data)
    if ep['format_version'] != 6:
        raise ValueError('Unsupported EXTNL_PROC_INFO layout')
    if not ep['complete']:
        raise ValueError('Truncated external process unwind record')
    rows = []
    for rec in ep['records']:
        w30 = rec['producer_words_0x30']
        w44 = rec['producer_words_0x44']
        stop = w44[1]
        row = {
            'pid': rec['process_id'],
            'budget_id': rec['process_info_word_0x18'],
            'flags': rec['process_flags'],
            'name': rec['name'],
            'priority': w30[0],
            'cpu_affinity': w30[1],
            'entry': w30[2],
            'fingerprint': w30[3],
            'parent_pid': rec['parent_process_id'],
            'stop_reason': 0x70000 if stop == 0x50001 else stop,
            'stop_reason_detail': w44[2],
            'path': rec['path'],
            'unwind': _unwind_from_words(rec['footer_words']),
        }
        if stop == 0x50001:
            row['raw_stop_reason'] = stop
        rows.append(row)
    return rows


def device_info(data: bytes) -> dict:
    if len(data) < 72:
        raise ValueError('Unsupported DEVICE_INFO layout')
    dev = core_support.decode_device(data)
    if dev['format_version'] != 6:
        raise ValueError('Unsupported DEVICE_INFO layout')
    if not dev['complete']:
        raise ValueError('Device process list exceeds its saved note')
    tags = (name for name, _ in DEVICE_OWNER_FIELDS)
    result = dict(zip(tags, dev['fixed_producer_words']))
    for name, item in zip(DEVICE_OWNER_PID_LISTS, dev['id_lists']):
        result[name] = list(item['values'])
    return result


def saved_device_owners(decoded: dict) -> dict:
    """Resolve recorded device owner IDs through the captured metadata tables."""
    note_types = {'DEVICE_INFO': dict, 'PROCESS_INFO': dict, 'EXTNL_PROC_INFO': list,
                  'APP_LIST_INFO': list, 'BUDGET_INFO': list}
    sources, notes = {}, {}
    for name, shape in note_types.items():
        value = decoded.get(name)
        if name not in decoded:
            notes[name] = 'missing'
        elif isinstance(value, shape) and not (shape is dict and 'error' in value):
            notes[name] = 'recorded'
            sources[name] = value
        else:
            notes[name] = 'unreadable'
    if 'DEVICE_INFO' not in sources:
        raise ValueError('The dump did not save readable DEVICE_INFO')

    budget_matches = {}
    for row in sources.get('BUDGET_INFO', ()):
        budget_matches.setdefault(row['uid'], []).append({'uid': row['uid'], 'name': row['name']})

    def identity(row, note):
        result = {'note': note, 'pid': row['pid'], 'name': row['name'], 'path': row['path']}
        if 'budget_id' in row:
            result['budget_id'] = row['budget_id']
            result['budgets'] = budget_matches.get(row['budget_id'], [])
        return result

    by_pid = {}
    process = sources.get('PROCESS_INFO')
    if process is not None:
        by_pid[process['pid']] = [identity(process, 'PROCESS_INFO')]
    for row in sources.get('EXTNL_PROC_INFO', ()):
        by_pid.setdefault(row['pid'], []).append(identity(row, 'EXTNL_PROC_INFO'))

    app_by_id, app_by_pid = {}, {}
    for row in sources.get('APP_LIST_INFO', ()):
        info = dict(identity(row, 'APP_LIST_INFO'), app_id=row['app_id'])
        app_by_id.setdefault(row['app_id'], []).append(info)
        app_by_pid.setdefault(row['pid'], []).append(info)

    def owner(kind, identifier):
        if kind == 'pid':
            apps = app_by_pid.get(identifier, [])
            processes = by_pid.get(identifier, [])
        else:
            apps = app_by_id.get(identifier, [])
            processes = [item for pid in dict.fromkeys(app['pid'] for app in apps)
                         for item in by_pid.get(pid, ())]
        return {kind: identifier, 'applications': apps, 'processes': processes}

    device = sources['DEVICE_INFO']
    owners = {name: owner(kind, device[name]) for name, kind in DEVICE_OWNER_FIELDS}
    for name in DEVICE_OWNER_PID_LISTS:
        owners[name] = [owner('pid', pid) for pid in device[name]]
    return {'note_status': notes, 'owners': owners}


def budget_info(data: bytes) -> list[dict]:
    bi = core_support.decode_budgets(data)
    if bi['format_version'] != 6:
        raise ValueError('Unsupported BUDGET_INFO layout')
    if not bi['complete']:
        raise ValueError('Budget partitions exceed their saved note')
    rows = []
    at = 8
    for budget in bi['budgets']:
        at += 44
        partitions = []
        for part in budget['partitions']:
            if part['declared_region_count'] > 8:
                raise ValueError('Budget partition has more than eight segments')
            segments = []
            tags = ('physical_base', 'size', 'free_size', 'minimum_free_size', 'number_of_units')
            for index in range(part['declared_region_count']):
                values = struct.unpack_from('<14I', data, at + 52 + index * 60)
                seg = dict(zip(tags, values[:5]))
                seg['free_count'] = list(values[5:])
                segments.append(seg)
            partitions.append({
                'uid': part['uid'],
                'name': part['name'],
                'type': part['producer_word_0x28'],
                'segments': segments,
            })
            at += 528
        rows.append({'uid': budget['uid'], 'name': budget['name'], 'partitions': partitions})
    return rows


def decode_memory_blocks(data: bytes) -> list[dict]:
    version, _count, records, _trailing, complete = core_support.parse_memory_blocks(data)
    if version != 1 or not complete:
        raise ValueError('Unsupported or truncated MEM_BLK_INFO')
    blocks = []
    for rec in records:
        row_tuple = (
            rec.capture_status, rec.uid, rec.name.encode('utf-8').ljust(32, b'\0')[:32],
            rec.attributes, rec.base, rec.size, rec.producer_word_3, rec.producer_word_4,
            rec.memory_type_word, rec.access_word, rec.type_word,
        )
        block = memory_block(row_tuple)
        block['attributes'] = 0
        blocks.append(block)
    return blocks


def decode_files(data: bytes) -> list[dict]:
    fi = core_support.decode_files(data)
    if fi['format_version'] != 5:
        raise ValueError('Unsupported FILE_INFO layout')
    if not fi['complete']:
        raise ValueError('FILE_INFO records exceed their saved note')
    rows = []
    for rec in fi['records']:
        pw = rec['producer_words']
        rows.append({
            'uid': rec['uid'],
            'process': rec['process_id'],
            'is_directory': bool(pw[0]),
            'flags': pw[1],
            'mode': pw[3],
            'position': _s64(pw[4], pw[5]),
            'size': _s64(pw[6], pw[7]),
            'io_scheduler_data': pw[8],
            'fields': pw,
            'waiters': [],
            'resolved_path': rec['strings'][0] if len(rec['strings']) > 0 else '',
            'open_path': rec['strings'][1] if len(rec['strings']) > 1 else '',
        })
    return rows


def decode_tty(data: bytes) -> str:
    return TtyInfo.parse(data).payload.strip(b'\0').decode('utf-8', 'replace')


def decode_summary(data: bytes) -> list[dict]:
    summary = SummaryInfo.parse(data)
    return [
        {
            'type': e.note_type,
            'name': e.producer_name or NOTE_TYPES.get(e.note_type, hex(e.note_type)),
            'size': e.planned_size,
            'saved': e.written_size,
        }
        for e in summary.entries
    ]


def module_metadata(data: bytes) -> list[dict]:
    md = core_support.decode_metadata(data)
    if md['format_version'] != 2:
        raise ValueError('Unsupported META_DATA_INFO version')
    if not md['complete']:
        raise ValueError('Truncated module metadata record')
    if md['trailing_nonzero_bytes']:
        raise ValueError('META_DATA_INFO has bytes after its last module')
    rows = []
    seen = set()
    at = 8
    for entry in md['entries']:
        uid = entry['identifier']
        size = entry['declared_payload_size']
        at += 8
        if uid not in seen:
            rows.append({'module': uid, 'size': size, 'data': data[at:at + size]})
            seen.add(uid)
        at += (size + 3) & ~3
    return rows


def event_log_info(data: bytes) -> dict:
    from event_schema import cp_event_records

    if len(data) != 2060 or _u32(data, 0) != 9:
        raise ValueError('Unsupported EVENT_LOG_INFO layout')
    count = struct.unpack_from('<H', data, 8)[0]
    records = data[12:]
    result = {'recorded_blocks': count, 'data': records}
    try:
        result['events'] = list(cp_event_records(records, count))
    except (ValueError, struct.error) as error:
        result['error'] = str(error)
    return result


# Kernel synchronization object projection (delegated to psp2_core_parse.kernel / support where supported)


def _decode_kernel_sync_from_upstream(data: bytes, kind: str) -> list[dict]:
    table = KERNEL_PARSERS[kind](data)
    if not table.complete:
        raise ValueError(table.error or f'{kind} entry exceeds its saved note')
    rows = []
    for obj in table.objects:
        st = obj.state
        if kind == 'LWMUTEX_INFO':
            waiters = [{'thread': w.thread_uid} for w in obj.waiters]
        else:
            waiters = [{'process': w.process_id, 'thread': w.thread_uid} for w in obj.waiters]
        row = {
            'uid': obj.uid,
            'name': obj.name,
            'attributes': obj.attributes,
            'fields': list(obj.raw_words),
            'waiters': waiters,
            'reported_waiters': obj.waiting_thread_count,
        }
        if obj.process_id is not None:
            row['process'] = obj.process_id
        if kind == 'SEMAPHORE_INFO':
            row.update(
                reference_count=st['producer_word'],
                initial_count=_s32(st['initial_count']),
                current_count=_s32(st['current_count']),
                maximum_count=_s32(st['maximum_count']),
            )
        elif kind == 'EVENTFLAG_INFO':
            row.update(
                reference_count=st['producer_word'],
                initial_pattern=st['initial_pattern'],
                current_pattern=st['current_pattern'],
            )
        elif kind == 'MUTEX_INFO':
            row.update(
                reference_count=st['producer_word_0x30'],
                initial_count=_s32(st['initial_count']),
                current_count=_s32(st['current_count']),
                owner=st['current_owner_id'],
            )
            if 'footer_word' in st:
                row['ceiling_priority'] = _s32(st['footer_word'])
        elif kind == 'LWMUTEX_INFO':
            row.update(
                work=st['work_address'],
                initial_count=_s32(st['initial_count']),
                current_count=_s32(st['current_count']),
                owner=st['current_owner_id'],
            )
        elif kind == 'CONDVAR_INFO':
            row.update(reference_count=st['producer_word'], mutex=st['associated_mutex_uid'])
        elif kind == 'LWCONDVAR_INFO':
            row.update(
                reference_count=st['work_address'],
                mutex=st['associated_lwmutex_uid'],
            )
            if 'producer_word_0' in st:
                row.update(work=st['producer_word_0'], mutex_work=st['producer_word_1'])
        elif kind == 'MESG_PIPE_INFO':
            send_n = st['send_wait_threads']
            recv_n = st['receive_wait_threads']
            row.update(
                reference_count=st['producer_word_0x30'],
                buffer_size=st['buffer_size'],
                free_size=st['free_size'],
                send_waiters=send_n,
                receive_waiters=recv_n,
                send_threads=waiters[:send_n],
                receive_threads=waiters[send_n:],
            )
            if 'footer_words' in st and len(st['footer_words']) == 3:
                row.update(_common_event_fields(*st['footer_words']))
        rows.append(row)
    return rows


def _decode_callbacks_from_upstream(data: bytes) -> list[dict]:
    cb = core_support.decode_callbacks(data)
    if cb['format_version'] != 1 or not cb['complete']:
        raise ValueError('Unsupported or truncated CALLBACK_INFO')
    rows = []
    for rec in cb['records']:
        pw = rec['producer_words']
        rows.append({
            'uid': rec['uid'],
            'process': rec['process_id'],
            'thread': rec['thread_uid'],
            'name': rec['name'],
            'attributes': pw[0],
            'reference_count': pw[1],
            'entry': pw[2],
            'common': pw[3],
            'notify_count': pw[4],
            'notify_arg': pw[5],
            'fields': pw,
            'waiters': [],
        })
    return rows


def _decode_timers_from_upstream(data: bytes) -> list[dict]:
    ti = core_support.decode_timers(data)
    if not ti['complete']:
        raise ValueError('Unsupported or truncated TIMER_INFO')
    rows = []
    for rec in ti['records']:
        pw = rec['producer_words']
        u64s = rec['producer_u64_values']
        waiters = [{'process': w['process_id'], 'thread': w['thread_uid']} for w in rec['waiters']]
        row = {
            'uid': rec['uid'],
            'process': rec['process_id'],
            'name': rec['name'],
            'attributes': rec['attributes'],
            'reference_count': pw[0],
            'active': bool(pw[1]),
            'base_time': u64s[0],
            'current_time': u64s[1],
            'schedule': u64s[2],
            'interval': u64s[3],
            'type': pw[10],
            'repeat': bool(pw[11]),
            'reported_waiters': rec['declared_waiter_count'],
            'waiters': waiters,
            'fields': pw,
        }
        if len(rec['footer_words']) == 3:
            row.update(_common_event_fields(*rec['footer_words']))
        rows.append(row)
    return rows


# Extra SDK-only note projections (notes psp2_core_parse leaves as inventory blobs)

_EXTRA_SYNC_LAYOUTS = {
    'VPL_INFO': (1, 56, (13,), 0),
    'FPL_INFO': (1, 60, (14,), 0),
    'THREAD_EVENT_HANDLER_INFO': (1, 60, (), 0),
    'RWLOCK_INFO': (18, 60, (13, 14), 8),
    'SMPL_EVENT_INFO': (17, 64, (15,), 0),
}


def saved_sync_objects(data: bytes, kind: str) -> list[dict]:
    if kind in KERNEL_PARSERS:
        return _decode_kernel_sync_from_upstream(data, kind)
    if kind == 'CALLBACK_INFO':
        return _decode_callbacks_from_upstream(data)
    if kind == 'TIMER_INFO':
        return _decode_timers_from_upstream(data)
    version, size, counts, trailer_size = _EXTRA_SYNC_LAYOUTS[kind]
    recorded_version = _u32(data, 0)
    if recorded_version != version and not (kind == 'RWLOCK_INFO' and recorded_version == 1):
        raise ValueError(f'Unsupported {kind} version')
    if recorded_version != version:
        trailer_size = 0
    rows = []
    at = 8
    for _ in range(_u32(data, 4)):
        fields = struct.unpack_from(f'<{size // 4}I', data, at)
        waiters_n = sum(fields[idx] for idx in counts)
        end_waiters = at + size + 8 * waiters_n
        end = end_waiters + trailer_size
        if end > len(data):
            raise ValueError(f'{kind} entry exceeds its saved note')
        processless = kind in ('VPL_INFO', 'FPL_INFO')
        name_offset = 8 if processless else 12
        waiting_threads = [{'process': pid, 'thread': uid}
                           for pid, uid in struct.iter_unpack('<2I', data[at + size:end_waiters])]
        row = {
            'uid': fields[1],
            'name': _c_string(data, at + name_offset, 32),
            'fields': list(fields),
            'waiters': waiting_threads,
        }
        if not processless:
            row['process'] = fields[2]
        if kind == 'VPL_INFO':
            row.update(attributes=fields[10], max_bytes_size=fields[11], unused_bytes_size=fields[12])
        elif kind == 'FPL_INFO':
            row.update(attributes=fields[10], block_byte_size=fields[11],
                       allocated_block_count=fields[12], unused_block_count=fields[13])
        elif kind == 'THREAD_EVENT_HANDLER_INFO':
            row.update(target_thread=fields[11], event_mask=fields[12], handler=fields[13],
                       common_argument=fields[14])
        elif kind == 'RWLOCK_INFO':
            r_n, w_n = fields[13:15]
            row.update(attributes=fields[11], reference_count=fields[12], read_waiters=r_n, write_waiters=w_n,
                       read_threads=waiting_threads[:r_n], write_threads=waiting_threads[r_n:])
            if trailer_size:
                owner, depth = struct.unpack_from('<Ii', data, end_waiters)
                row.update(owner=owner, lock_count=depth)
        elif kind == 'SMPL_EVENT_INFO':
            row.update(attributes=fields[11], **_common_event_fields(*fields[12:15]))
        if counts:
            row['reported_waiters'] = waiters_n
        rows.append(row)
        at = end
    return rows


def system_device_info(data: bytes) -> dict:
    if len(data) < 180 or _u32(data, 0) != 17:
        raise ValueError('Unsupported SYS_DEVICE_INFO layout')
    game, memory = 4, 68
    return {
        'game_card': {'name': _c_string(data, game + 8, 32, encoding='latin-1'), 'present': bool(_u32(data, game + 44))},
        'memory_card': {
            'name': _c_string(data, memory + 8, 32, encoding='latin-1'),
            'present': bool(_u32(data, memory + 44)),
            'media_type': _u32(data, memory + 48),
            'write_protected': bool(_u32(data, memory + 52)),
            'capacity': struct.unpack_from('<Q', data, memory + 56)[0],
            'secondary_capacity': struct.unpack_from('<Q', data, memory + 64)[0],
            'sector_size': struct.unpack_from('<Q', data, memory + 72)[0],
            'block_size': _u32(data, memory + 80),
        },
    }


def fiber_info(data: bytes) -> list[dict]:
    if len(data) < 8 or _u32(data, 0) != 2:
        raise ValueError('Unsupported FIBER_INFO version')
    count = _u32(data, 4)
    if count > (len(data) - 8) // 168:
        raise ValueError('Fiber records exceed FIBER_INFO')
    rows = []
    tags = ('state', 'context', 'context_size', 'entry', 'thread', 'fpscr')
    for index in range(count):
        at = 8 + index * 168
        row = {'address': _u32(data, at + 4), 'name': _c_string(data, at + 8, 32)}
        row.update(zip(tags, struct.unpack_from('<6I', data, at + 40)))
        row['r4_r11'] = list(struct.unpack_from('<8I', data, at + 64))
        row['sp'], row['lr'] = struct.unpack_from('<2I', data, at + 96)
        row['d8_d15'] = list(struct.unpack_from('<8Q', data, at + 104))
        rows.append(row)
    return rows


def ult_runtimes(data: bytes) -> list[dict]:
    if len(data) < 8 or _u32(data, 0) != 2:
        raise ValueError('Unsupported ULT_INFO version')
    at = 8
    rows = []
    runtimes = _u32(data, 4)
    if runtimes > (len(data) - at) // 52:
        raise ValueError('ULT runtimes exceed their saved note')
    for index in range(runtimes):
        if at + 52 > len(data):
            raise ValueError('Truncated saved ULT runtime')
        workers, capacity, count = struct.unpack_from('<3I', data, at + 40)
        runtime = {'address': _u32(data, at + 4), 'name': _c_string(data, at + 8, 32, encoding='latin-1'),
                   'worker_threads': workers, 'capacity': capacity, 'threads': []}
        at += 52
        remaining_headers = (runtimes - index - 1) * 52
        if count > (len(data) - at - remaining_headers) // 68:
            raise ValueError('ULT threads exceed their saved runtime note')
        for _ in range(count):
            state, entry, entry_arg, thread, exit_code, fiber = struct.unpack_from('<6I', data, at + 40)
            runtime['threads'].append({
                'address': _u32(data, at + 4), 'name': _c_string(data, at + 8, 32, encoding='latin-1'),
                'state': state, 'entry': entry, 'entry_arg': entry_arg, 'thread': thread,
                'exit_code': exit_code, 'fiber': fiber,
            })
            at += 68
        rows.append(runtime)
    return rows


ULT_FIELDS = {
    'ULT_SEMA_INFO': ('attributes', 'waiting_pool', 'count', 'reported_waiters'),
    'ULT_MUTEX_INFO': ('attributes', 'waiting_pool', 'locked', 'recursive_lock_count', 'owner_thread', 'reported_waiters'),
    'ULT_Q_POOL_INFO': ('attributes', 'data_capacity', 'available_data', 'data_size', 'queue_capacity', 'used_queues'),
    'ULT_WQPOOL_INFO': ('thread_capacity', 'free_threads', 'object_capacity', 'used_objects'),
    'ULT_QUEUE_INFO': ('attributes', 'waiting_pool', 'data_pool', 'data_size', 'send_waiters', 'receive_waiters', 'data_count'),
    'ULT_RWLOCK_INFO': ('attributes', 'waiting_pool', 'state', 'num_readers', 'read_waiters', 'write_waiters'),
    'ULT_COND_INFO': ('attributes', 'mutex', 'reported_waiters'),
}


def ult_objects(data: bytes, kind: str) -> list[dict]:
    version = _u32(data, 0)
    if version != 7 and (kind != 'ULT_RWLOCK_INFO' or version != 17):
        raise ValueError(f'Unsupported {kind} version')
    tags = ULT_FIELDS[kind]
    at = 8
    rows = []
    for _ in range(_u32(data, 4)):
        start = at
        row = {'address': _u32(data, at + 4), 'name': _c_string(data, at + 8, 32)}
        row.update(zip(tags, struct.unpack_from(f'<{len(tags)}I', data, at + 40)))
        at += 40 + 4 * len(tags)
        waiters = row.get('reported_waiters', 0)
        if kind == 'ULT_QUEUE_INFO':
            waiters = row['send_waiters'] + row['receive_waiters']
        elif kind == 'ULT_RWLOCK_INFO':
            waiters = row['read_waiters'] + row['write_waiters']
            if version == 17:
                end = start + _u32(data, start)
                if not at + 4 * waiters + 4 <= end <= len(data):
                    raise ValueError('Invalid saved ULT reader/writer lock extent')
        if waiters > (len(data) - at) // 4:
            raise ValueError('ULT waiters exceed their saved note')
        row['waiters'] = list(struct.unpack_from(f'<{waiters}I', data, at))
        at += waiters * 4
        if kind == 'ULT_RWLOCK_INFO':
            row['read_threads'] = row['waiters'][:row['read_waiters']]
            row['write_threads'] = row['waiters'][row['read_waiters']:]
            if version == 17:
                row['writer_thread'] = _u32(data, at)
                at = end
        if kind == 'ULT_QUEUE_INFO':
            row['send_threads'] = row['waiters'][:row['send_waiters']]
            row['receive_threads'] = row['waiters'][row['send_waiters']:]
            payload_size = row['data_count'] * row['data_size']
            end = at + ((payload_size + 3) & ~3)
            if end > len(data):
                raise ValueError('ULT queue payload exceeds its saved note')
            row['queue_data'] = data[at:at + payload_size]
            at = end
        rows.append(row)
    return rows


def user_data(data: bytes) -> bytes:
    if len(data) < 12 or _u32(data, 0) != 6:
        raise ValueError('Invalid USER_INFO version or header')
    size = _u32(data, 8)
    if size > 0x4000 or size > len(data) - 12:
        raise ValueError('USER_INFO payload exceeds its note')
    return data[12:12 + size]


def screenshot_info(data: bytes) -> dict:
    header = struct.Struct('<6I')
    if len(data) < header.size:
        raise ValueError('Truncated SCREENSHOT_INFO header')
    version, _, vblank_count, width, height, pixel_format = header.unpack_from(data)
    if version != 8 or width > 960 or height > 544 or (width == 0) != (height == 0):
        raise ValueError('Invalid SCREENSHOT_INFO version or dimensions')
    if len(data) != header.size + 4 * width * height:
        raise ValueError('SCREENSHOT_INFO pixel extent disagrees with dimensions')
    return {'version': version, 'pixel_format': pixel_format, 'width': width, 'height': height,
            'vblank_count': vblank_count}


def screenshot_image(data: bytes, suffix: str, *, sdk_output: bool = False) -> bytes:
    from vcp_capture import screenshot_bytes

    info = screenshot_info(data)
    width, height = info['width'], info['height']
    if not width:
        raise ValueError('The dump contains an empty screenshot')
    if info['pixel_format'] != 0:
        raise ValueError(f"Unsupported screenshot pixel format {info['pixel_format']:#x}")
    return screenshot_bytes(width, height, data[24:], suffix, sdk_output=sdk_output)


def screenshot_png(data: bytes) -> bytes:
    return screenshot_image(data, '.png')


# High-level aggregations over decoded notes


def saved_objects(decoded: dict, collection: str) -> list[dict]:
    if 'pid' not in decoded.get('PROCESS_INFO', {}):
        raise ValueError('The dump does not contain a saved process')
    note = SAVED_OBJECT_COLLECTIONS[collection]
    rows = decoded.get(note, [])
    if not isinstance(rows, list):
        raise ValueError(f"Cannot enumerate {collection}: {rows.get('error', 'invalid saved note')}")
    return rows


def object_summary(decoded: dict) -> str:
    """Format the saved process's synchronization counts like psp2ctrl."""
    collections = {name: saved_objects(decoded, name) for name, _ in OBJECT_SUMMARY_TYPES.values()}
    return format_object_summary(collections)


def saved_deadlocks(decoded: dict) -> dict:
    pid = decoded.get('PROCESS_INFO', {}).get('pid')
    if pid is None:
        raise ValueError('The dump does not contain a saved process')
    threads = [
        {'thread_id': row['uid'], 'name': row['name'], 'wait_type': row['wait_type'],
         'wait_target': row['wait_id'], 'wait_timeout': row.get('wait_timeout')}
        for row in decoded['threads']
    ]
    objects, missing, invalid, owner_unavailable = [], [], {}, []
    for note, kind in (('MUTEX_INFO', 'mutex'), ('LWMUTEX_INFO', 'lightweight_mutex'), ('RWLOCK_INFO', 'rwlock')):
        rows = decoded.get(note)
        if rows is None:
            missing.append(note)
            continue
        if not isinstance(rows, list):
            invalid[note] = rows.get('error', 'invalid saved note')
            continue
        for row in rows:
            if 'owner' not in row:
                owner_unavailable.append({'kind': kind, 'id': row['uid'], 'name': row['name']})
                continue
            objects.append({'kind': kind, 'id': row['uid'], 'name': row['name'], 'owner_tid': row['owner']})
    return {
        'pid': pid, 'missing_notes': missing, 'invalid_notes': invalid,
        'owner_unavailable': owner_unavailable, **deadlock_cycles(pid, threads, objects),
    }


def saved_thread_waits(decoded: dict) -> dict:
    """Present saved kernel-thread waits and recorded object memberships."""
    pid = decoded.get('PROCESS_INFO', {}).get('pid')
    links = {}
    captured, unreadable = [], []
    for collection, note in SAVED_OBJECT_COLLECTIONS.items():
        if collection.startswith('Ult') or note not in decoded:
            continue
        objects = decoded[note]
        if not isinstance(objects, list):
            unreadable.append(note)
            continue
        captured.append(note)
        if pid is None:
            continue
        for obj in objects:
            for waiter in obj.get('waiters', ()):
                if waiter.get('process', pid) == pid:
                    links.setdefault(waiter['thread'], []).append({
                        'collection': collection, 'note': note, 'uid': obj['uid'],
                        'name': obj['name'], 'waiter': waiter,
                    })

    rows = []
    for thread in decoded['threads']:
        tid = thread['uid']
        kind, target = thread['wait_type'], thread['wait_id']
        w = thread.get('wait_detail')
        memberships = [dict(link, matches_wait_target=link['uid'] == target) for link in links.get(tid, ())]
        rows.append({
            'thread_id': tid, 'name': thread['name'], 'wait_type': kind, 'wait_target': target,
            'sdk_wait_state': SDK_WAIT_TYPES.get(kind), 'wait_timeout': thread.get('wait_timeout'),
            'wait_details': w, 'extended_wait': extended_wait_detail(kind, w) if w else None,
            'object_links': memberships,
        })
    return {'pid': pid, 'captured_object_notes': captured, 'unreadable_object_notes': unreadable, 'threads': rows}


def _decode_gpu_info(data: bytes) -> dict:
    return GpuInfo.parse(data).summary(_gpu_db(), include_registers=False)


def _decode_gpu_activity(data: bytes) -> dict:
    return GpuActivityInfo.parse(data).summary()


def decode(core: Core) -> dict:
    result = {
        'notes': [{'name': n.name, 'type': n.type, 'size': len(n.data)} for n in core.notes],
        'segments': [{'address': s.address, 'size': len(s.data), 'flags': s.flags} for s in core.segments],
    }
    decoders = {
        'PROCESS_INFO': decode_process,
        'SYSTEM_INFO': decode_system,
        'COREFILE_INFO': decode_corefile,
        'APP_INFO': app_info,
        'APP_LIST_INFO': app_list,
        'EXTNL_PROC_INFO': external_processes,
        'DEVICE_INFO': device_info,
        'SYS_DEVICE_INFO': system_device_info,
        'BUDGET_INFO': budget_info,
        'FIBER_INFO': fiber_info,
        'ULT_INFO': ult_runtimes,
        'BUILD_VER_INFO': build_version,
        'HW_INFO': hardware_info,
        'EVENT_LOG_INFO': event_log_info,
        'META_DATA_INFO': module_metadata,
        'LIBRARY_INFO': decode_libraries,
        'MEM_BLK_INFO': decode_memory_blocks,
        'FILE_INFO': decode_files,
        'TTY_INFO': decode_tty,
        'TTY_INFO2': decode_tty,
        'USER_INFO': lambda d: {'version': _u32(d, 0), 'size': len(user_data(d))},
        'SCREENSHOT_INFO': screenshot_info,
        'SUMMARY_INFO': decode_summary,
        'SYSTEM_INFO2': core_support.decode_system2,
        'GPU_INFO': _decode_gpu_info,
        'GPU_ACT_INFO': _decode_gpu_activity,
    }
    sync_notes = set(KERNEL_PARSERS) | {'CALLBACK_INFO', 'TIMER_INFO'} | set(_EXTRA_SYNC_LAYOUTS)
    skipped = {'THREAD_INFO', 'THREAD_REG_INFO', 'STACK_INFO', 'MODULE_INFO'}
    result['threads'] = decode_threads(core) if core.note('THREAD_INFO') else []
    result['modules'] = decode_modules(core)
    for note in core.notes:
        if note.name in skipped or note.type == 0x1005:
            continue
        kind = NOTE_TYPES.get(note.type)
        if (kind not in sync_notes and kind not in ULT_FIELDS
                and kind not in ('APP_INFO', 'APP_LIST_INFO', 'EXTNL_PROC_INFO', 'BUDGET_INFO', 'DEVICE_INFO',
                                 'META_DATA_INFO', 'GPU_INFO', 'GPU_ACT_INFO')):
            kind = note.name
        try:
            if kind in sync_notes:
                result[kind] = saved_sync_objects(note.data, kind)
            elif kind in ULT_FIELDS:
                result[kind] = ult_objects(note.data, kind)
            else:
                result[kind] = decoders.get(kind, core_support.decode_blob)(note.data)
        except (ParseError, ValueError, struct.error, IndexError) as error:
            result[kind] = {'error': str(error), **core_support.decode_blob(note.data)}
    process = result.get('PROCESS_INFO', {})
    metadata = result.get('META_DATA_INFO')
    if isinstance(metadata, list):
        sizes = {row['module']: row['size'] for row in metadata}
        for module in result['modules']:
            if module['uid'] in sizes:
                module['metadata_size'] = sizes[module['uid']]
    assign_saved_module_paths(result['modules'], process)
    return result


# ARM ELF symbols & GDB Linux-core export (not .psp2dmp parsing)


def sdk_elf_fingerprint(path, kind: int) -> Optional[int]:
    offsets = {2: 44, 0xffa5: 44, 0xfe00: 52, 0xfe04: 52}
    if kind not in offsets:
        return None
    try:
        elf = Elf(path, kind)
    except ValueError:
        return None
    module = elf.sections.get('.sceModuleInfo.rodata')
    if module is None or module.kind != 1 or module.size < offsets[kind] + 4:
        return None
    return _u32(elf.data, module.offset + offsets[kind]) or None


class Symbols:
    """addr2line over the ELF, for addresses inside the module it was loaded as."""

    def __init__(self, elf, modules):
        self.elf = elf
        self.tool = next((t for t in ('llvm-addr2line', 'arm-vita-eabi-addr2line', 'addr2line') if shutil.which(t)), None)
        self.cache = {}
        self.ranges = []
        self.fingerprint = None
        if not elf:
            return
        raw = Path(elf).read_bytes()
        self.fingerprint = sdk_elf_fingerprint(elf, struct.unpack_from('<H', raw, 16)[0])
        phoff, = struct.unpack_from('<I', raw, 28)
        phentsize, phnum = struct.unpack_from('<HH', raw, 42)
        loads = []
        for index in range(phnum):
            kind, _, address, _, _, memsz, _, _ = struct.unpack_from('<8I', raw, phoff + index * phentsize)
            if kind == 1:
                loads.append((address, memsz))

        def size_gap(module):
            return abs(module['segments'][0]['size'] - loads[0][1])

        candidates = [m for m in modules if m['segments']] if loads else []
        if self.fingerprint is not None:
            exact = [m for m in candidates if m.get('fingerprint') == self.fingerprint]
            candidates = exact or [m for m in candidates if not m.get('fingerprint')]
        stem = Path(elf).stem.replace('-', '_')
        found = (
            [m for m in candidates if m['segments'][0]['start'] == loads[0][0]]
            or [m for m in candidates if m['name'] == stem]
            or sorted((m for m in candidates if size_gap(m) < 0x10000), key=size_gap)
        )
        if found:
            for (address, memsz), segment in zip(loads, found[0]['segments']):
                self.ranges.append((segment['start'], segment['start'] + memsz, address - segment['start']))

    def contains(self, address: int) -> bool:
        return any(start <= address < end for start, end, _ in self.ranges)

    def lookup(self, addresses):
        wanted = [a for a in addresses if a not in self.cache and self.contains(a & ~1)]
        if wanted and self.tool:
            biased = []
            for a in wanted:
                bias = next(b for start, end, b in self.ranges if start <= (a & ~1) < end)
                biased.append('%#x' % ((a & ~1) + bias))
            output = subprocess.run([self.tool, '-f', '-C', '-e', self.elf, *biased],
                                    capture_output=True, text=True).stdout
            lines = output.splitlines()
            for index, address in enumerate(wanted):
                name = lines[2 * index] if 2 * index < len(lines) else '??'
                where = lines[2 * index + 1].rsplit('/', 1)[-1] if 2 * index + 1 < len(lines) else ''
                self.cache[address] = name if where.startswith('??') else '%s (%s)' % (name, where)
        return {a: self.cache.get(a, '') for a in addresses}


def note_bytes(name: str, kind: int, desc: bytes) -> bytes:
    raw_name = name.encode() + b'\0'
    return (
        struct.pack('<3I', len(raw_name), len(desc), kind)
        + raw_name.ljust((len(raw_name) + 3) & ~3, b'\0')
        + desc.ljust((len(desc) + 3) & ~3, b'\0')
    )


def _prstatus(thread: dict, signal: int) -> bytes:
    r = thread['registers']
    regs = list(r['r']) + [r['cpsr'], 0]
    return struct.pack('<3ih2xII4I8I18Ii', signal, 0, 0, signal, 0, 0, thread['uid'], 0, 0, 0, *([0] * 8), *regs, 1)


def _vfp(thread: dict) -> bytes:
    r = thread['registers']
    return struct.pack('<32QI', *(r['d'] or [0] * 32), r['fpscr'])


def _prpsinfo(name: str) -> bytes:
    return struct.pack('<4cIHH4I16s80s', b'R', b'R', b'\0', b'\0', 0, 0, 0, 0, 0, 0, 0,
                       name.encode()[:15], name.encode()[:79])


def write_gdb_core(core: Core, decoded: dict, path, *, unwind_code=()) -> list[dict]:
    """Write a standard ARM Linux ELF core file for gdb-multiarch (faulting thread first)."""
    fault = select_exception_thread(decoded['threads'])
    threads = [t for t in decoded['threads'] if t['registers']]
    threads.sort(key=lambda t: (t is not fault, t['stop_reason'] == 0, t['status'] != 1))
    process = decoded.get('PROCESS_INFO', {})
    notes = note_bytes('CORE', 3, _prpsinfo(process.get('name', 'vita') if isinstance(process, dict) else 'vita'))
    for thread in threads:
        notes += note_bytes('CORE', 1, _prstatus(thread, STOP_SIGNALS.get(thread['stop_reason'], 0)))
        notes += note_bytes('LINUX', 0x400, _vfp(thread))
    segments = list(core.unique_segments())
    if len(segments) + len(unwind_code) < 0xfffe:
        segments.extend(unwind_code)
    count = 1 + len(segments)
    offset = 52 + 32 * count
    headers = [struct.pack('<8I', 4, offset, 0, 0, len(notes), 0, 4, 4)]
    payload = [notes]
    offset += len(notes)
    for segment in segments:
        offset = (offset + 3) & ~3
        payload.append(segment.data)
        headers.append(struct.pack('<8I', 1, offset, segment.address, 0, len(segment.data), len(segment.data),
                                   segment.flags & 7 or 6, 4))
        offset += len(segment.data)
    ident = b'\x7fELF\x01\x01\x01' + bytes(9)
    header = struct.pack('<16sHHIIIIIHHHHHH', ident, 4, 40, 1, 0, 52, 0, 0x05000000, 52, 32, count, 40, 0, 0)
    with open(path, 'wb') as out:
        out.write(header + b''.join(headers))
        for chunk in payload:
            out.write(b'\0' * ((-out.tell()) % 4))
            out.write(chunk)
    return threads


def load_command(elf, symbols: Optional[Symbols], *, additional: bool = False) -> str:
    """GDB command to load an ELF at the dumped module's segment slides."""
    quoted = '"' + str(elf).replace('\\', '\\\\').replace('"', '\\"') + '"'
    slides = {bias for _, _, bias in symbols.ranges} if symbols else set()
    if not slides or slides == {0}:
        command = 'add-symbol-file' if additional else 'file'
        return f'{command} {quoted}'
    raw = Path(elf).read_bytes()
    shoff, = struct.unpack_from('<I', raw, 32)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', raw, 46)
    headers = [struct.unpack_from('<10I', raw, shoff + i * shentsize) for i in range(shnum)]
    strings = headers[shstrndx][4]
    sections = []
    for name, _, flags, address, _, size, _, _, _, _ in headers:
        bias = next((b for start, end, b in symbols.ranges if start <= address - b < end), None)
        if flags & 2 and size and bias is not None:  # SHF_ALLOC
            label = raw[strings + name:raw.index(b'\0', strings + name)].decode()
            sections.append('-s %s %#x' % (label, address - bias))
    return 'add-symbol-file %s %s' % (quoted, ' '.join(sections))


def to_json(value):
    if isinstance(value, dict):
        return {k: to_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_json(v) for v in value]
    if isinstance(value, bytes):
        return value.hex()
    return value
