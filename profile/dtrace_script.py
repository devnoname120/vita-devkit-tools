#!/usr/bin/env python3
"""Run Vita-compatible compiled DTrace programs over the DevKit's DTRACEP."""
import argparse
import atexit
from copy import deepcopy
from bisect import bisect_right
from contextlib import ExitStack, contextmanager, nullcontext, suppress
from functools import lru_cache
from hashlib import sha256
from itertools import chain, tee
import json
import math
import os
from pathlib import Path
import re
import shlex
import signal
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from dtrace_dof import OPTION_NAMES, OPTION_TOKENS, Program as SavedProgram
from dtrace_histogram import saved_histogram_rows
from vita_elf_match import elf_candidates, match_loaded_velf, module_basename
from vita_prof import (DEPENDENCIES, DIF_TF_BYREF, DIF_TYPE_STRING, DOF_HEADER, DOF_SECTION,
                       DOF_SECT_ACTDESC, DOF_SECT_ECBDESC,
                       DOF_SECT_DIFOHDR, DOF_SECT_INTTAB, DOF_SECT_OPTDESC, DOF_SECT_PROBEDESC,
                       DOF_SECT_STRTAB, DOF_SECT_URELHDR, DOF_SECF_LOAD,
                       DOF_SECIDX_NONE, DTRACE_DOF_LOAD_LIMIT, DTRACE_ENOENT, DTRACEACT_DIFEXPR, DTRACEACT_EXIT,
                       DTRACEACT_USTACK,
                       DTRACEOPT_AGGSIZE, DTRACEOPT_BUFPOLICY, DTRACEOPT_BUFPOLICY_FILL,
                       DTRACEOPT_BUFPOLICY_RING, DTRACEOPT_BUFPOLICY_SWITCH, DTRACEOPT_BUFSIZE,
                       DTRACEOPT_DYNVARSIZE, IOC_CONF, IOC_GO, IOC_STOP, MAX_REGISTER_BUFSIZE,
                       RECDESC, STABILITIES, Dof, DtraceError, DtraceIoctlError, Dtracep, error_dof)


AGG_ACTIONS = {0x701: 'count', 0x702: 'min', 0x703: 'max', 0x704: 'avg', 0x705: 'sum',
               0x706: 'stddev', 0x707: 'quantize', 0x708: 'lquantize', 0x709: 'llquantize'}
DOF_OPTION = struct.Struct('<IIQ')
DOF_PROBE = struct.Struct('<6I')
DOF_RELOCATION_HEADER = struct.Struct('<III')
DOF_RELOCATION = struct.Struct('<IIQQ')
DOF_SECT_RELTAB = 10
DOF_RELO_SETX = 1
PROBE_SPEC_LAST = {'P': 0, 'm': 1, 'f': 2, 'n': 3}
CLAUSE_DELIMITER = re.compile(r'\[[^]]*]|\\.|([,/{])', re.S)
CLAUSE_TOKEN = re.compile(r'(?://[^\n]*|/\*.*?\*/)|("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|\S)', re.S)
PROBE_NAME_FIELDS = ('provider', 'module', 'function', 'name')
OPTIONS = {name: number for number, name in enumerate(OPTION_NAMES)}
BUFFER_OPTIONS = {'bufsize', 'aggsize', 'dynvarsize', 'specsize', 'strsize'}
RATE_OPTIONS = {'cleanrate', 'aggrate', 'switchrate', 'statusrate'}
BOOLEAN_OPTIONS = {'destructive', 'quiet', 'flowindent', 'rawbytes'}
HOST_BOOLEAN_OPTIONS = BOOLEAN_OPTIONS - {'destructive'}
DISPLAY_OPTION_IDS = {OPTIONS[name] for name in HOST_BOOLEAN_OPTIONS}
TRUE_OPTION_VALUES = ('yes', 'enable', 'enabled', 'true', 'on', 'set')
UNSET_OPTION_VALUES = ('no', 'disable', 'disabled', 'false', 'off', 'unset')
OPTION_UNSET = -2
NUMERIC_OPTIONS = {'nspec', 'cpu', 'ustackframes', 'stackindent'}
RESIZE_POLICIES = {token: value for value, token in OPTION_TOKENS['bufresize'].items()}
HOST_OPTIONS = {'aggrate', 'switchrate', 'statusrate', 'quiet', 'flowindent', 'rawbytes',
                'stackindent', 'aggsortkey', 'aggsortrev', 'aggsortpos', 'aggsortkeypos'}
AGGSORT_OPTIONS = {'aggsortkey', 'aggsortrev', 'aggsortpos', 'aggsortkeypos'}
FORMAT_OPTIONS = AGGSORT_OPTIONS | {'quiet', 'rawbytes', 'stackindent'}
DYNAMIC_OPTIONS = HOST_OPTIONS - {'statusrate'}
SUPPORTED_OPTIONS = BUFFER_OPTIONS | RATE_OPTIONS | BOOLEAN_OPTIONS | NUMERIC_OPTIONS | AGGSORT_OPTIONS | {
    'bufpolicy', 'bufresize',
}
POLICIES = {'switch': DTRACEOPT_BUFPOLICY_SWITCH, 'fill': DTRACEOPT_BUFPOLICY_FILL,
            'ring': DTRACEOPT_BUFPOLICY_RING, 'fill_hw': 3}
DEFAULT_OPTIONS = {DTRACEOPT_BUFSIZE: 128 * 1024, DTRACEOPT_AGGSIZE: 128 * 1024,
                   DTRACEOPT_DYNVARSIZE: 128 * 1024, DTRACEOPT_BUFPOLICY: DTRACEOPT_BUFPOLICY_SWITCH}
COMPILER_SOURCE_FLAGS = ('errtags', 'defaultargs', 'argref')
COMPILER_SOURCE_VALUES = {'amin': 'an attribute value', 'version': 'a language version',
                          'libdir': 'a library directory', 'syslibdir': 'a system library directory'}
COMPILER_PRESENTATION_DEFAULTS = {
    OPTIONS[name]: 0 if name in HOST_BOOLEAN_OPTIONS else OPTION_UNSET
    for name in AGGSORT_OPTIONS | HOST_BOOLEAN_OPTIONS | {'stackindent'}
}
COMPILER_NATIVE_UNSET_OPTIONS = {OPTIONS['cpu'], OPTIONS['ustackframes']}
COMPILER_NUMERIC_OPTIONS = (DTRACEOPT_BUFSIZE, DTRACEOPT_DYNVARSIZE, DTRACEOPT_AGGSIZE,
                            OPTIONS['strsize'], OPTIONS['specsize'], OPTIONS['nspec'], OPTIONS['cleanrate'],
                            OPTIONS['aggrate'], OPTIONS['switchrate'], OPTIONS['statusrate'],
                            *sorted(COMPILER_NATIVE_UNSET_OPTIONS | COMPILER_PRESENTATION_DEFAULTS.keys()))
COMPILER_BUFFER_POLICIES = {POLICIES[name]: name for name in ('ring', 'fill', 'switch')}
RATE_SCALE = {'': 1, 'ns': 1, 'nsec': 1, 'us': 1000, 'usec': 1000, 'ms': 10**6, 'msec': 10**6,
              's': 10**9, 'sec': 10**9, 'm': 60 * 10**9, 'min': 60 * 10**9, 'h': 3600 * 10**9,
              'hour': 3600 * 10**9, 'd': 86400 * 10**9, 'day': 86400 * 10**9}
DEFAULT_HOST_RATE = 10**8
MAX_STATUS_RATE = 10 * 10**9
DTRACEACT_PRINTF, DTRACEACT_PRINTA, DTRACEACT_LIBACT = 3, 4, 5
AGG_SNAPSHOT, AGG_RESULTS = 0xffffffff, 0xfffffffe
TARGET_SYMBOLS = 0xfffffffd
PROCESS_SYMBOLS = 0xfffffffc
FORMAT_OPTION = 0xfffffffb
FORMAT_TYPE = 0xfffffffa
FORMAT_BUFFERED = 0xfffffff9
AGG_PRINT = 0xfffffff8
AGG_SORTED_RESULTS = 0xfffffff7
BUFFER_FRAME_TAG = 0xffffffff
BUFFER_FRAME = struct.Struct('<7IqI16s')
SETOPT_ACTIONS = (74, 75)  # Oracle and Sony DT_ACT_BASE + 28.
DTRACEACT_USYM, DTRACEACT_UMOD, DTRACEACT_UADDR = 0x103, 0x104, 0x105
USER_ADDRESS_ACTIONS = (DTRACEACT_USYM, DTRACEACT_UMOD, DTRACEACT_UADDR)
DTRACEACT_JSTACK, DTRACEACT_STACK = 0x102, 0x401
DTRACEACT_SYM, DTRACEACT_MOD = 0x402, 0x403
KERNEL_ADDRESS_ACTIONS = (DTRACEACT_SYM, DTRACEACT_MOD)
ADDRESS_ACTIONS = USER_ADDRESS_ACTIONS + KERNEL_ADDRESS_ACTIONS
USER_STACK_ACTIONS = (DTRACEACT_USTACK, DTRACEACT_JSTACK)
STACK_ACTIONS = (*USER_STACK_ACTIONS, DTRACEACT_STACK)
FORMAT_AGG_LIMIT = 256 * 1024
VITA_CPUS = 4
NO_ANONYMOUS_TRACE = 'No anonymous tracing state on Vita 3.65 (the firmware property lookup is disabled)'
# Oracle and Sony have different DIF_SUBR_MAX values. The number of
# records in the statement distinguishes their overlapping action IDs.
AGG_LIBACT = {(base + op, count): op for base in (46, 47)
              for op, count in ((15, 1), (16, 2), (17, 1), (18, 2))}


def check_option(option, value):
    if option == OPTIONS['grabanon']:
        raise ValueError(NO_ANONYMOUS_TRACE)
    if not 0 <= option < len(OPTION_NAMES) or OPTION_NAMES[option] not in SUPPORTED_OPTIONS:
        raise ValueError(f'Unsupported DTrace option ID {option}')
    name = OPTION_NAMES[option]
    if name == 'bufpolicy':
        if value not in POLICIES.values():
            raise ValueError('Supported DTrace buffer policies are switch, fill, ring and fill_hw')
    elif name == 'bufresize':
        if value not in RESIZE_POLICIES.values():
            raise ValueError('Supported DTrace resize policies are auto and manual')
    elif name in BUFFER_OPTIONS:
        minimum = 0 if name in ('aggsize', 'specsize') else 1
        if not minimum <= value <= MAX_REGISTER_BUFSIZE:
            raise ValueError(f'{name} must be between {minimum} bytes and {MAX_REGISTER_BUFSIZE // 1024} KiB')
    elif name in BOOLEAN_OPTIONS:
        if value not in (0, 1):
            raise ValueError(f'Invalid DTrace {name} setting')
    elif name == 'cpu':
        if not 0 <= value < 4:
            raise ValueError('cpu must be 0, 1, 2 or 3')
    elif name in RATE_OPTIONS:
        if not 0 <= value < (1 << 63):
            raise ValueError(f'{name} exceeds the DTrace interval range')
    elif name in AGGSORT_OPTIONS:
        if value != OPTION_UNSET and not 0 <= value < (1 << 63):
            raise ValueError(f'{name} exceeds the DTrace integer range')
    elif name == 'stackindent' and value == OPTION_UNSET:
        return
    elif not 0 <= value <= 0xffffffff:
        raise ValueError(f'{name} exceeds the DTrace integer range')


def option_number(value):
    # The SDK parses numbers in base zero, including octal.
    return int(value, 8 if re.fullmatch(r'0[0-7]+', value) else 0)


def option_rate(value):
    match = re.fullmatch(r'(0[xX][0-9a-fA-F]+|[0-9]+)([a-zA-Z]*)', value)
    if match is None:
        raise ValueError(f'Invalid DTrace interval {value!r}')
    number, unit = match.groups()
    count = option_number(number)
    return (10**9 // count if count else 0) if unit.lower() == 'hz' else count * RATE_SCALE[unit.lower()]


def abort_for_host_core():
    # Stock libdtrace runs this only at process exit, after the CLI has closed
    # its capture resources. Core-file storage follows the host's policy.
    with suppress(OSError, ValueError):
        sys.stdout.flush()
    try:
        print('libdtrace DEBUG: [ forcing coredump ]', file=sys.stderr, flush=True)
    finally:
        os.abort()


def verify_host_options(path):
    with path.open('rb') as stream:
        if stream.read(6) != b'core\n':
            raise ValueError(f'Invalid DTrace host options at {path}')


def trace_option(spec):
    name, divider, value = spec.partition('=')
    if name == 'core':
        if divider:
            # Stock -x routes a rejected core value through dtrace_exit(1).
            raise DtraceError('core takes no value')
        return name, True
    if name == 'aggpercpu' or name in COMPILER_SOURCE_FLAGS:
        if divider:
            raise argparse.ArgumentTypeError(f'{name} takes no value')
        return name, True
    if name in COMPILER_SOURCE_VALUES:
        if not divider:
            raise argparse.ArgumentTypeError(f'{name} requires {COMPILER_SOURCE_VALUES[name]}')
        return name, value
    if name == 'grabanon':
        spelling = value.lower()
        if not divider or spelling in TRUE_OPTION_VALUES:
            return name, True
        if not value or spelling in UNSET_OPTION_VALUES:
            return name, False
        try:
            if 0 <= option_number(value) < 1 << 63:
                return name, True
        except ValueError:
            pass
        raise argparse.ArgumentTypeError(f'Invalid DTrace option {spec!r}')
    if name == 'droptags':
        # Stock ignores the optional value and enables tagged host reports.
        return name, True
    try:
        option = OPTIONS[name]
        if (option in COMPILER_NATIVE_UNSET_OPTIONS and divider
                and (not value or value.lower() in UNSET_OPTION_VALUES)):
            return option, OPTION_UNSET
        if name == 'bufpolicy':
            number = POLICIES[value.lower()]
        elif name == 'bufresize':
            number = RESIZE_POLICIES[value.lower()]
        elif name in BUFFER_OPTIONS:
            scale = {'k': 1024, 'm': 1024**2, 'g': 1024**3, 't': 1024**4}.get(value[-1:].lower())
            number = option_number(value[:-1]) * scale if scale else option_number(value)
        elif name in RATE_OPTIONS:
            number = option_rate(value) if divider else 0
        elif name in BOOLEAN_OPTIONS:
            if not divider or value.lower() in TRUE_OPTION_VALUES:
                number = int(name != 'destructive')
            elif value.lower() in UNSET_OPTION_VALUES:
                if name == 'destructive':
                    raise ValueError('Omit destructive rather than setting it to off')
                number = 0
            elif name in HOST_BOOLEAN_OPTIONS and not value:
                number = 0
            else:
                number = option_number(value)
                if name in HOST_BOOLEAN_OPTIONS and 0 <= number < 1 << 63:
                    number = 1
        elif name in AGGSORT_OPTIONS | {'stackindent'}:
            if not divider:
                number = 0
            elif not value or value.lower() in UNSET_OPTION_VALUES:
                number = OPTION_UNSET
            elif value.lower() in TRUE_OPTION_VALUES:
                number = 1
            else:
                number = option_number(value)
                if number < 0:
                    raise ValueError(f'{name} must be a nonnegative integer or unset')
        else:
            number = option_number(value)
        check_option(option, number)
    except KeyError:
        raise argparse.ArgumentTypeError(f'Invalid DTrace option {spec!r}') from None
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from None
    return option, number


class TraceOptionAction(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if option_string in ('-F', '-q'):
            spec = 'flowindent' if option_string == '-F' else 'quiet'
        else:
            spec = value if option_string == '-x' else 'bufsize=' + value
        try:
            option = trace_option(spec)
        except argparse.ArgumentTypeError as error:
            # Stock treats a rejected option value as a fatal diagnostic.
            # Argument parsing still handles missing operands as usage errors.
            parser.print_usage(sys.stderr)
            problem = argparse.ArgumentError(self, str(error))
            parser.exit(1, f'{parser.prog}: error: {problem}\n')
        setattr(namespace, self.dest, [*getattr(namespace, self.dest), option])
        if option[0] in DISPLAY_OPTION_IDS:
            _, divider, text = spec.partition('=')
            values = vars(namespace).setdefault('native_display_values', {})
            values[option[0]] = native_display_value(text) if divider else 0


def verify_program(data, *, options_only=False, readback=False, display_values=None):
    if len(data) < DOF_HEADER.size:
        raise ValueError('Truncated DTrace DOF')
    ident, flags, head, section, count, start, loads, total, _ = DOF_HEADER.unpack_from(data)
    if (ident[:6] != b'\x7fDOF\x01\x01' or ident[6] not in (1, 2) or flags
            or head != DOF_HEADER.size or section != DOF_SECTION.size or total != len(data)
            or not head <= start <= start + count * section <= loads <= total):
        raise ValueError('Expected Vita ILP32 little-endian DOF version 1 or 2')
    if loads >= DTRACE_DOF_LOAD_LIMIT:
        raise ValueError(f'DOF load size must be below {DTRACE_DOF_LOAD_LIMIT // 1024} KiB')
    options = {}
    for offset in range(start, start + count * section, section):
        kind, align, secflags, entry, location, size = DOF_SECTION.unpack_from(data, offset)
        extent = loads if secflags & DOF_SECF_LOAD else total
        if not align or align & (align - 1) or location % align or location + size > extent:
            raise ValueError('Invalid DOF section extent')
        if kind != DOF_SECT_OPTDESC:
            if options_only:
                raise ValueError('An options DOF may only contain option descriptors')
            continue
        if not secflags & DOF_SECF_LOAD or entry != DOF_OPTION.size or size % entry:
            raise ValueError('Invalid DOF option section')
        for option, name, value in DOF_OPTION.iter_unpack(data[location:location + size]):
            if name != DOF_SECIDX_NONE:
                raise ValueError('Expected a numeric DOF runtime option')
            if readback:
                options[option] = value if value < (1 << 63) else value - (1 << 64)
            else:
                if option < len(OPTION_NAMES):
                    option_name = OPTION_NAMES[option]
                    # A bare flowindent or quiet is encoded as zero.
                    if option_name in HOST_BOOLEAN_OPTIONS:
                        if value < 1 << 63:
                            if display_values is not None:
                                display_values[option] = value
                            value = 1
                        elif value == (1 << 64) + OPTION_UNSET:
                            if display_values is not None:
                                display_values[option] = OPTION_UNSET
                            value = 0
                    elif option_name in AGGSORT_OPTIONS and value == (1 << 64) + OPTION_UNSET:
                        value = OPTION_UNSET
                check_option(option, value)
                options[option] = value
    return ident[7:10], options


def program_requirements(programs, *, display_values=None):
    if not programs:
        raise ValueError('Expected at least one DTrace program image')
    required = [0, 0, 0]
    options = {}
    for index, program in enumerate(programs, 1):
        try:
            limits, embedded = verify_program(program, display_values=display_values)
        except ValueError as error:
            if len(programs) == 1:
                raise
            raise ValueError(f'Invalid DTrace program image {index}: {error}') from error
        required = [max(previous, limit) for previous, limit in zip(required, limits)]
        options.update(embedded)
    return required, options


def options_dof(values):
    dof = Dof()
    dof.add(DOF_SECT_OPTDESC, 8, DOF_OPTION.size, b''.join(
        DOF_OPTION.pack(option, DOF_SECIDX_NONE, value) for option, value in values.items()))
    return dof.image()


def user_symbol_binding(text):
    name, sep, value = text.partition('=')
    try:
        address = option_number(value)
        if not sep or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.$]*', name) is None or not 0 <= address <= 0xffffffff:
            raise ValueError
    except ValueError:
        raise argparse.ArgumentTypeError('Expected --user-symbol NAME=32_BIT_ADDRESS') from None
    return name, address


def bind_user_symbols(program, bindings):
    """Resolve explicit user SETX relocations in a validated Vita program."""
    bindings = {name.encode('ascii'): address for name, address in bindings.items()}
    _, _, _, stride, count, start, *_ = DOF_HEADER.unpack_from(program)
    sections = [DOF_SECTION.unpack_from(program, start + index * stride) for index in range(count)]
    targets, matched = {}, set()
    for kind, _, flags, _, offset, size in sections:
        if kind != DOF_SECT_URELHDR or not flags & DOF_SECF_LOAD:
            continue
        if size < DOF_RELOCATION_HEADER.size:
            raise ValueError('Truncated DTrace user relocation header')
        references = DOF_RELOCATION_HEADER.unpack_from(program, offset)
        if any(index >= count for index in references):
            raise ValueError('Invalid DTrace user relocation section index')
        strings, relocations, integers = (sections[index] for index in references)
        if integers[0] != DOF_SECT_INTTAB:
            continue  # The same relocation header can describe a USDT provider.
        if ((strings[0], relocations[0]) != (DOF_SECT_STRTAB, DOF_SECT_RELTAB)
                or not all(section[2] & DOF_SECF_LOAD for section in (strings, relocations, integers))
                or relocations[3] < DOF_RELOCATION.size or relocations[5] % relocations[3]):
            raise ValueError('Invalid DTrace user relocation tables')
        labels = program[strings[4]:strings[4] + strings[5]]
        for at in range(relocations[4], relocations[4] + relocations[5], relocations[3]):
            name, relocation, relative, _ = DOF_RELOCATION.unpack_from(program, at)
            if relocation != DOF_RELO_SETX:
                continue
            end = labels.find(b'\0', name)
            if end < 0:
                raise ValueError('Invalid DTrace user symbol name')
            text = labels[name:end]
            if text not in bindings:
                continue
            if integers[4] % 8 or relative % 8 or relative + 8 > integers[5]:
                raise ValueError('Invalid DTrace user symbol slot')
            slot = integers[4] + relative
            if targets.setdefault(slot, bindings[text]) != bindings[text]:
                raise ValueError('Conflicting DTrace user symbol relocations')
            matched.add(text)
    if missing := bindings.keys() - matched:
        names = ', '.join(name.decode('ascii') for name in sorted(missing))
        raise ValueError(f'No DTrace user SETX relocation for {names}')
    image = bytearray(program)
    for slot, address in targets.items():
        struct.pack_into('<Q', image, slot, address)
    return bytes(image)


def saved_option_rows(data, names=()):
    program = SavedProgram(data)
    values = {}
    for section in program.sections:
        if section.kind != DOF_SECT_OPTDESC:
            raise ValueError('An options DOF may only contain option descriptors')
        for option, strtab, value in program.option_entries(section):
            if strtab != DOF_SECIDX_NONE:
                raise ValueError('Expected a numeric DOF runtime option')
            values[option] = value
    selected = [OPTIONS[name] for name in dict.fromkeys(names)] if names else sorted(values)
    for option in selected:
        name = OPTION_NAMES[option] if option < len(OPTION_NAMES) else str(option)
        yield dict(kind='option', id=option, name=name, value=values.get(option, OPTION_UNSET),
                   present=option in values)


def override_layout_options(data, options):
    """Apply record-layout options before the kernel sizes actions in ENABLE."""
    _, _, _, stride, count, start, *_ = DOF_HEADER.unpack_from(data)
    updated = None
    for section in range(start, start + count * stride, stride):
        kind, _, _, _, location, extent = DOF_SECTION.unpack_from(data, section)
        if kind != DOF_SECT_OPTDESC:
            continue
        for offset in range(location, location + extent, DOF_OPTION.size):
            option, name, previous = DOF_OPTION.unpack_from(data, offset)
            if option in options and previous != options[option]:
                if updated is None:
                    updated = bytearray(data)
                DOF_OPTION.pack_into(updated, offset, option, name, options[option])
    return data if updated is None else bytes(updated)


def compiled_string_sizes(data):
    """Return explicit DIF string widths. A zero width uses target strsize."""
    _, _, _, stride, count, start, *_ = DOF_HEADER.unpack_from(data)
    sizes = set()
    for section in range(start, start + count * stride, stride):
        kind, _, _, _, location, extent = DOF_SECTION.unpack_from(data, section)
        if kind == DOF_SECT_DIFOHDR and extent >= 8:
            rtype, _, flags, _, size = struct.unpack_from('<BBBBI', data, location)
            if rtype == DIF_TYPE_STRING and flags & DIF_TF_BYREF and size:
                sizes.add(size)
    return sorted(sizes)


def target_options(settings):
    return {option: value for option, value in settings.items()
            if OPTION_NAMES[option] not in HOST_OPTIONS or OPTION_NAMES[option] in RATE_OPTIONS}


def aggregate_sort_requested(settings):
    # aggsortpos only chooses the primary value for a joined printa().
    return any(settings.get(OPTIONS[name], OPTION_UNSET) != OPTION_UNSET
               for name in ('aggsortkey', 'aggsortkeypos', 'aggsortrev'))


def runtime_interval(settings, name):
    # Preserve the existing 100 ms default when the caller sets no rate.
    return settings.get(OPTIONS[name], DEFAULT_HOST_RATE)


class PollSchedule:
    def __init__(self):
        self.last = None

    def ready(self, now, interval):
        # Stock libdtrace advances one scheduled interval even after a late
        # visit. A changed rate uses the same anchor.
        due = now if self.last is None else self.last + interval
        if now < due:
            return False
        self.last = due
        return True


def uses_aggregation_consumer(data):
    _, _, _, section, count, start, *_ = DOF_HEADER.unpack_from(data)
    for offset in range(start, start + count * section, section):
        kind, _, _, entry, location, size = DOF_SECTION.unpack_from(data, offset)
        if kind == DOF_SECT_ACTDESC and entry == 32:
            for pos in range(location, location + size - entry + 1, entry):
                action, _, arg = struct.unpack_from('<IIQ', data, pos + 8)
                if (action == DTRACEACT_PRINTA
                        or action == DTRACEACT_LIBACT and (61 <= arg <= 65 or arg in SETOPT_ACTIONS)):
                    return True
    return False


def profile_selectors(data):
    """Find exact names that the target's profile provider creates on lookup."""
    _, _, _, stride, count, start, *_ = DOF_HEADER.unpack_from(data)
    sections = [DOF_SECTION.unpack_from(data, start + i * stride) for i in range(count)]
    selectors = set()
    for kind, _, _, _, offset, size in sections:
        if kind != DOF_SECT_PROBEDESC or size < 24:
            continue
        strings, provider, module, function, name, probe_id = struct.unpack_from('<6I', data, offset)
        if probe_id or strings >= count:
            continue
        table_kind, _, _, _, base, extent = sections[strings]
        if table_kind != DOF_SECT_STRTAB or any(i >= extent for i in (provider, module, function, name)):
            continue
        names = [data[base + i:base + extent].partition(b'\0')[0] for i in (provider, module, function, name)]
        if (names[:3] == [b'profile', b'', b'']
                and re.fullmatch(rb'(?:tick|profile)-[0-9]+[A-Za-z]*', names[-1])):
            selectors.add(b':'.join(names).decode('ascii'))
    return sorted(selectors)


def split_clause(text):
    names = []
    start = 0
    for match in CLAUSE_DELIMITER.finditer(text):
        delimiter = match[1]
        if delimiter is None:
            continue
        names.append(text[start:match.start()])
        if delimiter != ',':
            return names, text[match.start():]
        start = match.end()
    return names + [text[start:]], ''


def selector_program(clauses, lookup=None):
    """Expand each command-line clause to an ordinary D source clause."""
    statements, requested = [], []
    for flag, text in clauses:
        names, statement = split_clause(text)
        parts = []
        for name in names:
            name = name.strip()
            if not name:
                raise ValueError(f'-{flag} requires a probe selector')
            if flag == 'i':
                identifier = option_number(name)
                if not 0 < identifier < 0xffffffff:
                    raise ValueError(f'Invalid DTrace probe ID {name!r}')
                probe = lookup(identifier)
                fields = tuple(probe[field] for field in PROBE_NAME_FIELDS)
                if any(re.search(r'[:/{},\s]', part) for part in fields):
                    raise DtraceError(f'Probe ID {identifier} has a name that cannot be written as a D selector')
                requested.append((fields, identifier))
            else:
                fields = name.split(':')
                last = PROBE_SPEC_LAST[flag]
                if len(fields) > last + 1:
                    raise ValueError(f'Too many selector components for -{flag}: {name!r}')
                fields = [''] * (last + 1 - len(fields)) + fields + [''] * (3 - last)
                requested.append(None)
            parts.append(':'.join(fields))
        tokens = [match[1] for match in CLAUSE_TOKEN.finditer(statement) if match[1] is not None]
        source = ', '.join(parts) + ' ' + statement
        if not tokens or tokens[-1] != '}':
            source += '\n{}'
        statements.append(source)
    return '\n'.join(statements) + '\n', requested


def pin_probe_ids(program, requested):
    """Keep numeric selectors bound to their native ID when enabling the DOF."""
    if not any(requested):
        return program
    verify_program(program)
    _, _, _, stride, count, start, *_ = DOF_HEADER.unpack_from(program)
    sections = [DOF_SECTION.unpack_from(program, start + i * stride) for i in range(count)]
    probes = [struct.unpack_from('<I', program, offset)[0]
              for kind, _, _, _, offset, extent in sections if kind == DOF_SECT_ECBDESC and extent >= 24]
    if len(probes) != len(requested):
        raise DtraceError('The compiler changed the number of enabled probe clauses')
    written = {}
    patched = bytearray(program)
    for index, choice in zip(probes, requested):
        identifier = 0 if choice is None else choice[1]
        if written.setdefault(index, identifier) != identifier:
            raise DtraceError('The compiler shared a descriptor between different probe selections')
        if choice is None:
            continue
        expected, identifier = choice
        if index >= count or sections[index][0] != DOF_SECT_PROBEDESC or sections[index][5] < DOF_PROBE.size:
            raise DtraceError('The compiler omitted a numeric probe descriptor')
        location = sections[index][4]
        strings, *offsets, original = DOF_PROBE.unpack_from(program, location)
        if strings >= count or sections[strings][0] != DOF_SECT_STRTAB:
            raise DtraceError('The compiler omitted probe selector strings')
        base, size = sections[strings][4:6]
        table = program[base:base + size]
        fields = tuple(table[offset:].partition(b'\0')[0] for offset in offsets)
        if any(offset >= size for offset in offsets) or fields != tuple(name.encode() for name in expected):
            raise DtraceError(f'The compiler changed the selector resolved for probe ID {identifier}')
        if original not in (0, identifier):
            raise DtraceError(f'The compiler assigned a different ID to probe {identifier}')
        struct.pack_into('<I', patched, location + DOF_PROBE.size - 4, identifier)
    return bytes(patched)


def capture_source(socket, clauses, verbose=False):
    if not any(flag == 'i' for flag, _ in clauses):
        return selector_program(clauses)

    dt = Dtracep(socket, verbose=verbose)
    try:
        dt.hello()
        dt.open()
        return selector_program(clauses, lru_cache(maxsize=None)(dt.probe))
    finally:
        try:
            if dt.handle:
                dt.close()
        finally:
            dt.sock.close()


def records(data, layout):
    offset = 0
    while offset + 4 <= len(data):
        key, = struct.unpack_from('<I', data, offset)
        if not key:
            offset += 4
            continue
        size, fields = layout(key)
        if size < 4 or offset + size > len(data):
            raise DtraceError(f'Truncated DTrace record {key} at {offset:#x}')
        items = []
        for field in fields:
            action, extent, where = field[:3]
            if where < 4 or where + extent > size:
                raise DtraceError(f'Invalid DTrace layout for record {key}')
            items.append((action, data[offset + where:offset + where + extent]))
        yield key, items
        offset += size
    if any(data[offset:]):
        raise DtraceError('Nonzero partial record at the end of a DTrace snapshot')


def value(data):
    return int.from_bytes(data, 'little') if len(data) in (1, 2, 4, 8) else data.hex()


def stack_values(action, data, arg):
    if action == DTRACEACT_STACK:
        depth = len(data) // 4 if arg is None else arg
        if len(data) != depth * 4:
            raise DtraceError('Invalid Vita kernel stack extent')
        return None, depth, struct.unpack(f'<{depth}I', data), ()
    if arg is None:
        arg = len(data) // 8 - 1
    depth, strings = arg & 0xffffffff, arg >> 32
    end = (depth + 1) * 8
    if depth < 1 or not end + strings <= len(data) < end + strings + 8:
        raise DtraceError('Invalid Vita user stack extent')
    pid, *pcs = struct.unpack_from(f'<{depth + 1}Q', data)
    labels = data[end:end + strings].split(b'\0')[:-1] if strings else ()
    return pid, depth, pcs, labels


class StackSymbols:
    def __init__(self, kernel=(), processes=()):
        groups = {0: list(kernel)}
        self.user_label_width = 0
        for pid, start, end, module, label in processes:
            groups.setdefault(pid, []).append((start, end, module, label))
            # Room for the annotation marker, module separator, a 64-bit
            # hexadecimal offset and the NUL used by the native consumer.
            self.user_label_width = max(self.user_label_width, len(module.encode()) + len(label.encode()) + 22)
        self.ranges = {}
        for pid, rows in groups.items():
            rows.sort()
            largest = 0
            index = []
            for start, end, module, label in rows:
                largest = max(end, largest)
                index.append((start, end, largest, module, label))
            self.ranges[pid] = ([row[0] for row in index], index)

    def resolve(self, pid, address):
        if pid == 0:
            return None
        starts, rows = self.ranges.get(0 if pid is None else pid, ((), ()))
        index = bisect_right(starts, address) - 1
        while index >= 0:
            start, end, largest, module, label = rows[index]
            if largest <= address:
                break
            if address < end:
                return start, module, label
            index -= 1
        return None

    def label(self, pid, pc):
        address = pc & ~1  # The low bit marks Thumb state in a Vita PC.
        if match := self.resolve(pid, address):
            start, module, label = match
            offset = address - start
            suffix = f'+{offset:#x}' if offset else ''
            return f'{module}`{label}{suffix}'
        return None


def address_text(action, data, symbols):
    user_address = action in USER_ADDRESS_ACTIONS
    if len(data) != (16 if user_address else 8):
        raise DtraceError('Invalid DTrace address record extent')
    if user_address:
        pid, address = struct.unpack('<QQ', data)
    else:
        pid = None
        address, = struct.unpack('<Q', data)
    if match := symbols.resolve(pid, address):
        start, module, label = match
        if action in (DTRACEACT_MOD, DTRACEACT_UMOD):
            text = module
        else:
            text = f'{module}`{label}'
            offset = address - start
            if action == DTRACEACT_UADDR and offset:
                text += f'+{offset:#x}'
    else:
        text = f'{address:#x}'
    return '  ' + text + ' ' * max(0, 50 - len(text.encode()))


def record_field(action, data, descriptor=None, symbols=None):
    field = dict(action=action, value=value(data))
    if action in USER_ADDRESS_ACTIONS and len(data) == 16:
        field['pid'], field['address'] = struct.unpack('<QQ', data)
    if action in KERNEL_ADDRESS_ACTIONS and len(data) == 8:
        field['address'], = struct.unpack('<Q', data)
    if action in STACK_ACTIONS:
        pid, depth, pcs, labels = stack_values(action, data, None if descriptor is None else descriptor.arg)
        frames = []
        for index, pc in enumerate(pcs):
            if not pc:
                break
            frame = {'pc': pc}
            if symbols is not None and (label := symbols.label(pid, pc)) is not None:
                frame['symbol'] = label
            if index < len(labels) and labels[index]:
                frame['annotation'] = labels[index].decode('utf-8', 'replace')
            frames.append(frame)
        field['stack'] = dict(scope='kernel' if pid is None else 'user', depth=depth, frames=frames)
        if pid is not None:
            field['stack']['pid'] = pid
    return field


def mapped_elf_symbols(elf, delta, executable, relative):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'razor'))
    try:
        from pft import image_functions
    finally:
        sys.path.pop(0)
    for address, name, size in image_functions(elf, delta, executable, relative):
        for segment in executable:
            end = segment.address + delta + segment.filesz
            if segment.address + delta <= address < end:
                yield address, (address + min(max(size, 1), end - address), elf.path.name, name)
                break


def target_symbols(specifications, *, modules=None):
    # Reuse the same Vita ELF relocation and symbol rules as PFT.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'razor'))
    try:
        from pft import load_image
    finally:
        sys.path.pop(0)

    symbols, regions = {}, []
    for specification in specifications:
        elf, delta, executable, relative = load_image(specification)
        image = [(segment.address + delta, segment.address + delta + segment.filesz)
                 for segment in executable]
        regions.extend(image)
        if modules is not None:
            for _, segments in modules:
                text = [(base, base + size) for flags, base, size in segments if flags & 1 and size]
                if text and min(image)[0] == min(text)[0] and all(
                        any(lo <= start < stop <= hi for lo, hi in text) for start, stop in image):
                    break
            else:
                raise ValueError(f'{elf.path} does not match a loaded executable region in that process')
        for address, symbol in mapped_elf_symbols(elf, delta, executable, relative):
            symbols.setdefault(address, symbol)
    regions.sort()
    if any(stop > start for (_, stop), (start, _) in zip(regions, regions[1:])):
        raise ValueError('Overlapping executable regions in the DTrace symbol map')
    if not symbols:
        raise ValueError('DTrace symbol map has no named functions')
    return [(address, *entry) for address, entry in sorted(symbols.items())]


def process_symbols(socket, specifications):
    by_pid = {}
    for spec in specifications:
        identity, sep, image = spec.partition(':')
        try:
            pid = int(identity, 0)
        except ValueError:
            pid = 0
        if not sep or not image or not 0 < pid < 1 << 32:
            raise ValueError('Expected --user-elf PID:FILE[=TEXT_BASE]')
        by_pid.setdefault(pid, []).append(image)
    if not by_pid:
        return []
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'devkit'))
    try:
        from deci4p_client import Pipe
        from dbgp import DBGP, DebugPort
    finally:
        sys.path.pop(0)
    rows = []
    with Pipe(socket, DBGP) as pipe:
        for pid, images in sorted(by_pid.items()):
            modules = list(DebugPort(pipe, pid).modules())
            rows.extend((pid, *entry) for entry in target_symbols(images, modules=modules))
    return rows


def user_elf_selection(text):
    identity, sep, module = text.partition(':')
    try:
        pid = int(identity, 0)
    except ValueError:
        pid = 0
    if not 0 < pid <= 0xffffffff or sep and not module:
        raise argparse.ArgumentTypeError('Expected --find-user-elf PID[:MODULE]')
    return pid, module or None


def elf_search_paths(explicit, env):
    paths = list(explicit)
    for variable in ('SCE_PSP2_DTRACE_SELF_DIR', 'SCE_PSP2_DTRACE_UPRX_DIR'):
        paths.extend(Path(path) for path in env.get(variable, '').split(';') if path)
    return tuple(path for path in dict.fromkeys(paths) if path.is_dir())


def selected_user_module(pid, selection, modules, process=None):
    if selection is None:
        fingerprint = process.get('fingerprint') if process is not None else None
        matched = [row for row in modules if fingerprint and row.get('fingerprint') == fingerprint]
        if len(matched) > 1:
            matched = [row for row in matched if row.get('path') == process.get('path')]
    else:
        matched = [row for row in modules if selection in (row['name'], row.get('path'),
                                                            module_basename(row.get('path', '')),
                                                            hex(row['id']))]
    if len(matched) != 1:
        label = selection if selection is not None else 'main executable'
        raise DtraceError(f'PID {pid:#x} has no unique loaded module for {label!r}')
    return matched[0]


def find_user_elf(module, paths):
    fingerprint = module.get('fingerprint')
    matches = {}
    for path in elf_candidates(module, paths):
        matched = match_loaded_velf(path, module)
        if matched is None:
            continue
        elf, digest, mappings = matched
        symbols = {}
        for segment, wire in mappings:
            if segment.flags & 1 and segment.filesz:
                for address, symbol in mapped_elf_symbols(elf, wire['address'] - segment.address, [segment], True):
                    symbols.setdefault(address, symbol)
        if symbols:
            matches.setdefault(digest, (path, symbols))
    if len(matches) > 1:
        raise DtraceError(f'Multiple distinct local ELFs match {module["name"]!r} fingerprint {fingerprint:#010x}')
    if not matches:
        raise DtraceError(f'No symbol-bearing VitaSDK VELF for {module["name"]!r} with fingerprint '
                          f'{(fingerprint or 0):#010x} and the loaded segment sizes')
    digest, (path, symbols) = next(iter(matches.items()))
    return path, digest.hex(), [(address, *symbol) for address, symbol in sorted(symbols.items())]


def find_process_symbols(dt, selections, paths, explicit=()):
    if not paths:
        raise DtraceError('Provide --elf-path or set SCE_PSP2_DTRACE_SELF_DIR or SCE_PSP2_DTRACE_UPRX_DIR')
    modules = lru_cache(maxsize=None)(dt.module_info)
    processes = lru_cache(maxsize=None)(dt.process_info)
    found, symbols, seen = [], [], set()
    mapped = {}
    for pid, selection in selections:
        module = selected_user_module(pid, selection, modules(pid), processes(pid) if selection is None else None)
        key = pid, module['id']
        if key in seen:
            continue
        seen.add(key)
        executable = [(segment['address'], segment['address'] + segment['size'])
                      for segment in module['segments'] if segment['permissions'] & 1]
        if any(owner == pid and any(start < high and stop > low for low, high in executable)
               for owner, start, stop, _, _ in explicit):
            continue
        previous = mapped.setdefault(pid, [])
        if any(start < high and stop > low for start, stop in executable for low, high in previous):
            raise DtraceError(f'Overlapping loaded executable regions for PID {pid:#x}')
        path, digest, rows = find_user_elf(module, paths)
        previous.extend(executable)
        symbols.extend((pid, *row) for row in rows)
        found.append(dict(pid=pid, module_id=module['id'], module=module['name'], elf=str(path.resolve()),
                          sha256=digest, fingerprint=module['fingerprint'], text_base=min(start for start, _ in executable)))
    return symbols, found


def native_stack_descriptor(field, label_width):
    depth, strings = field.arg & 0xffffffff, field.arg >> 32
    extent = (depth + 1) * 8 + strings
    if not depth or not extent <= field.size < extent + 8:
        raise DtraceError('Invalid Vita user stack descriptor')
    extra = depth * label_width if strings == 0 and field.size == extent else 0
    return field._replace(size=field.size + 8 + extra, arg=(strings + extra) << 32 | depth)


def native_address_layout(extent, fields, label_width=0):
    """Expand Vita user address and stack keys to the Linux libdtrace layout."""
    if not any(field.action in USER_ADDRESS_ACTIONS + USER_STACK_ACTIONS for field in fields):
        return None
    expanded, delta = [], 0
    for field in fields:
        updated = field
        if field.action in USER_ADDRESS_ACTIONS:
            if field.size != 16:
                raise DtraceError('Invalid Vita user address tuple size')
            updated = field._replace(size=24)
        elif field.action in USER_STACK_ACTIONS:
            updated = native_stack_descriptor(field, label_width)
        alignment = field.alignment or 1
        offset = (field.offset + delta + alignment - 1) & -alignment
        expanded.append(updated._replace(offset=offset))
        delta = offset + updated.size - field.offset - field.size
    return (extent + delta + 7) & -8, expanded


def buffered_report(sink, payload, flags, presence, probe, record, aggregate):
    def heading(title=''):
        return b'dtrace: ' + (title.encode() + b':' if title else b'') + b'\n'

    def field(name, data):
        if not isinstance(data, bytes):
            data = str(data).encode()
        return f'dtrace: {name:>20} => '.encode() + data + b'\n'

    def quoted(data):
        # The SDK callback prints the terminating NUL as part of the string.
        return b'<NULL>' if data is None else b'"' + data.replace(b'\n', b'\\n') + b'\0"'

    report = [heading('>>> Called buffer handler'), heading(), heading('  dtrace_bufdata'),
              field('dtbda_buffered', quoted(payload))]
    for bit, name in ((1, 'dtbda_probe'), (4, 'dtbda_aggdata'), (2, 'dtbda_recdesc')):
        report.append(field(name, '<non-NULL>' if presence & bit else '<NULL>'))
    names = [name for bit, name in ((2, 'AGGVAL'), (1, 'AGGKEY'), (4, 'AGGFORMAT'), (8, 'AGGLAST'))
             if flags & bit]
    if flags & ~15:
        names.append('???')
    suffix = '(' + ' | '.join(names) + ')' if names else ''
    report.extend((field('dtbda_flags', f'{flags:#x} {suffix}'), heading()))
    if probe is not None:
        report.append(heading('  dtrace_probedesc'))
        for label, name in zip(('provider', 'mod', 'func', 'name'), PROBE_NAME_FIELDS):
            report.append(field('dtpd_' + label, quoted(probe[name].encode())))
        report.append(heading())
    if record is not None:
        action, size, offset, sample = record
        report.extend((heading('  dtrace_recdesc'), field('dtrd_action', action), field('dtrd_size', size)))
        if aggregate is not None:
            preview = sample[:min(8, size)].hex(' ')
            offset = f'{offset} (data: {preview}{" ..." if size > 8 else ""})'
        report.extend((field('dtrd_offset', offset), heading()))
    if aggregate is not None:
        identifier, variable, count = aggregate
        report.extend((heading('  dtrace_aggdesc'), field('dtagd_name', quoted(None)),
                       field('dtagd_varid', variable), field('dtagd_id', identifier),
                       field('dtagd_nrecs', count), heading()))
    sink.write(b''.join(report))


class Formatter:
    """Keep one native libdtrace consumer for a single trace session."""

    def __init__(self, executable, *, aggpercpu=False):
        self.executable = executable
        self.aggpercpu = aggpercpu
        self.stack_symbols = StackSymbols()

    def __enter__(self):
        self.prepared = set()
        self.layouts = set()
        self.address_layouts = {}
        self.events = {}
        self.buffering = False
        self.buffered_probe = None
        arguments = [str(self.executable.resolve())]
        if self.aggpercpu:
            arguments.append('--aggpercpu')
        self.process = subprocess.Popen(arguments,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        start_new_session=True)
        return self

    def __exit__(self, _kind, failure, _trace):
        with suppress(BrokenPipeError):
            self.process.stdin.close()
        self.process.stdout.close()
        if failure is not None:
            self.process.terminate()
        if self.process.wait() and failure is None:
            raise DtraceError('The native DTrace formatter failed')

    def read(self, size):
        data = self.process.stdout.read(size)
        if len(data) != size:
            result = self.process.poll()
            suffix = '' if result is None else f' (exit {result})'
            raise DtraceError(f'The native DTrace formatter returned an incomplete result{suffix}')
        return data

    def send(self, command, count, extent, *parts):
        self.process.stdin.write(struct.pack('<3I', command, count, extent))
        for part in parts:
            self.process.stdin.write(part)
        self.process.stdin.flush()

    def start_buffered(self, sink, agg_layout, agg_probe, *, handler=None):
        self.send(FORMAT_BUFFERED, 0, 0)
        if self.read(8) != bytes(8):
            raise DtraceError('The native DTrace formatter could not start buffered output')
        self.buffering = True
        self.buffered_sink = sink
        self.buffered_handler = handler
        self.buffered_agg_layout = agg_layout
        self.buffered_agg_probe = agg_probe

    def emit_buffered(self, payload, flags, presence, probe, record, aggregation):
        if self.buffered_handler is not None:
            record_info = None
            if record is not None:
                action, size, offset, sample = record
                record_info = dict(action=action, size=size, offset=offset, sample=sample[:min(8, size)])
            aggregate_info = None
            if aggregation is not None:
                identifier, variable, count = aggregation
                aggregate_info = dict(id=identifier, variable=variable, records=count)
            deliver_callback(self.buffered_handler, dict(kind='buffered', data=payload, flags=flags,
                                                           presence=presence, probe=probe,
                                                           record=record_info, aggregate=aggregate_info))
        if self.buffered_sink is not None:
            buffered_report(self.buffered_sink, payload, flags, presence, probe, record, aggregation)

    def read_buffered(self, original=None):
        value, = struct.unpack('<I', self.read(4))
        while value == BUFFER_FRAME_TAG:
            extent, presence, flags, action, size, offset, aggregate, variable, count, sample = (
                BUFFER_FRAME.unpack(self.read(BUFFER_FRAME.size)))
            if extent > 1024 * 1024 or presence & ~7:
                raise DtraceError('Invalid native DTrace buffered output')
            probe = self.buffered_probe if presence & 1 else None
            aggregation = None
            if presence & 4:
                if probe is None:
                    probe = self.buffered_agg_probe(aggregate)
                if presence & 2 and aggregate in self.address_layouts:
                    expanded = self.address_layouts[aggregate][1]
                    for source, target in zip(self.buffered_agg_layout(aggregate)[1], expanded):
                        if (action, size, offset) == target[:3]:
                            if source.action in USER_ADDRESS_ACTIONS + USER_STACK_ACTIONS:
                                sample = sample[8:]
                            action, size, offset = source[:3]
                            break
                aggregation = aggregate, variable, count
            elif original is not None and presence & 2:
                action, size, offset = original[:3]
            record = (action, size, offset, sample) if presence & 2 else None
            payload = self.read(extent)
            self.emit_buffered(payload, flags, presence, probe, record, aggregation)
            value, = struct.unpack('<I', self.read(4))
        return value

    def print_aggregations(self):
        self.send(AGG_PRINT, 0, 0)
        if self.read_buffered() or self.read(4) != bytes(4):
            raise DtraceError('The native DTrace formatter could not print remaining aggregations')

    def remaining_aggregation_text(self, layout):
        chunks = []
        # The native walk skips aggregations already printed by printa().
        # Plain text needs no additional probe descriptions from the target.
        self.start_buffered(None, layout, lambda _: None, handler=lambda row: chunks.append(row['data']))
        self.print_aggregations()
        return b''.join(chunks).decode('utf-8', errors='replace')

    def option(self, option, value):
        if value == OPTION_UNSET:
            self.send(FORMAT_OPTION, option, 0)
        else:
            if OPTION_NAMES[option] in AGGSORT_OPTIONS:
                # Every numeric flag value enables it. Positions this large
                # are beyond the formatter's maximum record count.
                value = min(value, 0xffffffff)
            self.send(FORMAT_OPTION, option, 4, struct.pack('<I', value))
        if self.read(8) != bytes(8):
            raise DtraceError(f'The native DTrace formatter rejected {OPTION_NAMES[option]}')

    def type_name(self, declaration):
        if not declaration:
            return '(unknown)'
        encoded = declaration.encode('utf-8') + b'\0'
        if len(encoded) > 128:
            return '(unknown)'
        self.send(FORMAT_TYPE, 0, len(encoded), encoded)
        size, = struct.unpack('<I', self.read(4))
        if not 0 < size < 512:
            raise DtraceError('Invalid native DTrace type name result')
        return self.read(size).decode('utf-8', 'replace')

    @staticmethod
    def pack_layout(descriptors):
        return b''.join(RECDESC.pack(row.action, 0, row.size, row.offset, row.alignment,
                                    row.format_id, row.arg, row.uarg) for row in descriptors)

    def symbols(self, rows, *, scoped=()):
        self.stack_symbols = StackSymbols(rows, scoped)
        data = bytearray()
        all_rows = [(0, *row) for row in rows] + list(scoped)
        for pid, begin, end, module, label in all_rows:
            module = module.encode('utf-8') + b'\0'
            label = label.encode('utf-8') + b'\0'
            if scoped:
                data += struct.pack('<I', pid)
            data += struct.pack('<QQII', begin, end, len(module), len(label)) + module + label
        self.send(PROCESS_SYMBOLS if scoped else TARGET_SYMBOLS, len(all_rows), 0, data)
        if self.read(8) != bytes(8):
            raise DtraceError('The native DTrace formatter rejected the symbol map')

    def native_stack(self, field, updated, raw):
        pid, _, pcs, _ = stack_values(field.action, raw, field.arg)
        original_strings = field.arg >> 32
        strings = updated.arg >> 32
        native = bytes(8) + raw
        if strings and not original_strings:
            labels = [self.stack_symbols.label(pid, pc) for pc in pcs if pc]
            # The Linux consumer prints @-prefixed annotations in vector mode
            # without attempting to resolve the captured PID on the host.
            names = b''.join((b'@' + label.encode() if label else b'') + b'\0' for label in labels)
            native += names.ljust(strings, b'\0')
        if len(native) != updated.size:
            raise DtraceError('Invalid expanded DTrace user stack')
        return native

    def snapshot(self, data, identifiers, layout, *, cpu=0):
        new = sorted(identifiers - self.layouts)
        descs = bytearray()
        for identifier in new:
            size, fields = layout(identifier)
            if self.aggpercpu and fields and AGG_ACTIONS.get(fields[-1].action) == 'llquantize':
                raise DtraceError('llquantize is unavailable in the Vita SDK per-CPU consumer')
            if expanded := native_address_layout(size, fields, self.stack_symbols.user_label_width):
                self.address_layouts[identifier] = expanded
                size, fields = expanded
            descs += struct.pack('<3I', identifier, size, len(fields)) + self.pack_layout(fields)
        layouts_left = len(new)
        cpu_prefix = (struct.pack('<I', cpu),) if self.aggpercpu else ()

        def feed_snapshot(payload):
            nonlocal layouts_left, descs
            self.send(AGG_SNAPSHOT, layouts_left, len(payload), *cpu_prefix, descs, payload)
            if self.read(8) != bytes(8):
                raise DtraceError('The native DTrace formatter rejected an aggregation snapshot')
            layouts_left, descs = 0, b''

        if (len(data) > FORMAT_AGG_LIMIT
                or any(identifier in self.address_layouts for identifier in identifiers)):
            expanded_data = bytearray()
            for identifier, values in records(data, layout):
                size, fields = self.formatter_layout(identifier, layout)
                if size > FORMAT_AGG_LIMIT:
                    raise DtraceError('Expanded DTrace aggregation exceeds the formatter extent')
                start = (len(expanded_data) + 7) & -8
                if start + size > FORMAT_AGG_LIMIT:
                    feed_snapshot(expanded_data)
                    expanded_data, start = bytearray(), 0
                expanded_data.extend(bytes(start + size - len(expanded_data)))
                struct.pack_into('<I', expanded_data, start, identifier)
                for original, field, (action, raw) in zip(layout(identifier)[1], fields, values):
                    if action in USER_ADDRESS_ACTIONS:
                        # Leave the Linux-specific leading word clear.
                        # The captured PID and address remain together.
                        raw = bytes(8) + raw
                    elif action in USER_STACK_ACTIONS:
                        raw = self.native_stack(original, field, raw)
                    at = start + field.offset
                    expanded_data[at:at + field.size] = raw
            data = expanded_data
        feed_snapshot(data)
        self.layouts.update(new)

    def formatter_layout(self, identifier, original):
        expanded = self.address_layouts.get(identifier)
        return original(identifier) if expanded is None else expanded

    def aggregation_rows(self, layout, *, sort=False):
        self.send(AGG_SORTED_RESULTS if sort else AGG_RESULTS, 0, 0)
        while size := struct.unpack('<I', self.read(4))[0]:
            if not 4 <= size <= 256 * 1024:
                raise DtraceError('Invalid native DTrace aggregation result size')
            normal = struct.unpack('<Q', self.read(8))[0]
            row = self.read(size)
            for identifier, fields in records(row, lambda ident: self.formatter_layout(ident, layout)):
                per_cpu = ()
                if self.aggpercpu:
                    extent = len(fields[-1][1])
                    per_cpu = tuple(self.read(extent) for _ in range(VITA_CPUS))
                if identifier in self.address_layouts:
                    restored = []
                    for original, (action, raw) in zip(layout(identifier)[1], fields):
                        if action in USER_ADDRESS_ACTIONS + USER_STACK_ACTIONS:
                            raw = raw[8:8 + original.size]
                        restored.append((action, raw))
                    fields = restored
                yield (identifier, fields, normal, per_cpu) if self.aggpercpu else (identifier, fields, normal)

    def render_stack(self, descriptor, raw, event):
        field = descriptor._replace(offset=8)
        if descriptor.action in USER_STACK_ACTIONS:
            field = native_stack_descriptor(field, self.stack_symbols.user_label_width)
            raw = self.native_stack(descriptor, field, raw)
        _, text = self.render(None, [field], bytes(8) + raw, event=event, buffered_record=descriptor)
        return text

    def render_address(self, descriptor, raw):
        # Resolve from captured maps. The host library's process actions have a
        # different ABI and can interpret a captured PID as a local process.
        text = address_text(descriptor.action, raw, self.stack_symbols)
        if self.buffering:
            presence = 3 if self.buffered_probe is not None else 2
            self.emit_buffered(text.encode(), 0, presence, self.buffered_probe, (*descriptor[:3], bytes(8)), None)
        return text

    def render(self, pattern, descriptors, data, *, event=None, buffered_record=None):
        identifier = descriptors[0].format_id
        encoded = b''
        if pattern is not None and (event is not None or identifier not in self.prepared):
            encoded = pattern + b'\0'
        if event is not None:
            # The native library caches one layout per enabled probe ID.
            # Give each consumed action its own ID in the local consumer.
            local_epid = self.events.setdefault(event, 2 + len(self.events))
            data = struct.pack('<I', local_epid) + data[4:]
        self.send(len(encoded), len(descriptors), len(data), encoded, self.pack_layout(descriptors), data)
        if not self.buffering:
            count, size = struct.unpack('<II', self.read(8))
        else:
            count = self.read_buffered(buffered_record)
            size, = struct.unpack('<I', self.read(4))
        if not 1 <= count <= len(descriptors) or size > 1024 * 1024:
            raise DtraceError('Invalid native DTrace formatter response')
        text = self.read(size)
        if event is None:
            self.prepared.add(identifier)
        return count, text.decode('utf-8', 'replace')


def native_display_value(text):
    token = text.lower()
    if not text or token in UNSET_OPTION_VALUES:
        return OPTION_UNSET
    if token in TRUE_OPTION_VALUES:
        return 1
    number = text.lstrip(' \t\r\n\f\v')
    if re.fullmatch(r'[+-]?(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)', number):
        value = option_number(number.lstrip('+-'))
        value = -value if number.startswith('-') else value
        if 0 <= value < 1 << 63:
            return value
    return None


def runtime_setting(name, text, formatter):
    if name not in DYNAMIC_OPTIONS:
        raise DtraceError(f'DTrace setopt() cannot change {name!r} during capture')
    if formatter is None and name in AGGSORT_OPTIONS | {'stackindent'}:
        raise DtraceError(f'DTrace setopt({name!r}) requires --formatter')
    try:
        option, value = trace_option(f'{name}={text}')
    except argparse.ArgumentTypeError as error:
        raise DtraceError(f'DTrace setopt(): {error}') from error
    if formatter is None and name == 'rawbytes' and value:
        raise DtraceError("DTrace setopt('rawbytes') requires --formatter")
    return option, value


def event_fields(epid, size, descriptors, fields, format_string, formatter, symbols=None, *,
                 runtime_options=None, on_library_fault=None, render_trace=False, buffered=False, on_option=None,
                 display_values=None):
    rows = [record_field(action, raw, descriptor, symbols)
            for descriptor, (action, raw) in zip(descriptors, fields)]
    data = None
    consumed = 0
    for index, desc in enumerate(descriptors):
        pattern = format_string(desc.format_id) if desc.format_id else None
        row = rows[index]
        if pattern is not None:
            row.update(format_id=desc.format_id, format=pattern.decode('utf-8', 'replace'))
        if index < consumed:
            continue
        if (runtime_options is not None and desc.action == DTRACEACT_LIBACT
                and desc.arg in SETOPT_ACTIONS):
            if index + 1 >= len(fields):
                raise DtraceError('DTrace setopt() is missing its value record')
            following = descriptors[index + 1]
            if (following.action, following.arg, following.uarg) != (desc.action, desc.arg, desc.uarg):
                raise DtraceError('Invalid DTrace setopt() value record')
            name = fields[index][1].partition(b'\0')[0].decode('utf-8', 'replace')
            raw = fields[index + 1][1]
            text = raw.partition(b'\0')[0].decode('utf-8', 'replace') if len(raw) > 8 else '1'
            consumed = index + 2
            try:
                option, new_value = runtime_setting(name, text, formatter)
            except DtraceError as error:
                if on_library_fault is None:
                    raise
                on_library_fault(str(error))
                continue
            previous = runtime_options.get(option, DEFAULT_HOST_RATE if name in ('aggrate', 'switchrate') else None)
            row['setopt'] = dict(name=name, previous=previous, value=new_value)
            if name in HOST_BOOLEAN_OPTIONS:
                native_value = native_display_value(text)
                if native_value is not None:
                    row['setopt']['native_value'] = native_value
                native_previous = 1 if previous else OPTION_UNSET
                if display_values is not None:
                    native_previous = display_values.get(option, native_previous)
                    display_values[option] = native_value
                if native_previous is not None:
                    row['setopt']['native_previous'] = native_previous
            runtime_options[option] = new_value
            if formatter is not None and name in FORMAT_OPTIONS:
                formatter.option(option, new_value)
            if on_option is not None:
                on_option(row['setopt'])
            continue
        if formatter is None:
            continue
        render_scalar = (render_trace or runtime_options is not None
                         and any(runtime_options.get(OPTIONS[name]) for name in ('quiet', 'rawbytes')))
        record = {'buffered_record': desc} if buffered else {}
        if desc.action == DTRACEACT_DIFEXPR and desc.size and (render_scalar or buffered):
            field = desc._replace(offset=8, format_id=0)
            _, text = formatter.render(None, [field], bytes(8) + fields[index][1], event=(epid, index), **record)
            if render_scalar:
                row['text'] = text
            continue
        if desc.action in STACK_ACTIONS:
            row['text'] = formatter.render_stack(desc, fields[index][1], (epid, index))
            continue
        if desc.action in ADDRESS_ACTIONS:
            row['text'] = formatter.render_address(desc, fields[index][1])
            continue
        if desc.action not in (DTRACEACT_PRINTF, DTRACEACT_PRINTA, DTRACEACT_LIBACT):
            continue
        group = descriptors[index:]
        event = (epid, index) if buffered else None
        if desc.action == DTRACEACT_PRINTF and pattern is None:
            continue
        if desc.action != DTRACEACT_PRINTF:
            end = index + 1
            while end < len(descriptors):
                following = descriptors[end]
                if following.uarg != desc.uarg or following.action != desc.action:
                    break
                if desc.action == DTRACEACT_LIBACT and following.arg != desc.arg:
                    break
                end += 1
            group = descriptors[index:end]
            event = (epid, index)
            if desc.action == DTRACEACT_LIBACT:
                operation = AGG_LIBACT.get((desc.arg, len(group)))
                if operation is None:
                    continue
                group = [field._replace(arg=operation) for field in group]
        if data is None:
            data = bytearray(size)
            struct.pack_into('<I', data, 0, epid)
            for layout, (_, raw) in zip(descriptors, fields):
                data[layout.offset:layout.offset + layout.size] = raw
        if event is None:
            count, row['text'] = formatter.render(pattern, group, data)
        else:
            count, rendered = formatter.render(pattern, group, data, event=event, **record)
            if desc.action in (DTRACEACT_PRINTF, DTRACEACT_PRINTA):
                row['text'] = rendered
        consumed = index + count
    return rows


def merge_aggregate(kind, previous, words):
    if kind == 'min':
        return min(previous[0], words[0]),
    if kind == 'max':
        return max(previous[0], words[0]),
    if kind == 'stddev':
        # Sum of squares is an unsigned 128-bit value in the last two words.
        mask = (1 << 64) - 1
        squares = ((previous[3] & mask) << 64 | previous[2] & mask) + (
            (words[3] & mask) << 64 | words[2] & mask)
        return previous[0] + words[0], previous[1] + words[1], squares & mask, squares >> 64
    merged = tuple(a + b for a, b in zip(previous, words))
    if kind in ('lquantize', 'llquantize'):
        return (previous[0] or words[0], *merged[1:])
    return merged


def aggregate_values(kind, words):
    if kind in ('count', 'sum', 'min', 'max'):
        return dict(value=words[0])
    if kind in ('avg', 'stddev'):
        values = dict(count=words[0], sum=words[1])
        if kind == 'stddev':
            mask = (1 << 64) - 1
            values['sum_squares'] = (words[3] & mask) << 64 | words[2] & mask
        return values
    return dict(buckets=words)


class Aggregations:
    def __init__(self, symbols=None):
        self.rows = {}
        self.normalizations = {}
        self.per_cpu = {}
        self.key_fields = {}
        self.symbols = symbols

    def update(self, aggid, fields, *, normal=1, descriptors=None, per_cpu=(), combine=True):
        if len(fields) < 2 or len(fields[0][1]) != 8:
            raise DtraceError(f'Aggregation {aggid} is missing its compiler variable ID')
        variable = value(fields[0][1])
        keys = tuple(fields[1:-1])
        action, data = fields[-1]
        kind = AGG_ACTIONS.get(action)
        if kind is None or not data or len(data) % 8:
            raise DtraceError(f'Unsupported aggregation action {action:#x}')
        value_layout = struct.Struct(f'<{len(data) // 8}q')
        words = value_layout.unpack(data)
        expected = {'count': 1, 'min': 1, 'max': 1, 'sum': 1, 'avg': 2, 'stddev': 4}
        if kind in expected and len(words) != expected[kind]:
            raise DtraceError(f'Invalid DTrace {kind} aggregation size')
        index = variable, kind, keys
        if combine:
            previous = self.rows.get(index)
            if previous is None:
                layouts = descriptors[1:-1] if descriptors is not None else [None] * len(keys)
                self.key_fields[index] = [record_field(action, raw, layout, self.symbols)
                                          for layout, (action, raw) in zip(layouts, keys)]
            else:
                parameterized = kind in ('lquantize', 'llquantize')
                if len(previous) != len(words) or (parameterized and previous[0] != words[0]):
                    raise DtraceError(f'Inconsistent aggregation layout for variable {variable}')
                words = merge_aggregate(kind, previous, words)
            self.rows[index] = words
            if normal != 1:
                self.normalizations[index] = normal
        if per_cpu:
            cpu_words = tuple(value_layout.unpack(raw) for raw in per_cpu)
            if index in self.per_cpu:
                cpu_words = tuple(merge_aggregate(kind, prior, words)
                                  for prior, words in zip(self.per_cpu[index], cpu_words))
            self.per_cpu[index] = cpu_words

    def results(self, *, native_order=False):
        items = self.rows.items()
        for (variable, kind, keys), words in (items if native_order else sorted(items)):
            index = variable, kind, keys
            row = dict(kind='aggregation', variable=variable, operation=kind,
                       keys=self.key_fields[index], **aggregate_values(kind, words))
            if normal := self.normalizations.get(index):
                row['normalization'] = normal
            if index in self.per_cpu:
                row['per_cpu'] = [dict(cpu=cpu, **aggregate_values(kind, values))
                                  for cpu, values in enumerate(self.per_cpu[index])]
            yield row


def probe_report_attributes(probe):
    def literal(name):
        return name and not any(character in name for character in '[?*\\')

    if not literal(probe['provider']):
        fallback = dict(name='Unstable', data='Unstable', dependency='Common')
        return fallback, fallback
    attributes = probe['provider_info']['attributes']
    selected = [attributes['provider'], *(attributes[field] for field in PROBE_NAME_FIELDS[1:]
                                         if literal(probe[field]))]
    minimum = {key: min((part[key] for part in selected), key=order.index)
               for key, order in (('name', STABILITIES), ('data', STABILITIES), ('dependency', DEPENDENCIES))}
    return minimum, attributes['args']


def probe_listing_row(identifier, provider, module, function, name):
    columns = (str(identifier), provider, module, function)
    padded = (' ' * max(0, width - len(value.encode('utf-8'))) + value
              for value, width in zip(columns, (5, 10, 17, 33)))
    return ' '.join((*padded, name)) + '\n'


def probe_report(probe, resolve_type=None):
    lines = [probe_listing_row(probe['id'], *(probe[field] for field in PROBE_NAME_FIELDS))]
    if 'provider_info' not in probe or 'arguments' not in probe:
        return lines[0]
    description, arguments = probe_report_attributes(probe)
    for title, attributes in (('Probe Description Attributes', description), ('Argument Attributes', arguments)):
        lines += [f'\n\t{title}\n',
                  f'\t\tIdentifier Names: {attributes["name"]}\n',
                  f'\t\tData Semantics:   {attributes["data"]}\n',
                  f'\t\tDependency Class: {attributes["dependency"]}\n']
    lines.append('\n\tArgument Types\n')
    if probe['arguments']:
        for index, argument in enumerate(probe['arguments']):
            declaration = argument['translated_type'] or argument['native_type']
            name = resolve_type(declaration) if resolve_type is not None else (declaration or '(unknown)')
            lines.append(f'\t\targs[{index}]: {name}\n')
    else:
        lines.append('\t\tNone\n')
    lines.append('\n')
    return ''.join(lines)


def list_probes(dt, selector, output, *, bulk=False, probe_info=False, text_report=False,
                verbose_report=False, formatter=None):
    try:
        dt.hello()
        dt.open()
        providers = lru_cache(maxsize=None)(dt.provider) if probe_info or verbose_report else None
        resolve_type = lru_cache(maxsize=None)(formatter.type_name) if formatter is not None else None
        probes = dt.all_probes(selector) if bulk else dt.probes(selector)
        if text_report or verbose_report:
            output.write(probe_listing_row('ID', 'PROVIDER', 'MODULE', 'FUNCTION', 'NAME'))
        for probe in probes:
            if providers is not None:
                try:
                    probe['provider_info'] = providers(probe['provider'])
                except DtraceIoctlError as error:
                    probe['provider_info_error'] = error.result
                else:
                    try:
                        probe['arguments'] = list(dt.probe_arguments(probe['id']))
                    except DtraceIoctlError as error:
                        probe['arguments_error'] = error.result
            if verbose_report:
                output.write(probe_report(probe, resolve_type))
            elif text_report:
                output.write(probe_listing_row(probe['id'], *(probe[field] for field in PROBE_NAME_FIELDS)))
            else:
                output.write(json.dumps(probe, separators=(',', ':')) + '\n')
    finally:
        try:
            if dt.handle:
                dt.close()
        finally:
            dt.sock.close()


def target_info(dt, output, *, process=None, modules=None):
    try:
        dt.hello()
        if process is not None:
            result = dt.process_info(process)
        else:
            result = dt.module_info(modules)
        output.write(json.dumps(result, separators=(',', ':')) + '\n')
    finally:
        dt.sock.close()


def grab_process(dt, pid):
    """Read the same DTRACEP process descriptor used by the SDK's libproc grab."""
    try:
        dt.hello()
        process = dt.process_info(pid)
    finally:
        dt.sock.close()
    if process is None:
        raise DtraceError(f'No DTrace process {pid:#x}')
    return process


def watch_target_exit(resources, socket, pid):
    """Read matching native LOADP terminal notices without leasing a protocol."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'devkit'))
    try:
        from deci4p_client import MAX_PAYLOAD, subscribe
    finally:
        sys.path.pop(0)
    stream = resources.enter_context(subscribe(socket, 'loading'))
    stream.setblocking(False)
    pending = b''

    def read_notice():
        nonlocal pending
        try:
            data = stream.recv(65536)
        except BlockingIOError:
            return None
        if not data:
            raise ConnectionError('Target Manager closed the LOADP event subscription')
        lines = (pending + data).split(b'\n')
        pending = lines.pop()
        if len(pending) > MAX_PAYLOAD:
            raise ValueError('Oversized Target Manager loading event')
        for line in lines:
            event = json.loads(line)
            if event.get('pid') == pid and event.get('kind') in ('process_exit', 'process_kill'):
                return event
        return None

    return read_notice


def diagnostics_notification(output):
    def report(notice):
        output.write(json.dumps(dict(kind='notification', **notice), separators=(',', ':')) + '\n')
    return report


@contextmanager
def interrupt_capture():
    requested = None

    def request_stop(signum, _frame):
        nonlocal requested
        if requested is None:
            requested = signal.Signals(signum)

    previous = {signal.SIGINT: signal.signal(signal.SIGINT, request_stop)}
    if signal.getsignal(signal.SIGTERM) != signal.SIG_IGN:
        previous[signal.SIGTERM] = signal.signal(signal.SIGTERM, request_stop)
    try:
        yield lambda: requested
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def flow_annotation(probe, epid, previous, following, indent):
    name, provider, identifier = probe['name'], probe['provider'], probe['id']
    flow = 'none'
    for candidate, adjacent in (('entry', previous), ('return', following)):
        start = name.find(candidate)
        if start < 0 or start + len(candidate) != len(name) or (start and name[start - 1] != '-'):
            continue
        if adjacent is None or adjacent[0] == epid or adjacent[1] != identifier:
            flow = candidate
        break
    if flow == 'return':
        indent = max(0, indent - 2)
    prefixes = {'none': '| ', 'entry': ' => ' if provider == 'syscall' else ' -> ',
                'return': ' <= ' if provider == 'syscall' else ' <- '}
    return dict(kind=flow, indent=indent, prefix=prefixes[flow]), indent + (2 if flow == 'entry' else 0)


def probe_display(cpu, probe, flow, *, first, quiet):
    """Return the SDK heading and probe prefix for one visible event."""
    function = probe['function']
    if flow is not None:
        name = ' ' * flow['indent'] + flow['prefix'] + function
        if flow['kind'] == 'none':
            name += ':' + probe['name']
        # The native terminal formatter pads the UTF-8 byte extent.
        padding = ' ' * max(0, 41 - len(name.encode('utf-8')))
        heading = f'{"CPU":>3} {"FUNCTION":<41}\n' if first else ''
        return heading, f'{cpu:3d} {name}{padding} '
    if quiet:
        return '', ''
    name = function + ':' + probe['name']
    padding = ' ' * max(0, 32 - len(name.encode('utf-8')))
    heading = f'{"CPU":>3} {"ID":>6} {"FUNCTION:NAME":>32}\n' if first else ''
    return heading, f'{cpu:3d} {probe["id"]:6d} {padding}{name} '


FAULTS = {
    1: ('BADADDR', 'invalid address'),
    2: ('BADALIGN', 'invalid alignment'),
    3: ('ILLOP', 'illegal operation'),
    4: ('DIVZERO', 'divide-by-zero'),
    5: ('NOSCRATCH', 'out of scratch space'),
    6: ('KPRIV', 'invalid kernel access'),
    7: ('UPRIV', 'invalid user access'),
    8: ('TUPOFLOW', 'tuple stack overflow'),
    9: ('BADSTACK', 'bad stack'),
    1000: ('LIBRARY', 'library-level fault'),
}
UNKNOWN_FAULT = ('UNKNOWN', 'unknown fault')
STATUS_DROPS = {
    'dynamic_drops': 'DYNAMIC', 'dynamic_rinsing_drops': 'DYNRINSE',
    'dynamic_dirty_drops': 'DYNDIRTY', 'speculation_drops': 'SPEC',
    'speculation_busy_drops': 'SPECBUSY', 'speculation_unavailable_drops': 'SPECUNAVAIL',
    'stack_overflows': 'STKSTROVERFLOW', 'double_errors': 'DBLERROR',
}
STATUS_DROP_MESSAGES = {
    'DYNAMIC': ('dynamic variable drop', ''), 'DYNRINSE': ('dynamic variable drop', ' with non-empty rinsing list'),
    'DYNDIRTY': ('dynamic variable drop', ' with non-empty dirty list'), 'SPEC': ('speculative drop', ''),
    'SPECBUSY': ('failed speculation', ' (available buffer(s) still busy)'),
    'SPECUNAVAIL': ('failed speculation', ' (no speculative buffer available)'),
    'STKSTROVERFLOW': ('jstack()/ustack() string table overflow', ''), 'DBLERROR': ('error', ' in ERROR probe enabling'),
}


def drop_message(tag, count, cpu, *, tagged=False):
    plural = 's' if count > 1 else ''
    if cpu is not None:
        prefix = 'aggregation ' if tag == 'AGGREGATION' else ''
        message = f'{count} {prefix}drop{plural} on CPU {cpu}'
    else:
        name, suffix = STATUS_DROP_MESSAGES[tag]
        message = f'{count} {name}{plural}{suffix}'
    if tagged:
        # The native drop callback uses an 80-byte buffer including its NUL.
        message = f'[DTRACEDROP_{tag}] {message}'[:79]
    return f'dtrace: {message}\n'


@contextmanager
def capture_display(path, *, buffered, json_file):
    if path is not None:
        stream = path.open('xb') if buffered else path.open('x', encoding='utf-8')
        with stream:
            yield stream
    elif buffered:
        yield (sys.stdout if json_file else sys.stderr).buffer
    else:
        yield None


def fault_record(cpu, fields, enabled, probe_description):
    if len(fields) != 5 or any(action != DTRACEACT_DIFEXPR or len(raw) != 8 for action, raw in fields):
        raise DtraceError('Invalid internal ERROR probe record')
    epid, action, offset, fault, address = (int.from_bytes(raw, 'little') for _, raw in fields)
    epid, action, offset, fault = (n & 0xffffffff for n in (epid, action, offset, fault))
    if offset & 0x80000000:
        offset -= 1 << 32
    probe = enabled(epid)[0]
    return dict(kind='fault', cpu=cpu, epid=epid, probe_id=probe, probe=probe_description(probe),
                action=action, dif_offset=offset, fault=fault,
                tag='DTRACEFLT_' + FAULTS.get(fault, UNKNOWN_FAULT)[0], address=address)


def fault_message(row):
    selector = ':'.join(row['probe'].get(field, '') for field in PROBE_NAME_FIELDS)
    prefix = f'dtrace: error on enabled probe ID {row["epid"]} (ID {row["probe_id"]}: {selector}): '
    fault = row['fault']
    if fault == 1000 and 'message' in row:
        return prefix + row['message'] + '\n'
    reason = FAULTS.get(fault, UNKNOWN_FAULT)[1]
    if fault in (1, 2, 9):
        reason += f' ({row["address"]:#x})'
    action = row['action']
    if action >= 1 << 31:
        action -= 1 << 32
    where = 'predicate' if action == 0 else f'action #{action}'
    offset = row['dif_offset']
    if offset != -1:
        where += f' at DIF offset {offset}'
    return f'{prefix}{reason} in {where}\n'


def deliver_callback(handler, row):
    if handler is not None and handler(deepcopy(row)) in (-1, 1):
        raise DtraceError(f'DTrace {row["kind"]} callback requested abort')


def trace(dt, program, seconds, output, formatter=None, symbols=None, overrides=None,
          *, bulk=False, show_options=False, stop_requested=None, hardware_context=None,
          diagnostics=False, show_enabled=False, allow_unmatched=False, text_output=None,
          buffered_output=None, drop_output=None, drop_tags=False, fault_output=None, aggpercpu=False,
          symbol_modules=(), option_output=None, drop_handler=None, fault_handler=None, option_handler=None,
          buffered_handler=None, sample_drop_output=None, stock_aggregation_refresh=False,
          target_exit=None, display_overrides=None):
    """Capture a program image or ordered image sequence on one handle.

    Return SDK DTRACE_HANDLE_ABORT (-1) or the legacy runner value 1 to stop consumption.
    Buffered callbacks require a Formatter and receive byte data and the
    native flags, presence bits, probe, record and aggregation metadata.
    A sample drop stream reports only the status and snapshot data the capture already reads.
    The stop predicate can return a signal to select the fallback exit code.
    A target exit reader can return a native LOADP terminal notice to end the capture.
    Stock aggregation refresh polls again before consuming each software CPU buffer.
    """
    diagnostics = diagnostics or fault_output is not None
    trace_errors = diagnostics or fault_handler is not None
    refresh_drop_status = diagnostics or drop_output is not None or drop_handler is not None
    drop_text = drop_output if drop_output is not None else sample_drop_output
    buffering = buffered_output is not None or buffered_handler is not None
    display_aggregations = text_output is not None and not buffering
    interrupt_signal = signal.SIGINT
    aggregations = Aggregations(symbols)
    summary = dict(kind='summary', events=0, errors=0, drops=0,
                   aggregation_errors=0, aggregation_drops=0, exit_status=None)
    if trace_errors:
        summary['library_faults'] = 0
    if symbol_modules:
        summary['symbol_modules'] = symbol_modules
    enabled_probes = {}
    display_started = False
    saw_aggregate_records = False
    aggregation_allocated = True
    display_values = {}
    killed = False

    def emit(row):
        output.write(json.dumps(row, separators=(',', ':')) + '\n')

    def emit_fault(row):
        deliver_callback(fault_handler, row)
        if fault_output is not None:
            fault_output.write(fault_message(row))
        if diagnostics:
            emit(row)

    @lru_cache(maxsize=None)
    def enabled(epid):
        if epid in enabled_probes:
            return enabled_probes[epid]
        if trace_errors:
            return dt.eprobe(epid, metadata=True, include_user_arg=True)
        return dt.eprobe(epid, metadata=True)

    probe_description = lru_cache(maxsize=None)(dt.probe)
    format_string = lru_cache(maxsize=None)(dt.format_string)

    @lru_cache(maxsize=None)
    def agg_description(identifier):
        return dt.aggdesc(identifier, metadata=True, include_epid=True)

    @lru_cache(maxsize=None)
    def agg_layout(identifier):
        if buffering:
            return agg_description(identifier)[:2]
        return dt.aggdesc(identifier, metadata=True)

    def agg_probe(identifier):
        epid = agg_description(identifier)[2]
        return probe_description(enabled(epid)[0]) if epid else None

    def emit_event(cpu, epid, fields, description, flow):
        nonlocal display_started
        probe, size, descriptors = enabled(epid)[:3]
        heading, label = '', ''
        if flow is not None or text_output is not None:
            heading, label = probe_display(cpu, description, flow, first=not display_started,
                                          quiet=settings.get(OPTIONS['quiet'], 0))
        display_started = True
        for action, data in fields:
            if action == DTRACEACT_EXIT:
                if len(data) != 4:
                    raise DtraceError('Invalid native exit() record')
                summary['exit_status'], = struct.unpack('<i', data)

        def library_fault(message):
            emit_fault(dict(kind='fault', cpu=cpu, epid=epid, probe_id=probe, probe=description,
                            action=-1, dif_offset=-1, fault=1000, tag='DTRACEFLT_LIBRARY',
                            address=0, message=message))
            summary['library_faults'] += 1

        def option_changed(option):
            deliver_callback(option_handler, dict(kind='option_change', cpu=cpu, epid=epid,
                                                  probe_id=probe, probe=description, **option))

        if buffering:
            formatter.buffered_probe = description
        row = dict(kind='event', cpu=cpu, epid=epid, probe_id=probe, probe=description,
                   fields=event_fields(epid, size, descriptors, fields, format_string, formatter,
                                       symbols, runtime_options=settings,
                                       on_library_fault=library_fault if trace_errors else None,
                                       render_trace=text_output is not None,
                                       buffered=buffering,
                                       on_option=option_changed if option_handler is not None else None,
                                       display_values=display_values))
        if flow is not None:
            row['flow'] = dict(flow, text=label)
            if heading:
                row['flow']['heading'] = heading
        if text_output is not None:
            text_output.write(heading + label)
            for field in row['fields']:
                text_output.write(field.get('text', ''))
            if not settings.get(OPTIONS['quiet']):
                text_output.write('\n')
        emit(row)
        summary['events'] += 1

    def emit_drop(tag, count, cpu=None, total=None):
        if drop_text is not None:
            drop_text.write(drop_message(tag, count, cpu, tagged=drop_tags))
        if not diagnostics and drop_handler is None:
            return
        row = dict(kind='drop', tag='DTRACEDROP_' + tag, count=count)
        if cpu is not None:
            row['cpu'] = cpu
        if total is not None:
            row['total'] = total
        deliver_callback(drop_handler, row)
        if diagnostics:
            emit(row)

    previous_drops = dict.fromkeys(STATUS_DROPS, 0)

    def sample_status():
        nonlocal killed
        native = dt.status()
        if native.killed:
            killed = True
            raise DtraceError('processing aborted: Abort due to systemic unresponsiveness')
        if refresh_drop_status or drop_text is not None:
            for field, tag in STATUS_DROPS.items():
                total = getattr(native, field)
                count = total - previous_drops[field]
                if count > 0:
                    emit_drop(tag, count, total=total)
                previous_drops[field] = total
        return native

    def consume_aggregations():
        nonlocal saw_aggregate_records
        if not aggregation_allocated:
            return
        for cpu in range(VITA_CPUS):
            rv, data, errors, drops = dt.snapshot(cpu, aggregation=True)
            if rv & 0xffffffff == DTRACE_ENOENT:
                continue
            dt.check('AGGSNAP', rv)
            summary['aggregation_errors'] += errors
            summary['aggregation_drops'] += drops
            if drops:
                emit_drop('AGGREGATION', drops, cpu=cpu)
            identifiers = set()
            for aggid, fields in records(data, agg_layout):
                identifiers.add(aggid)
                if not native_aggs:
                    aggregations.update(aggid, fields, descriptors=agg_layout(aggid)[1])
            if identifiers and (native_aggs or aggpercpu or display_aggregations):
                if aggpercpu:
                    formatter.snapshot(data, identifiers, agg_layout, cpu=cpu)
                else:
                    formatter.snapshot(data, identifiers, agg_layout)
                saw_aggregate_records = True

    def consume_events(cpus, stopped, hardware_buffers=None, *, defer_end=True, split_begin_cpu=None):
        end_events = []

        def consume_buffer(cpu, data, oldest, begin_only=None):
            if stock_aggregation_refresh:
                # The SDK clears its aggregation deadline before each principal pass.
                agg_poll.last = time.monotonic_ns()
                consume_aggregations()
            previous = None
            indent = 0
            current, lookahead = tee(records(data, lambda key: enabled(key)[1:3]))
            first_record = next(lookahead, None)
            # SDK return lookahead wraps the physical ring even when its
            # next non-padding entry is the first record in drain order.
            for (epid, fields), next_record in zip(current, chain(lookahead, (first_record if oldest else None,))):
                probe, _, _, *metadata = enabled(epid)
                description = probe_description(probe)
                flow = None
                if settings.get(OPTIONS['flowindent']):
                    following = (next_record[0], enabled(next_record[0])[0]) if next_record else None
                    flow, indent = flow_annotation(description, epid, previous, following, indent)
                previous = epid, probe
                fault = None
                if trace_errors and metadata == [1]:
                    if description['provider'] != 'dtrace' or description['name'] != 'ERROR':
                        raise DtraceError('Invalid probe for the internal ERROR enabling')
                    fault = fault_record(cpu, fields, enabled, probe_description)
                if begin_only is not None:
                    # Stock assigns internal ERROR by the failed probe's identity.
                    source = fault['probe'] if fault is not None else description
                    is_begin = source['provider'] == 'dtrace' and source['name'] == 'BEGIN'
                    if is_begin != begin_only:
                        continue
                if fault is not None:
                    emit_fault(fault)
                    continue
                event = (cpu, epid, fields, description, flow)
                if stopped and defer_end and description['provider'] == 'dtrace' and description['name'] == 'END':
                    end_events.append(event)
                else:
                    emit_event(*event)

        shared_buffer = None
        for cpu in cpus:
            drops = 0
            oldest = 0
            if hardware_buffers is None:
                if settings[DTRACEOPT_BUFPOLICY] == DTRACEOPT_BUFPOLICY_RING:
                    rv, data, errors, drops, oldest = dt.snapshot(cpu, include_oldest=True)
                else:
                    rv, data, errors, drops = dt.snapshot(cpu)
                if rv & 0xffffffff == DTRACE_ENOENT:
                    continue
                dt.check('BUFSNAP', rv)
                summary['errors'] += errors
                summary['drops'] += drops
            else:
                data = hardware_buffers[cpu]
            if cpu == split_begin_cpu:
                shared_buffer = (cpu, data, oldest)
                consume_buffer(*shared_buffer, begin_only=True)
            else:
                consume_buffer(cpu, data, oldest)
            if drops:
                emit_drop('PRINCIPAL', drops, cpu=cpu)
        if shared_buffer is not None:
            consume_buffer(*shared_buffer, begin_only=False)
        for event in end_events:
            emit_event(*event)

    stack = ExitStack()
    hardware = None
    try:
        if (text_output is not None or buffering) and formatter is None:
            raise ValueError('Native text and buffered callbacks require a DTrace formatter')
        if aggpercpu and (formatter is None or not formatter.aggpercpu):
            raise ValueError('Per-CPU aggregations require an aggpercpu formatter session')
        programs = (program,) if isinstance(program, (bytes, bytearray)) else tuple(program)
        required, embedded = program_requirements(programs, display_values=display_values)
        settings = DEFAULT_OPTIONS | embedded | (overrides or {})
        for option, value in settings.items():
            check_option(option, value)
            if option in DISPLAY_OPTION_IDS and option in (overrides or {}):
                display_values[option] = 1 if value else OPTION_UNSET
        if display_overrides:
            display_values.update(display_overrides)
        # Four CPUs allocate one buffer per speculative stream. Bound the
        # explicit reservation as well as the individual option values.
        n = settings.get(OPTIONS['nspec'], 1)
        size = settings.get(OPTIONS['specsize'], 32 * 1024)
        if n > 32 or n * size > MAX_REGISTER_BUFSIZE:
            raise ValueError('DTrace speculation exceeds 32 streams or 512 KiB per CPU')
        switching = settings[DTRACEOPT_BUFPOLICY] == DTRACEOPT_BUFPOLICY_SWITCH
        fill_hw = settings[DTRACEOPT_BUFPOLICY] == POLICIES['fill_hw']
        filling = fill_hw or settings[DTRACEOPT_BUFPOLICY] == DTRACEOPT_BUFPOLICY_FILL
        if stock_aggregation_refresh and fill_hw:
            raise ValueError('Stock aggregation refresh requires software buffers')
        if fill_hw and hardware_context is None:
            raise ValueError('DTrace fill_hw requires a PAMP capture context')
        format_settings = {option: value for option, value in settings.items()
                           if OPTION_NAMES[option] in FORMAT_OPTIONS}
        if formatter is None and any(OPTION_NAMES[option] in AGGSORT_OPTIONS | {'stackindent'}
                                     for option in format_settings):
            raise ValueError('DTrace aggregation sorting and stack indentation require --formatter')
        if formatter is None and format_settings.get(OPTIONS['rawbytes']):
            raise ValueError('DTrace rawbytes requires --formatter')
        native_aggs = formatter is not None and (buffering or aggregate_sort_requested(settings)
                        or any(uses_aggregation_consumer(image) for image in programs))
        if formatter is not None:
            for option, value in format_settings.items():
                formatter.option(option, value)
        if buffering:
            formatter.start_buffered(buffered_output, agg_layout, agg_probe, handler=buffered_handler)
        # The 3.65 kernel clamps STATUSRATE to ten seconds at GO.
        status_rate = min(settings.get(OPTIONS['statusrate'], DEFAULT_HOST_RATE), MAX_STATUS_RATE)
        dt.hello()
        dt.open()
        rv, conf = dt.ioctl(IOC_CONF, bytes(0x30))
        dt.check('CONF', rv)
        version, registers, tuples, model = struct.unpack_from('<4I', conf)
        if required[0] > version or required[1] > registers or required[2] > tuples or model != 1:
            raise DtraceError('The compiler and DevKit use different DIF or CTF models')
        # These defaults affect the record layout when a clause has no
        # explicit depth or string size, so set them before enabling any image.
        early = {option: settings[option] for option in (OPTIONS['strsize'], OPTIONS['ustackframes'])
                 if option in settings}
        selectors = sorted({selector for image in programs for selector in profile_selectors(image)})
        wire_programs = tuple(override_layout_options(image, early) for image in programs) if early else programs
        if early:
            dt.check('record options', dt.enable(options_dof(early)))
        for selector in selectors:
            # Lookup at cursor zero asks the provider to create a timer
            # probe before ENABLE matches its concrete description.
            next(dt.probes(selector), None)
        summary['matched_probes'] = 0
        for index, image in enumerate(wire_programs, 1):
            operation = f'ENABLE program image {index}' if len(wire_programs) > 1 else 'ENABLE'
            summary['matched_probes'] += dt.check(operation, dt.enable(image))
        if not summary['matched_probes'] and not allow_unmatched:
            label = 'any program image' if len(wire_programs) > 1 else 'the program'
            raise DtraceError(f'No probes matched {label}')
        dt.check('runtime options', dt.enable(options_dof(target_options(settings))))
        if trace_errors and dt.check('ERROR helper', dt.enable(error_dof())) != 1:
            raise DtraceError('The internal ERROR enabling must match one probe')
        if bulk or show_enabled:
            enabled_probes = (dt.all_eprobes(metadata=True, include_user_arg=True) if trace_errors or show_enabled
                              else dt.all_eprobes(metadata=True))
        if show_enabled:
            for epid, (probe, size, descriptors, user_arg) in sorted(enabled_probes.items()):
                emit(dict(kind='enabled_probe', epid=epid, probe=probe_description(probe),
                          size=size, user_arg=user_arg, records=[field._asdict() for field in descriptors]))
        if fill_hw:
            hardware = stack.enter_context(hardware_context())
            hardware.start()
        rv, go_data = dt.ioctl(IOC_GO, bytes(4))
        dt.check('GO', rv)
        start_cpu = int.from_bytes(go_data, 'little')
        stopped = False
        try:
            begin = time.monotonic_ns()
            if show_options or option_output is not None or stock_aggregation_refresh:
                raw_options = dt.option_dof()
                actual = verify_program(raw_options, options_only=True, readback=True)[1]
                if stock_aggregation_refresh:
                    aggregation_allocated = actual.get(DTRACEOPT_AGGSIZE, 0) > 0
                if option_output is not None:
                    option_output.write(raw_options)
                if show_options:
                    summary['options'] = {OPTION_NAMES[option] if option < len(OPTION_NAMES) else str(option): value
                                          for option, value in actual.items() if value != OPTION_UNSET}
                    if sizes := sorted({size for image in programs for size in compiled_string_sizes(image)}):
                        summary['compiled_string_sizes'] = sizes
            deadline = begin + round(seconds * 10**9)
            status_poll, agg_poll, buf_poll = PollSchedule(), PollSchedule(), PollSchedule()
            cpus = range(VITA_CPUS)
            begin_order = sorted(cpus, key=lambda cpu: cpu != start_cpu)
            begin_pending = True
            end_cpu = None
            while True:
                now = time.monotonic_ns()
                if status_poll.ready(now, status_rate):
                    native = sample_status()
                reason = None
                if native.exiting:
                    reason = 'exit'
                elif filling and native.filled_buffers:
                    reason = 'filled'
                elif hardware is not None and hardware.stopped():
                    reason = 'hardware-full'
                elif stop_requested is not None and (requested := stop_requested()):
                    reason = 'interrupt'
                    if isinstance(requested, signal.Signals):
                        interrupt_signal = requested
                elif target_exit is not None and (notice := target_exit()):
                    reason = 'target-exit'
                    summary['target_event'] = notice
                elif now >= deadline or time.monotonic_ns() >= deadline:
                    reason = 'timeout'
                if reason is not None:
                    if reason == 'interrupt' and text_output is not None:
                        text_output.write('\n')
                    rv, stop_data = dt.ioctl(IOC_STOP, bytes(4))
                    dt.check('STOP', rv)
                    stopped = True
                    if (len(stop_data) == 4 and
                            (fill_hw or not begin_pending or (len(go_data) == 4 and start_cpu in cpus))):
                        cpu = int.from_bytes(stop_data, 'little', signed=True)
                        if cpu in cpus:
                            end_cpu = cpu
                    refresh_status = reason in ('exit', 'filled', 'interrupt', 'target-exit')
                    if hardware is not None:
                        hardware.stop()
                        native = sample_status()
                    elif refresh_drop_status or refresh_status:
                        final_status = sample_status()
                        if diagnostics or refresh_status:
                            native = final_status
                    summary.update(stop_reason=reason, native_status=native._asdict())
                # Where both deadlines are due, consume aggregations
                # before principal records, as stock dtrace_work does.
                if stopped or (switching and agg_poll.ready(time.monotonic_ns(),
                                                            runtime_interval(settings, 'aggrate'))):
                    consume_aggregations()
                if stopped or (switching and buf_poll.ready(time.monotonic_ns(),
                                                            runtime_interval(settings, 'switchrate'))):
                    if hardware is None:
                        order = begin_order if begin_pending else cpus
                        split_begin_cpu = None
                        if stopped:
                            if end_cpu is None:
                                order = begin_order
                            elif begin_pending and end_cpu == start_cpu:
                                # Drain BEGIN, other CPUs, then the shared buffer's remainder.
                                split_begin_cpu = start_cpu
                            else:
                                order = sorted(order, key=lambda cpu: cpu == end_cpu)
                        consume_events(order, stopped, defer_end=end_cpu is None, split_begin_cpu=split_begin_cpu)
                        begin_pending = False
                    else:
                        buffers, details = hardware.read(settings[DTRACEOPT_BUFSIZE])
                        summary.update(hardware_trace=details, errors=native.errors, drops=None)
                        # Stock's hardware consumer moves the whole STOP CPU buffer last.
                        order = sorted(cpus, key=lambda cpu: cpu == end_cpu)
                        consume_events(order, stopped, buffers, defer_end=end_cpu is None)
                if stopped:
                    break
                wake = min(deadline, status_poll.last + status_rate)
                if switching:
                    wake = min(wake, agg_poll.last + runtime_interval(settings, 'aggrate'),
                               buf_poll.last + runtime_interval(settings, 'switchrate'))
                remaining = (wake - time.monotonic_ns()) / 10**9
                time.sleep(max(0, min(remaining, 0.1 if stop_requested or target_exit else seconds)))
            # The stock plain-text separator follows the final drain even in quiet mode.
            if text_output is not None:
                text_output.write('\n')
            if buffering:
                formatter.print_aggregations()
            elif display_aggregations and saw_aggregate_records:
                text_output.write(formatter.remaining_aggregation_text(agg_layout))
        finally:
            if not stopped and not killed:
                dt.ioctl(IOC_STOP, bytes(4))
    finally:
        # A killed trace still owns its handles, but transport errors during
        # release must not hide the native status failure.
        with suppress(DtraceError, OSError) if killed else nullcontext():
            try:
                stack.__exit__(*sys.exc_info())
            finally:
                try:
                    if dt.handle:
                        dt.close()
                finally:
                    dt.sock.close()
    sorted_rows = aggregate_sort_requested(settings)
    if native_aggs or aggpercpu:
        for identifier, fields, normal, *cpu_rows in formatter.aggregation_rows(agg_layout, sort=sorted_rows):
            aggregations.update(identifier, fields, normal=normal, descriptors=agg_layout(identifier)[1],
                                per_cpu=cpu_rows[0] if cpu_rows else (), combine=native_aggs)
    for row in aggregations.results(native_order=sorted_rows):
        emit(row)
    if show_options:
        summary['host_options'] = {OPTION_NAMES[option]: value for option, value in settings.items()
                                   if OPTION_NAMES[option] in HOST_OPTIONS}
        for name in ('aggrate', 'switchrate'):
            summary['host_options'].setdefault(name, DEFAULT_HOST_RATE)
        summary['host_options']['statusrate'] = status_rate
        if aggpercpu:
            summary['host_options']['aggpercpu'] = True
        if drop_tags:
            summary['host_options']['droptags'] = True
    emit(summary)
    if summary['exit_status'] is not None:
        return summary['exit_status']
    if summary['stop_reason'] == 'interrupt':
        return 128 + interrupt_signal
    if details := summary.get('hardware_trace'):
        if details['gaps'] or details['incomplete_cpus']:
            return 1
    return 0


def main():
    with ExitStack() as resources:
        return run_command(resources)


def run_command(resources):
    parser = argparse.ArgumentParser(description=__doc__,
                                     epilog='Pass D source macro arguments after --.')
    parser.add_argument('--socket', type=Path, help='DECI4p control socket for target operations')
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--dof', type=Path, action='append', metavar='FILE',
                        help='compiled Vita program DOF. Repeat to enable images in order on one handle')
    source.add_argument('--script', type=Path, help='D source passed to --compiler')
    source.add_argument('--list', nargs='?', const=':::', metavar='PROBE',
                        help='list available probes in JSON, optionally matching a DTrace selector')
    source.add_argument('-l', dest='list_text', action='store_true',
                        help='list all available probes in the SDK text table')
    source.add_argument('--process-info', type=option_number, metavar='PID',
                        help='read the native DTrace process descriptor')
    source.add_argument('--module-info', type=option_number, metavar='PID',
                        help='read native DTrace module descriptors for a process (0x10005 for all)')
    source.add_argument('--read-options', type=Path, metavar='FILE',
                        help='report numeric settings from a saved ILP32 or LP64 option DOF without a target')
    source.add_argument('--read-histograms', type=Path, metavar='JSONL',
                        help='report native labels and counts for saved quantize and lquantize rows')
    source.add_argument('--read-program', type=Path, metavar='DOF',
                        help='inspect clauses, DIF, provider tables, option descriptors and relocations in saved DOF')
    parser.add_argument('--option', action='append', default=[], choices=OPTION_NAMES, metavar='NAME',
                        help='select a named option for --read-options')
    for flag, what in (('P', 'provider'), ('m', 'module'), ('f', 'function'), ('n', 'name'), ('i', 'numeric ID')):
        parser.add_argument('-' + flag, metavar='CLAUSE', dest='clauses', action='append',
                            type=lambda text, flag=flag: (flag, text),
                            help=f'add a repeatable D clause selected by probe {what}')
    parser.add_argument('--bulk', action='store_true',
                        help='use the native bulk probe or enabled-probe query')
    parser.add_argument('--probe-info', action='store_true',
                        help='add provider stability, typed argument descriptors and native query errors to --list')
    parser.add_argument('-v', dest='verbose_probes', action='store_true',
                        help='print the probe argument and stability report with --list')
    parser.add_argument('--show-options', action='store_true',
                        help='include effective runtime options and compiled string widths in the summary')
    parser.add_argument('--show-enabled', action='store_true',
                        help='emit the target’s enabled probe and action descriptors before capture')
    parser.add_argument('--stock-aggregation-refresh', action='store_true',
                        help='refresh allocated aggregates before each software principal buffer pass')
    parser.add_argument('--diagnostics', '--fault-text', action='store_true',
                        help='capture fault and drop details in JSON and print fault diagnostics on stderr')
    parser.add_argument('-Z', dest='allow_unmatched', action='store_true',
                        help='allow capture when no probes match any program image')
    parser.add_argument('-a', dest='trace_options', action='append_const', const=('grabanon', True),
                        help='report anonymous tracing availability on Vita 3.65 (alias for -x grabanon)')
    parser.add_argument('--hardware-trace', type=Path, metavar='FILE',
                        help='retain native PA blocks from a bufpolicy=fill_hw capture')
    parser.add_argument('--compiler', help='command prefix receiving SCRIPT OUTPUT.dof, such as "wine dtrace-compile.exe"')
    parser.add_argument('--compiler-options', action='store_true',
                        help='save compiler options in a companion DOF and use source buffer precedence')
    parser.add_argument('--target-pid', type=option_number, metavar='PID',
                        help='bind $target to a verified Vita PID when compiling D source')
    parser.add_argument('--stop-on-target-exit', action='store_true',
                        help='stop and drain on native LOADP exit or kill of --target-pid')
    parser.add_argument('--user-symbol', action='append', type=user_symbol_binding, default=[],
                        metavar='NAME=ADDRESS', help='resolve a user SETX relocation in the program DOF')
    parser.add_argument('--options-dof', type=Path,
                        help='one compiler options DOF overriding the options embedded in all program images')
    parser.add_argument('--host-options', type=Path,
                        help='apply the host-options companion emitted with precompiled --dof inputs')
    parser.add_argument('--options-out', type=Path, metavar='FILE',
                        help='save a new file containing the target\'s effective options DOF after GO')
    parser.add_argument('-b', '--bufsize', dest='trace_options', action=TraceOptionAction, metavar='SIZE',
                        help='set the per-CPU trace buffer size')
    parser.add_argument('-x', dest='trace_options', action=TraceOptionAction, metavar='OPTION[=VALUE]',
                        help='set a runtime option (' + ', '.join(sorted(SUPPORTED_OPTIONS))
                        + '), or retain per-CPU aggregations with -x aggpercpu (requires --formatter). '
                          'Use -x core for an exit-time host core dump. '
                          'Use -x droptags for tagged drop reports on stderr. '
                          'Use -x errtags to include tags in source compiler diagnostics. '
                          'Use -x defaultargs for omitted source macro arguments. '
                          'Use -x argref to permit unused trailing source macro arguments. '
                          'Use -x amin=ATTR to require minimum source stability. '
                          'Use -x version=VERSION to select the D source language level. '
                          'Repeat -x libdir=DIR to add D compiler library directories. '
                          'Use -x syslibdir=DIR to replace the compiler system library directory. '
                          'Set strsize at compilation to size fixed string records.')
    parser.add_argument('-F', dest='trace_options', action=TraceOptionAction, nargs=0,
                        help='indent and display entry and return probes')
    parser.add_argument('-q', dest='trace_options', action=TraceOptionAction, nargs=0,
                        help='suppress ordinary probe labels and automatic newlines')
    parser.add_argument('-w', dest='trace_options', action='append_const', const=(OPTIONS['destructive'], 0),
                        help='request the native destructive-action opt-in')
    parser.add_argument('-B', dest='buffered', action='store_true',
                        help='dump native buffered callbacks to --text-out, stdout with --out, or stderr')
    parser.set_defaults(trace_options=[])
    parser.add_argument('--formatter', type=Path,
                        help='dtrace-format for native record text and CTF argument names in -v reports')
    parser.add_argument('--elf', action='append', default=[], metavar='FILE[=TEXT_BASE]',
                        help='exact loaded executable for resolving kernel stack frames and formatted target addresses')
    parser.add_argument('--user-elf', action='append', default=[], metavar='PID:FILE[=TEXT_BASE]',
                        help='loaded executable for resolving user stack frames and addresses in a Vita process')
    parser.add_argument('--find-user-elf', action='append', default=[], metavar='PID[:MODULE]', type=user_elf_selection,
                        help='discover a local symbol-bearing VitaSDK VELF by the loaded module fingerprint '
                             '(default MODULE is the main executable)')
    parser.add_argument('--elf-path', action='append', default=[], metavar='DIR', type=Path,
                        help='local directory for --find-user-elf, before the semicolon-separated '
                             'SCE_PSP2_DTRACE_SELF_DIR and SCE_PSP2_DTRACE_UPRX_DIR paths')
    parser.add_argument('--seconds', type=float, default=1)
    parser.add_argument('--out', type=Path, help='new output file (default stdout)')
    parser.add_argument('--text-out', type=Path, metavar='FILE',
                        help='new native display file with probe output and final aggregates (requires --formatter)')
    parser.add_argument('--verbose', action='store_true')
    cli = sys.argv[1:]
    macro_arguments = []
    if '--' in cli:
        boundary = cli.index('--')
        cli, macro_arguments = cli[:boundary], cli[boundary + 1:]
    args = parser.parse_args(cli)
    cli_display_values = getattr(args, 'native_display_values', {})
    core_requested = ('core', True) in args.trace_options
    if args.host_options is not None:
        if args.dof is None:
            parser.error('--host-options requires precompiled --dof inputs')
        verify_host_options(args.host_options)
        core_requested = True
    if core_requested:
        atexit.register(abort_for_host_core)
        args.trace_options = [(name, value) for name, value in args.trace_options if name != 'core']
    diagnostics = args.diagnostics
    list_selector = ':::' if args.list_text else args.list
    if not math.isfinite(args.seconds) or not 0 < args.seconds <= 600:
        parser.error('--seconds must be in (0, 600]')
    trace_options = {}
    compiler_flags = []
    for name, value in args.trace_options:
        if name in COMPILER_SOURCE_FLAGS:
            compiler_flags.extend(('-x', name))
        elif name in COMPILER_SOURCE_VALUES:
            compiler_flags.extend(('-x', f'{name}={value}'))
        else:
            trace_options[name] = value
    if trace_options.pop('grabanon', False):
        # Native GO claims the anonymous state, so even a check must stay
        # offline. The 3.65 boot-time property provider is a stub.
        raise DtraceError(NO_ANONYMOUS_TRACE)
    drop_tags = trace_options.pop('droptags', False)
    saved_report = any(path is not None for path in (args.read_options, args.read_histograms, args.read_program))
    if args.socket is None and not saved_report:
        parser.error('--socket is required for target operations')
    if args.option and args.read_options is None:
        parser.error('--option requires --read-options')
    single_source = saved_report or any(value is not None for value in
                                      (args.dof, args.script, list_selector, args.process_info, args.module_info))
    if bool(args.clauses) == single_source:
        parser.error('Choose one program, query or group of -P/-m/-f/-n/-i clauses')
    source_compile = args.script is not None or bool(args.clauses)
    if bool(args.compiler) != source_compile:
        parser.error('--compiler and a D script or probe clauses are required together')
    if macro_arguments and not source_compile:
        parser.error('D macro arguments require --compiler and D source')
    if compiler_flags and not source_compile:
        name = compiler_flags[1].partition('=')[0]
        parser.error(f'-x {name} requires --compiler and D source')
    if args.compiler_options and not source_compile:
        parser.error('--compiler-options requires --compiler and D source')
    if args.user_symbol and args.dof is not None and len(args.dof) > 1:
        parser.error('--user-symbol requires a single DTrace program image')
    if (not args.compiler_options
            and any(trace_options.get(option) == OPTION_UNSET for option in COMPILER_NATIVE_UNSET_OPTIONS)):
        parser.error('Unsetting cpu or ustackframes requires --compiler-options')
    if args.target_pid is not None and (not source_compile or not 0 < args.target_pid <= 0xffffffff):
        parser.error('--target-pid requires --compiler, D source and a nonzero 32-bit PID')
    if args.stop_on_target_exit and args.target_pid is None:
        parser.error('--stop-on-target-exit requires --target-pid')
    if args.probe_info and list_selector is None:
        parser.error('--probe-info requires --list')
    if args.verbose_probes and list_selector is None:
        parser.error('-v probe reports require --list')
    if args.buffered and not args.formatter:
        parser.error('-B requires --formatter')
    aggpercpu = trace_options.pop('aggpercpu', False)
    if aggpercpu and not args.formatter:
        parser.error('-x aggpercpu requires --formatter')
    if args.elf_path and not args.find_user_elf:
        parser.error('--elf-path requires --find-user-elf')
    if args.text_out:
        if not args.formatter:
            parser.error('--text-out requires --formatter')
        if any(path is not None and path.resolve() == args.text_out.resolve()
               for path in (args.out, args.hardware_trace)):
            parser.error('--text-out requires a separate output file')
    if args.options_out and any(path is not None and path.resolve() == args.options_out.resolve()
                                for path in (args.out, args.text_out, args.hardware_trace)):
        parser.error('--options-out requires a separate output file')
    metadata = args.process_info is not None or args.module_info is not None
    if metadata or list_selector is not None or saved_report:
        if ((args.formatter and not args.verbose_probes) or args.user_elf or args.find_user_elf or args.elf
                or args.options_dof or args.options_out or args.user_symbol
                or args.trace_options
                or args.show_options or args.show_enabled or diagnostics or args.hardware_trace
                or args.text_out or args.buffered
                or ((metadata or saved_report) and (args.bulk or args.allow_unmatched))):
            parser.error('This query does not use capture settings, formatting or symbol maps')
        if saved_report:
            if args.read_options is not None:
                rows = list(saved_option_rows(args.read_options.read_bytes(), args.option))
            elif args.read_histograms is not None:
                with args.read_histograms.open(encoding='utf-8') as source:
                    rows = list(saved_histogram_rows(source))
            else:
                rows = list(SavedProgram(args.read_program.read_bytes()).rows())
            with (args.out.open('x', encoding='utf-8') if args.out else nullcontext(sys.stdout)) as output:
                for row in rows:
                    output.write(json.dumps(row, separators=(',', ':')) + '\n')
            return
        with (args.out.open('x', encoding='utf-8') if args.out else nullcontext(sys.stdout)) as output, \
                (Formatter(args.formatter) if args.formatter else nullcontext()) as formatter:
            dt = Dtracep(args.socket, verbose=args.verbose)
            if metadata:
                target_info(dt, output, process=args.process_info, modules=args.module_info)
            else:
                list_probes(dt, list_selector, output, bulk=args.bulk, probe_info=args.probe_info,
                            text_report=args.list_text and not args.probe_info,
                            verbose_report=args.verbose_probes, formatter=formatter)
        return
    options = {}
    display_overrides = {}
    ordinary_compiler_policy = False
    target = None
    target_exit = None
    if args.target_pid is not None:
        if args.stop_on_target_exit:
            target_exit = watch_target_exit(resources, args.socket, args.target_pid)
        target = grab_process(Dtracep(args.socket, verbose=args.verbose), args.target_pid)
    if source_compile:
        with TemporaryDirectory() as scratch:
            dof = Path(scratch) / 'program.dof'
            if args.clauses:
                source_file = Path(scratch) / 'selectors.d'
                contents, requested = capture_source(args.socket, args.clauses, args.verbose)
                source_file.write_text(contents, encoding='utf-8')
            else:
                source_file, requested = args.script.resolve(), ()
            # The compiler expands the standalone token in source and includes
            # while preserving quoted strings.
            arguments = compiler_flags.copy()
            if target is not None:
                arguments.extend(('-C', '-D', f'$target={target["pid"]}'))
            forwarded = set()
            if args.compiler_options:
                # Set verified options before compiling so the source
                # pragma can replace them in the emitted options companion.
                for option in COMPILER_NUMERIC_OPTIONS:
                    if option in trace_options:
                        value = trace_options.pop(option)
                        name = OPTION_NAMES[option]
                        unit = 'ns' if name in RATE_OPTIONS else ''
                        compiler_value = '' if value == OPTION_UNSET else f'{value}{unit}'
                        if name in HOST_BOOLEAN_OPTIONS:
                            raw = cli_display_values.get(option)
                            compiler_value = str(raw if raw is not None else 0) if value else ''
                        arguments.extend(('-x', f'{name}={compiler_value}'))
                        forwarded.add(option)
                resize_option = OPTIONS['bufresize']
                if resize_option in trace_options:
                    mode = OPTION_TOKENS['bufresize'][trace_options.pop(resize_option)]
                    arguments.extend(('-x', f'bufresize={mode}'))
                    forwarded.add(resize_option)
                policy = COMPILER_BUFFER_POLICIES.get(trace_options.get(DTRACEOPT_BUFPOLICY))
                if policy is not None:
                    arguments.extend(('-x', f'bufpolicy={policy}'))
                    forwarded.add(DTRACEOPT_BUFPOLICY)
            arguments.extend([str(source_file), str(dof)])
            settings = Path(scratch) / 'options.dof'
            if args.compiler_options:
                arguments.append(str(settings))
            if macro_arguments:
                arguments.extend(('--', *macro_arguments))
            host_options = Path(scratch) / 'host-options'
            compiler_env = dict(os.environ, PSP2_DTRACE_HOST_OPTIONS_OUT=str(host_options))
            try:
                subprocess.run([*shlex.split(args.compiler), *arguments], check=True, env=compiler_env)
            except subprocess.CalledProcessError as error:
                # The stock fatal scanner paths call dtrace_exit(2).
                if error.returncode != 2:
                    raise
                print(f'dtrace_script: {error}', file=sys.stderr)
                return 2
            finally:
                with suppress(FileNotFoundError):
                    verify_host_options(host_options)
                    if not core_requested:
                        atexit.register(abort_for_host_core)
            program = pin_probe_ids(dof.read_bytes(), requested)
            if args.compiler_options:
                options.update(verify_program(settings.read_bytes(), options_only=True,
                                              display_values=display_overrides)[1])
                # Unset native slots are omitted so the DevKit uses its defaults.
                missing = forwarded - options.keys() - COMPILER_NATIVE_UNSET_OPTIONS
                if required_missing := missing - COMPILER_PRESENTATION_DEFAULTS.keys():
                    names = ', '.join(OPTION_NAMES[option] for option in sorted(required_missing))
                    raise ValueError(f'Compiler options DOF is missing forwarded settings: {names}')
                # The compiler omits presentation slots cleared by the CLI or source.
                options.update({option: COMPILER_PRESENTATION_DEFAULTS[option] for option in missing})
                display_overrides.update({option: OPTION_UNSET for option in missing & DISPLAY_OPTION_IDS})
                ordinary_compiler_policy = (DTRACEOPT_BUFPOLICY in forwarded
                                            and options[DTRACEOPT_BUFPOLICY] in COMPILER_BUFFER_POLICIES)
        programs = (program,)
    else:
        programs = tuple(path.read_bytes() for path in args.dof)
    _, embedded = program_requirements(programs)
    user_symbols = {}
    for name, address in args.user_symbol:
        if user_symbols.setdefault(name, address) != address:
            parser.error(f'Conflicting addresses for user symbol {name}')
    if user_symbols:
        programs = (bind_user_symbols(programs[0], user_symbols),)
    if args.options_dof:
        options.update(verify_program(args.options_dof.read_bytes(), options_only=True,
                                      display_values=display_overrides)[1])
    # Preserve explicit runtime overrides whenever a companion requests hardware tracing.
    if ordinary_compiler_policy and options[DTRACEOPT_BUFPOLICY] in COMPILER_BUFFER_POLICIES:
        del trace_options[DTRACEOPT_BUFPOLICY]
    options.update(trace_options)
    display_overrides.update({option: cli_display_values[option]
                              for option in trace_options.keys() & cli_display_values.keys()})
    fill_hw = (embedded | options).get(DTRACEOPT_BUFPOLICY) == POLICIES['fill_hw']
    if args.hardware_trace and not fill_hw:
        parser.error('--hardware-trace requires bufpolicy=fill_hw')
    symbols = target_symbols(args.elf) if args.elf else []
    scoped = process_symbols(args.socket, args.user_elf)
    symbol_modules = []
    if args.find_user_elf:
        paths = elf_search_paths(args.elf_path, os.environ)
        if not paths:
            parser.error('Provide --elf-path or set SCE_PSP2_DTRACE_SELF_DIR or SCE_PSP2_DTRACE_UPRX_DIR')
        dt = Dtracep(args.socket, verbose=args.verbose)
        try:
            dt.hello()
            discovered, symbol_modules = find_process_symbols(dt, args.find_user_elf, paths, explicit=scoped)
        finally:
            dt.sock.close()
        scoped = sorted(scoped + discovered)
    with (args.out.open('x') if args.out else nullcontext(sys.stdout)) as output, \
            (Formatter(args.formatter, aggpercpu=aggpercpu) if args.formatter else nullcontext()) as formatter, \
            (args.hardware_trace.open('x+b') if args.hardware_trace else nullcontext()) as hardware_output, \
            (args.options_out.open('xb') if args.options_out else nullcontext()) as option_output, \
            capture_display(args.text_out, buffered=args.buffered, json_file=args.out) as display_output, \
            interrupt_capture() as stop_requested:
        hardware_context = None
        if fill_hw:
            from dtrace_hw import hardware_capture
            hardware_context = lambda: hardware_capture(args.socket, hardware_output)
        if formatter is not None and (symbols or scoped):
            formatter.symbols(symbols, scoped=scoped)
        if target is not None:
            output.write(json.dumps(dict(kind='target_process', **target), separators=(',', ':')) + '\n')
        if user_symbols:
            output.write(json.dumps(dict(kind='user_symbols', bindings=user_symbols), separators=(',', ':')) + '\n')
        notify = diagnostics_notification(output) if diagnostics else None
        try:
            dt = Dtracep(args.socket, verbose=args.verbose, on_notification=notify)
        except (DtraceError, OSError) as error:
            # Stock dtracep_open exits with -2 if target setup fails before OPEN.
            print(f'dtrace_script: {error}', file=sys.stderr)
            return -2
        return trace(dt,
                     programs[0] if len(programs) == 1 else programs, args.seconds, output, formatter,
                     StackSymbols(symbols, scoped), options, bulk=args.bulk, show_options=args.show_options,
                     stop_requested=stop_requested, hardware_context=hardware_context,
                     diagnostics=diagnostics, show_enabled=args.show_enabled,
                     allow_unmatched=args.allow_unmatched, text_output=None if args.buffered else display_output,
                     buffered_output=display_output if args.buffered else None,
                     drop_output=sys.stderr if args.buffered or drop_tags else None,
                     sample_drop_output=sys.stderr,
                     drop_tags=drop_tags, fault_output=sys.stderr if diagnostics else None, aggpercpu=aggpercpu,
                     symbol_modules=symbol_modules, option_output=option_output,
                     stock_aggregation_refresh=args.stock_aggregation_refresh, target_exit=target_exit,
                     display_overrides=display_overrides)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, DtraceError, subprocess.CalledProcessError) as error:
        sys.exit(f'dtrace_script: {error}')
