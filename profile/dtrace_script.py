#!/usr/bin/env python3
"""Run Vita-compatible compiled DTrace programs over the DevKit's DTRACEP."""
import argparse
import atexit
from copy import deepcopy
from bisect import bisect_right
from contextlib import ExitStack, contextmanager, nullcontext, suppress
from functools import cmp_to_key, lru_cache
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
from dtrace_histogram import HISTOGRAMS, QUANTIZE_BUCKETS, quantize_bucket_value, saved_histogram_rows, signed_word
from vita_elf_match import elf_candidates, match_loaded_velf, module_basename
from vita_prof import (CTF_K_INTEGER, DEPENDENCIES, DIF_TF_BYREF, DIF_TYPE_CTF, DIF_TYPE_STRING, DOF_HEADER, DOF_SECTION,
                       DOF_SECT_ACTDESC, DOF_SECT_ECBDESC,
                       DOF_SECT_DIFOHDR, DOF_SECT_INTTAB, DOF_SECT_OPTDESC, DOF_SECT_PROBEDESC,
                       DOF_SECT_STRTAB, DOF_SECT_URELHDR, DOF_SECF_LOAD,
                       DOF_SECIDX_NONE, DTRACE_DOF_LOAD_LIMIT, DTRACE_ENOENT, DTRACEACT_DIFEXPR, DTRACEACT_EXIT,
                       DTRACEACT_USTACK,
                       DTRACEOPT_AGGSIZE, DTRACEOPT_BUFPOLICY, DTRACEOPT_BUFPOLICY_FILL,
                       DTRACEOPT_BUFPOLICY_RING, DTRACEOPT_BUFPOLICY_SWITCH, DTRACEOPT_BUFSIZE,
                       DTRACEOPT_DYNVARSIZE, IOC_CONF, IOC_GO, IOC_STOP, MAX_PROBE_ARGUMENTS, MAX_REGISTER_BUFSIZE,
                       RECDESC, STABILITIES, Dof, DtraceError, DtraceIoctlError, Dtracep, error_dof)


AGG_ACTIONS = {0x701: 'count', 0x702: 'min', 0x703: 'max', 0x704: 'avg', 0x705: 'sum',
               0x706: 'stddev', 0x707: 'quantize', 0x708: 'lquantize', 0x709: 'llquantize'}
FIXED_AGGREGATION_WORDS = {'count': 1, 'min': 1, 'max': 1, 'avg': 2, 'sum': 1, 'stddev': 4}
NATIVE_AGGREGATION_KINDS = FIXED_AGGREGATION_WORDS.keys() | {'quantize', 'lquantize'}
SCALAR_KEY_WIDTHS = (1, 2, 4, 8)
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
PROBE_TABLE_HEADING = ('ID', 'PROVIDER', 'MODULE', 'FUNCTION', 'NAME')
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
FORMAT_OPTIONS = AGGSORT_OPTIONS | {'quiet', 'rawbytes', 'stackindent', 'strsize'}
DYNAMIC_OPTIONS = HOST_OPTIONS - {'statusrate'}
SUPPORTED_OPTIONS = BUFFER_OPTIONS | RATE_OPTIONS | BOOLEAN_OPTIONS | NUMERIC_OPTIONS | AGGSORT_OPTIONS | {
    'bufpolicy', 'bufresize',
}
POLICIES = {'switch': DTRACEOPT_BUFPOLICY_SWITCH, 'fill': DTRACEOPT_BUFPOLICY_FILL,
            'ring': DTRACEOPT_BUFPOLICY_RING, 'fill_hw': 3}
DEFAULT_OPTIONS = {DTRACEOPT_BUFSIZE: 128 * 1024, DTRACEOPT_AGGSIZE: 128 * 1024,
                   DTRACEOPT_DYNVARSIZE: 128 * 1024, DTRACEOPT_BUFPOLICY: DTRACEOPT_BUFPOLICY_SWITCH}
# The SDK resolves compile options before dynamic and setup-only settings.
# Only capture compiler options are forwarded by the combined source runner.
COMPILER_SOURCE_FLAGS = frozenset({
    'argref', 'cpp', 'cpphdrs', 'defaultargs', 'empty', 'errtags', 'kdefs', 'knodefs',
    'nolibs', 'pspec', 'strip', 'udefs', 'unodefs', 'verbose', 'zdefs',
})
COMPILER_SOURCE_VALUES = {
    'amin': 'an attribute value', 'define': 'a macro definition', 'incdir': 'an include directory',
    'iregs': 'an integer register count', 'late': 'a translator mode', 'libdir': 'a library directory',
    'linkmode': 'a link mode', 'stdc': 'a C language mode', 'syslibdir': 'a system library directory',
    'tregs': 'a tuple register count', 'undef': 'a macro name', 'version': 'a language version',
}
COMPILER_HOST_OPTIONS = frozenset({'aggpercpu', 'core', 'droptags'})
DETACHED_COMPILER_OPTIONS = frozenset({
    'cpppath', 'ctypes', 'debug', 'dtypes', 'evaltime', 'lazyload', 'ldpath', 'linktype',
    'pgmax', 'preallocate', 'tree',
})
SETUP_OPTIONS = OPTIONS.keys() - DYNAMIC_OPTIONS
COMPILE_OPTIONS = COMPILER_SOURCE_FLAGS | COMPILER_SOURCE_VALUES.keys() | COMPILER_HOST_OPTIONS | DETACHED_COMPILER_OPTIONS
ACTIVE_COMPILER_MODES = {
    'evaltime': {'exec', 'preinit', 'postinit', 'main'},
    'late': {'dynamic', 'static'},
    'linkmode': {'kernel', 'primary', 'dynamic', 'static'},
    'linktype': {'elf', 'dof'},
    'stdc': {'a', 'c', 's', 't'},
}
ACTIVE_COMPILER_TEXT = {'cpppath', 'define', 'incdir', 'lazyload', 'ldpath', 'libdir', 'syslibdir', 'undef'}
STABILITY_OPTION_LEVELS = frozenset(map(str.lower, STABILITIES))
STABILITY_OPTION_CLASSES = frozenset(map(str.lower, DEPENDENCIES))
SDK_LANGUAGE_VERSIONS = frozenset({
    (1, 0, 0), (1, 1, 0), (1, 2, 0), (1, 2, 1), (1, 2, 2), (1, 3, 0),
    (1, 4, 0), (1, 4, 1), (1, 5, 0), (1, 6, 0), (1, 6, 1), (1, 6, 2),
})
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
SIZE_SCALE = {'k': 1 << 10, 'm': 1 << 20, 'g': 1 << 30, 't': 1 << 40}
RATE_SCALE = {'': 1, 'ns': 1, 'nsec': 1, 'us': 1000, 'usec': 1000, 'ms': 10**6, 'msec': 10**6,
              's': 10**9, 'sec': 10**9, 'm': 60 * 10**9, 'min': 60 * 10**9, 'h': 3600 * 10**9,
              'hour': 3600 * 10**9, 'd': 86400 * 10**9, 'day': 86400 * 10**9}
DEFAULT_HOST_RATE = 10**8
MAX_STATUS_RATE = 10 * 10**9
DTRACEACT_PRINTF, DTRACEACT_PRINTA, DTRACEACT_LIBACT = 3, 4, 5
DTRACEACT_SYSTEM = 0x203
AGG_SNAPSHOT, AGG_RESULTS = 0xffffffff, 0xfffffffe
TARGET_SYMBOLS = 0xfffffffd
PROCESS_SYMBOLS = 0xfffffffc
FORMAT_OPTION = 0xfffffffb
FORMAT_TYPE = 0xfffffffa
FORMAT_BUFFERED = 0xfffffff9
AGG_PRINT = 0xfffffff8
AGG_SORTED_RESULTS = 0xfffffff7
FORMAT_SYSTEM = 0xfffffff6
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
AGGREGATION_STACK_KEYS = (DTRACEACT_STACK, DTRACEACT_USTACK)
FORMAT_AGG_LIMIT = 256 * 1024
VITA_CPUS = 4
NO_ANONYMOUS_TRACE = 'No anonymous tracing state on Vita 3.65 (the firmware property lookup is disabled)'
# Oracle and Sony have different DIF_SUBR_MAX values. The number of
# records in the statement distinguishes their overlapping action IDs.
AGG_CLEAR = 15
AGG_NORMALIZE = 16
AGG_DENORMALIZE = 17
AGG_TRUNCATE = 18
AGG_LIBACT = {(base + op, count): op for base in (46, 47)
              for op, count in ((AGG_CLEAR, 1), (AGG_NORMALIZE, 2), (AGG_DENORMALIZE, 1), (AGG_TRUNCATE, 2))}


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
    elif name in HOST_BOOLEAN_OPTIONS:
        if value not in (0, 1):
            raise ValueError(f'Invalid DTrace {name} setting')
    elif name == 'destructive':
        if not 0 <= value < (1 << 63):
            raise ValueError('Invalid DTrace destructive setting')
    elif name == 'cpu':
        if not 0 <= value < 4:
            raise ValueError('cpu must be 0, 1, 2 or 3')
    elif name in RATE_OPTIONS:
        if not 0 <= value < (1 << 63):
            raise ValueError(f'{name} exceeds the DTrace interval range')
    elif name in AGGSORT_OPTIONS or name == 'stackindent':
        if value != OPTION_UNSET and not 0 <= value < (1 << 63):
            raise ValueError(f'{name} exceeds the DTrace integer range')
    elif not 0 <= value <= 0xffffffff:
        raise ValueError(f'{name} exceeds the DTrace integer range')


def option_number(value):
    # The SDK parses numbers in base zero, including octal.
    return int(value, 8 if re.fullmatch(r'0[0-7]+', value) else 0)


def native_unsigned_option(text):
    # The SDK requires strtoull(base=0) to consume the argument without
    # overflow. Python's int parser alone also accepts underscores and 0b.
    number = re.fullmatch(r'([+-]?)(0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)',
                          text.lstrip(' \t\r\n\f\v'))
    if number is None:
        return None
    sign, digits = number.groups()
    try:
        value = option_number(digits)
    except ValueError:
        return None
    if value >= 1 << 64:
        return None
    return -value & ((1 << 64) - 1) if sign == '-' else value


def option_rate(value):
    match = re.fullmatch(r'([ \t\r\n\f\v]*[+-]?(?:0[xX][0-9a-fA-F]+|[0-9]+))([a-zA-Z]*)', value)
    if match is None:
        # A recognized unit with no number, or an empty value, means zero in the SDK.
        unit = value.lower()
        if value.isascii() and (unit in RATE_SCALE or unit == 'hz'):
            return 0
        raise ValueError(f'Invalid DTrace interval {value!r}')
    number, unit = match.groups()
    count = native_integer_option(number)
    if count is None:
        raise ValueError(f'Invalid DTrace interval {value!r}')
    unit = unit.lower()
    if unit == 'hz':
        return 10**9 // count if count else 0
    if unit not in RATE_SCALE:
        raise ValueError(f'Invalid DTrace interval {value!r}')
    # The SDK stores the low 64 bits of the product.
    return (count * RATE_SCALE[unit]) & ((1 << 64) - 1)


def abort_for_host_core():
    # Stock libdtrace runs this only at process exit, after the CLI has closed
    # its capture resources. Core-file storage follows the host's policy.
    with suppress(OSError, ValueError):
        sys.stdout.flush()
    try:
        print('libdtrace DEBUG: [ forcing coredump ]', file=sys.stderr, flush=True)
    finally:
        os.abort()


def read_host_options(path, *, include_version=False):
    with path.open('rb') as stream:
        data = stream.read(65)
    rows = data[:-1].split(b'\n')
    allowed = {name.encode('ascii') for name in COMPILER_HOST_OPTIONS}
    version_rows = [row.removeprefix(b'version=') for row in rows if row.startswith(b'version=')]
    flags = [row for row in rows if not row.startswith(b'version=')]
    invalid = f'Invalid DTrace host options at {path}'
    if len(data) > 64 or not data.endswith(b'\n') or len(flags) != len(set(flags)) or not set(flags) <= allowed:
        raise ValueError(invalid)
    version = None
    if version_rows:
        if len(version_rows) != 1 or re.fullmatch(rb'[0-9]+\.[0-9]+\.[0-9]+', version_rows[0]) is None:
            raise ValueError(invalid)
        try:
            version = language_version_components(version_rows[0].decode('ascii'))
        except ValueError as error:
            raise ValueError(invalid) from error
        # A newer native compiler can accept levels beyond stock Vita.
        # Such a level by itself does not identify an SDK capture's state.
        if version not in SDK_LANGUAGE_VERSIONS:
            version = None
    options = {row.decode('ascii') for row in flags}
    return (options, version) if include_version else options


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
    if name in DETACHED_COMPILER_OPTIONS:
        raise argparse.ArgumentTypeError(f'{name} is a detached compiler option')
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
        if name in ('bufpolicy', 'bufresize'):
            modes = POLICIES if name == 'bufpolicy' else RESIZE_POLICIES
            number = modes.get(value)
        elif name in BUFFER_OPTIONS:
            scale = SIZE_SCALE.get(value[-1:].lower(), 1) if value[-1:].isascii() else 1
            digits = value[:-1] if scale != 1 else value
            number = 0 if not divider else native_unsigned_option(digits)
            if number is not None:
                number *= scale
        elif name in RATE_OPTIONS:
            number = option_rate(value) if divider else 0
        else:
            number = native_integer_option(value) if divider else 0
            if number == OPTION_UNSET and option in COMPILER_NATIVE_UNSET_OPTIONS:
                return option, OPTION_UNSET
            if name in HOST_BOOLEAN_OPTIONS and number is not None:
                number = int(number != OPTION_UNSET)
            if name == 'destructive' and number == OPTION_UNSET:
                raise ValueError('Omit destructive rather than setting it to off')
        if number is None:
            raise ValueError('Invalid value for specified option')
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
            values[option[0]] = native_integer_option(text) if divider else 0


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
                    elif ((option_name in AGGSORT_OPTIONS or option_name == 'stackindent')
                          and value == (1 << 64) + OPTION_UNSET):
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
        self.last_poll = None
        self.pace_zero = False

    def reanchor(self, now):
        self.last = self.last_poll = now
        self.pace_zero = False

    def next_poll(self, now, interval):
        if self.last is None:
            return now
        # The SDK tests the signed 64-bit difference before advancing its
        # anchor. Computing a wait from that difference also avoids spinning
        # when its signed absolute deadline wraps into the past.
        elapsed = signed_word(now - self.last, 64)
        due = now + max(0, interval - elapsed)
        if interval < 0 or (interval == 0 and self.pace_zero):
            # Negative phases move backwards and a subsequent zero phase
            # cannot advance. Keep transport polls paced in both cases.
            due = max(due, self.last_poll + DEFAULT_HOST_RATE)
        return due

    def ready(self, now, interval):
        if now < self.next_poll(now, interval):
            return False
        if self.last is None:
            self.last = now
        else:
            # One phase per outer work pass preserves the original order.
            # Further overdue phases stay pending across stop checks.
            self.last = signed_word(self.last + interval, 64)
        self.last_poll = now
        if interval < 0:
            self.pace_zero = True
        elif interval > 0 and self.pace_zero:
            # A zero setter during catch-up still needs the transport pace.
            self.pace_zero = signed_word(now - self.last, 64) >= interval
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
        provider_name, module_name, function_name, timer_name = (
            data[base + i:base + extent].partition(b'\0')[0] for i in (provider, module, function, name))
        provider_pattern = any(marker in provider_name for marker in b'[?*\\')
        if ((provider_name in (b'', b'profile') or provider_pattern)
                and not module_name.strip(b'*') and not function_name.strip(b'*')
                and re.fullmatch(rb'(?:tick|profile)-[0-9]+[A-Za-z]*', timer_name)):
            # Native lookup offers the exact name to providers before matching
            # the qualifiers. Prime it once and let ENABLE match the original glob.
            selectors.add(f'profile:::{timer_name.decode("ascii")}')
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


def records(data, layout, *, include_record=False):
    wire = memoryview(data) if include_record else None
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
        if wire is None:
            yield key, items
        else:
            yield key, items, wire[offset:offset + size]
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
    def __init__(self, kernel=(), processes=(), *, module_ranges=()):
        groups = {0: list(kernel)}
        self.module_ranges = {}
        for pid, start, end, module in module_ranges:
            self.module_ranges.setdefault(pid, []).append((start, end, module))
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

    def module(self, pid, address):
        if pid == 0:
            return None
        names = {module for start, end, module in self.module_ranges.get(pid, ()) if start <= address < end}
        return next(iter(names)) if len(names) == 1 else None

    def label(self, pid, pc):
        address = pc & ~1  # The low bit marks Thumb state in a Vita PC.
        if match := self.resolve(pid, address):
            start, module, label = match
            offset = address - start
            suffix = f'+{offset:#x}' if offset else ''
            return f'{module}`{label}{suffix}'
        return None


def address_label(action, pid, address, symbols):
    module_only = action in (DTRACEACT_MOD, DTRACEACT_UMOD)
    if match := symbols.resolve(pid, address):
        start, module, name = match
        if module_only:
            return module
        offset = f'+{address - start:#x}' if action == DTRACEACT_UADDR and address != start else ''
        return f'{module}`{name}{offset}'
    if module := symbols.module(pid, address):
        return module if module_only else f'{module}`{address:#x}'
    return None


def pad_address_label(label):
    return '  ' + label + ' ' * max(0, 50 - len(label.encode()))


def address_text(action, data, symbols):
    user_address = action in USER_ADDRESS_ACTIONS
    if len(data) != (16 if user_address else 8):
        raise DtraceError('Invalid DTrace address record extent')
    if user_address:
        pid, address = struct.unpack('<QQ', data)
    else:
        pid = None
        address, = struct.unpack('<Q', data)
    return pad_address_label(address_label(action, pid, address, symbols) or f'{address:#x}')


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


def target_symbols(specifications, *, modules=None, module_ranges=None):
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
        mapped = image
        if modules is not None:
            matches = []
            for _, segments in modules:
                text = [(base, base + size) for flags, base, size in segments if flags & 1 and size]
                if text and min(image)[0] == min(text)[0] and all(
                        any(lo <= start < stop <= hi for lo, hi in text) for start, stop in image):
                    matches.append(segments)
            if not matches:
                raise ValueError(f'{elf.path} does not match a loaded executable region in that process')
            if len(matches) == 1:
                mapped = [(base, base + size) for _, base, size in matches[0] if size]
        if module_ranges is not None:
            module_ranges.extend((start, end, elf.path.name) for start, end in mapped)
        for address, symbol in mapped_elf_symbols(elf, delta, executable, relative):
            symbols.setdefault(address, symbol)
    regions.sort()
    if any(stop > start for (_, stop), (start, _) in zip(regions, regions[1:])):
        raise ValueError('Overlapping executable regions in the DTrace symbol map')
    if not symbols and not module_ranges:
        raise ValueError('DTrace symbol map has no named functions')
    return [(address, *entry) for address, entry in sorted(symbols.items())]


def process_symbols(socket, specifications, *, module_ranges=None):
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
            ranges = [] if module_ranges is not None else None
            rows.extend((pid, *entry) for entry in target_symbols(images, modules=modules, module_ranges=ranges))
            if module_ranges is not None:
                module_ranges.extend((pid, *entry) for entry in ranges)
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


def find_process_symbols(dt, selections, paths, explicit=(), *, module_ranges=None):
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
        if module_ranges is not None:
            module_ranges.extend((pid, segment['address'], segment['address'] + segment['size'], path.name)
                                 for segment in module['segments'] if segment['size'])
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
            self.send(FORMAT_OPTION, option, 8, struct.pack('<Q', value))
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

    def symbols(self, rows, *, scoped=(), module_ranges=()):
        rows = tuple(rows)
        scoped = tuple(tuple(row) for row in scoped)
        module_ranges = tuple(module_ranges)
        self.stack_symbols = StackSymbols(rows, scoped, module_ranges=module_ranges)
        data = bytearray()
        all_rows = sorted([(0, *row) for row in rows] + list(scoped) +
                          [(pid or 0, start, end, module, '') for pid, start, end, module in module_ranges])
        has_process = any(row[0] for row in all_rows)
        for pid, begin, end, module, label in all_rows:
            module = module.encode('utf-8') + b'\0'
            label = label.encode('utf-8') + b'\0'
            if has_process:
                data += struct.pack('<I', pid)
            data += struct.pack('<QQII', begin, end, len(module), len(label)) + module + label
        self.send(PROCESS_SYMBOLS if has_process else TARGET_SYMBOLS, len(all_rows), 0, data)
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

    def render_system(self, pattern, descriptors, data):
        encoded = pattern + b'\0'
        self.send(FORMAT_SYSTEM, len(descriptors), len(data),
                  struct.pack('<I', len(encoded)), encoded, self.pack_layout(descriptors), data)
        count, size = struct.unpack('<II', self.read(8))
        if not 1 <= count <= len(descriptors) or size > 1024 * 1024:
            raise DtraceError('Invalid native DTrace system() formatter response')
        text = self.read(size)
        return count, text.decode('utf-8', 'replace')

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


def native_integer_option(text):
    token = text.lower()
    if not text or token in UNSET_OPTION_VALUES:
        return OPTION_UNSET
    if token in TRUE_OPTION_VALUES:
        return 1
    value = native_unsigned_option(text)
    return value if value is not None and value < 1 << 63 else None


def active_compiler_value(name, text):
    if name in ACTIVE_COMPILER_MODES:
        token = text.lower() if name == 'linktype' and text.isascii() else text
        return token in ACTIVE_COMPILER_MODES[name]
    if name == 'amin':
        if not text:
            return True
        parts = text.lower().removesuffix('/').split('/')
        fields = STABILITY_OPTION_LEVELS, STABILITY_OPTION_LEVELS, STABILITY_OPTION_CLASSES
        return text.isascii() and len(parts) <= len(fields) and all(part in field for part, field in zip(parts, fields))
    if name in ('iregs', 'pgmax', 'tregs', 'tree'):
        # The stock setter uses atoi. Only its signed 32-bit input range
        # is defined, but it accepts whitespace and trailing bytes.
        match = re.match(r'\s*([+-]?)([0-9]+)', text, re.ASCII)
        if match is None:
            return name == 'pgmax'
        sign, digits = match.groups()
        digits = digits.lstrip('0') or '0'
        maximum = '2147483648' if sign == '-' else '2147483647'
        if len(digits) > len(maximum) or (len(digits) == len(maximum) and digits > maximum):
            raise CaptureOptionUnresolved(
                f'Native {name} operand exceeds signed 32-bit atoi range and depends on CRT conversion')
        if digits == '0':
            return name == 'pgmax'
        return sign != '-'
    if name in ACTIVE_COMPILER_TEXT:
        return True
    return None


class CaptureOptionUnresolved(DtraceError):
    """A captured setter outcome cannot be reproduced from the available data."""


def language_version_components(text, *, from_capture=False):
    fields = text.split('.', 3)
    malformed = 'Version is not properly formatted or is too large'
    if len(fields) > 3:
        raise ValueError(malformed)
    version = []
    for field, maximum in zip(fields + [''] * (3 - len(fields)), (255, 4095, 4095)):
        if field and not (field.isascii() and field.isdecimal()):
            raise ValueError(malformed)
        if from_capture:
            # Native libdtrace accumulates each field in a 32-bit word.
            # Its range test is signed, followed by the packed field mask.
            number = 0
            for digit in field:
                number = (number * 10 + ord(digit) - ord('0')) & 0xffffffff
            if signed_word(number, 32) > maximum:
                raise ValueError(malformed)
        else:
            digits = field.lstrip('0')
            if len(digits) > 4 or (number := int(digits or '0')) > maximum:
                raise ValueError(malformed)
        version.append(number & maximum)
    return tuple(version)


def sdk_language_version(text, *, from_capture=False):
    version = language_version_components(text, from_capture=from_capture)
    if version not in SDK_LANGUAGE_VERSIONS:
        raise ValueError('Requested version is not supported by compiler')
    return version


class ActiveCompilerVersion:
    def __init__(self, initial=None):
        self.lowest = min(SDK_LANGUAGE_VERSIONS) if initial is None else initial
        self.highest = max(SDK_LANGUAGE_VERSIONS) if initial is None else initial

    def apply(self, text):
        version = sdk_language_version(text, from_capture=True)
        if version > self.highest:
            raise ValueError('Requested version conflicts with earlier setting')
        # Unknown legacy state can only decrease. When this request might
        # succeed or fail, its new upper bound is known even if its result isn't.
        self.highest = version
        if version > self.lowest:
            raise CaptureOptionUnresolved('Initial D language version is unknown for this capture')
        self.lowest = version

    def operand_unavailable(self, text, *, terminated):
        # An unreadable operand may have lowered the active version, but
        # a native version setter can never raise the existing ceiling.
        possible = SDK_LANGUAGE_VERSIONS
        if terminated:
            try:
                possible = (sdk_language_version(text, from_capture=True),)
            except ValueError:
                return
        elif text.isascii():
            if not re.fullmatch(r'[0-9]*(?:\.[0-9]*){0,2}', text):
                return
            complete, separator, _ = text.rpartition('.')
            if separator:
                # Periods already present fix the preceding fields; the
                # missing suffix can only change the remaining fields.
                try:
                    prefix = language_version_components(complete, from_capture=True)[:text.count('.')]
                except ValueError:
                    return
                possible = (version for version in possible if version[:len(prefix)] == prefix)
        self.lowest = min(self.lowest, min(possible, default=self.lowest))


class ActiveCtfFiles:
    """Manage live host ctypes/dtypes descriptors matching stock dt_opt_ctypes/dt_opt_dtypes."""

    def __init__(self):
        self.fds = {'ctypes': None, 'dtypes': None}

    def open(self, name, path):
        flags = os.O_CREAT | os.O_WRONLY | getattr(os, 'O_BINARY', 0)
        try:
            fd = os.open(path, flags, 0o666)
        except (OSError, ValueError) as error:
            reason = os.strerror(error.errno) if isinstance(error, OSError) and error.errno is not None else str(error)
            raise ValueError(reason) from error
        previous = self.fds[name]
        self.fds[name] = fd
        if previous is not None:
            with suppress(OSError):
                os.close(previous)

    def close(self):
        for name, fd in self.fds.items():
            if fd is not None:
                self.fds[name] = None
                with suppress(OSError):
                    os.close(fd)


def preallocate_capture_memory(text, *, preceding_byte=None):
    if not text:
        if preceding_byte is None:
            raise CaptureOptionUnresolved('Native empty preallocation operand depends on unrecorded adjacent bytes and CRT conversion')
        if preceding_byte in b'kKmMgGtT':
            # Stock examines the previous byte for an empty operand. A
            # unit would require the conversion to end before its start.
            raise ValueError('Invalid value for specified option')
        raise CaptureOptionUnresolved('Native empty preallocation result depends on CRT conversion')
    scale = SIZE_SCALE.get(text[-1].lower(), 1) if text[-1].isascii() else 1
    operand = text[:-1] if scale != 1 else text
    if not operand:
        raise CaptureOptionUnresolved('Native preallocation result without digits depends on CRT conversion')
    size = native_unsigned_option(operand)
    if size is None or (size := (size * scale) & ((1 << 64) - 1)) >= 1 << 63:
        raise ValueError('Invalid value for specified option')
    # Stock limits its first request to x86 size_t. Replay follows the
    # same halving sequence, starting at its first safe local allocation.
    size = min(size, (1 << 32) - 1)
    while size > MAX_REGISTER_BUFSIZE:
        size //= 2
    while True:
        try:
            bytearray(size)
            return
        except MemoryError as error:
            if not size:
                raise CaptureOptionUnresolved('Local preallocation failed through the zero-size allocation') from error
            size //= 2


def runtime_setting(name, text, *, compiler_version=None, preceding_byte=None, ctf_files=None):
    failure = f'couldn\'t set option "{name}" to "{text}": '
    if name == 'droptags':
        # dtrace_getopt only reads runtime slots. The SDK zeroes the
        # callback's old and new fields for this compile-table option.
        return None, 0, None
    if name in ('version', 'preallocate'):
        try:
            if name == 'version':
                (compiler_version or ActiveCompilerVersion()).apply(text)
            else:
                preallocate_capture_memory(text, preceding_byte=preceding_byte)
        except ValueError as error:
            raise DtraceError(failure + str(error)) from error
        return None, 0, None
    if name in ('ctypes', 'dtypes'):
        if ctf_files is None:
            raise CaptureOptionUnresolved('Original host CTF file open result is unavailable in this capture')
        try:
            ctf_files.open(name, text)
        except ValueError as error:
            raise DtraceError(failure + str(error)) from error
        return None, 0, None
    if name not in DYNAMIC_OPTIONS:
        if name in SETUP_OPTIONS:
            raise DtraceError(failure + 'Operation illegal when tracing is active')
        if name in COMPILER_SOURCE_FLAGS or name in ('aggpercpu', 'core', 'debug'):
            # A SETOPT action always supplies a value, using "1" when it
            # carries no string operand. These stock setters require NULL.
            raise DtraceError(failure + 'Invalid value for specified option')
        if name not in COMPILE_OPTIONS:
            raise DtraceError(failure + 'Invalid option name')
        accepted = active_compiler_value(name, text)
        if accepted is not None:
            if not accepted:
                raise DtraceError(failure + 'Invalid value for specified option')
            # These setters configure a future compile or process setup.
            # During consumption only the callback's zero-valued fields
            # are visible. The runner has no pending compilation to alter.
            return None, 0, None
        raise DtraceError(f'DTrace setopt() cannot change {name!r} during capture')
    option = OPTIONS[name]
    if name in RATE_OPTIONS:
        try:
            return option, signed_word(option_rate(text), 64), None
        except (ValueError, KeyError) as error:
            raise DtraceError(failure + 'Invalid value for specified option') from error
    native_value = native_integer_option(text)
    if native_value is None:
        raise DtraceError(failure + 'Invalid value for specified option')
    value = int(native_value != OPTION_UNSET) if name in HOST_BOOLEAN_OPTIONS else native_value
    try:
        check_option(option, value)
    except ValueError as error:
        raise DtraceError(f'DTrace setopt(): {error}') from error
    return option, value, native_value


def event_fields(epid, size, descriptors, fields, format_string, formatter, symbols=None, *,
                 runtime_options=None, on_library_fault=None, render_trace=False, buffered=False, on_option=None,
                 on_system=None, on_text=None, display_values=None, aggregations=None, compiler_version=None,
                 ctf_files=None):
    rows = [record_field(action, raw, descriptor, symbols)
            for descriptor, (action, raw) in zip(descriptors, fields)]
    data = None
    system_positions = None
    consumed = 0

    def emit_text(target, text):
        target['text'] = text
        if on_text is not None:
            on_text(text)

    for index, desc in enumerate(descriptors):
        pattern = format_string(desc.format_id) if desc.format_id else None
        row = rows[index]
        if pattern is not None:
            row.update(format_id=desc.format_id, format=pattern.decode('utf-8', 'replace'))
        if index < consumed:
            continue
        if desc.action == DTRACEACT_SYSTEM:
            if not pattern or b'\0' in pattern:
                raise DtraceError('Invalid DTrace system() format')
            end = index + 1
            while end < len(descriptors):
                following = descriptors[end]
                if (following.action, following.uarg) != (DTRACEACT_SYSTEM, desc.uarg):
                    break
                # The target can assign different format IDs to records
                # belonging to the same printf-like action.
                if not following.format_id or format_string(following.format_id) != pattern:
                    raise DtraceError('Inconsistent DTrace system() record format')
                end += 1
            if end > len(fields):
                raise DtraceError('Truncated DTrace system() record group')
            records = []
            for position in range(index, end):
                action, raw = fields[position]
                layout = descriptors[position]
                if (action != DTRACEACT_SYSTEM or len(raw) != layout.size
                        or layout.offset < 4 or layout.offset + layout.size > size):
                    raise DtraceError('Invalid DTrace system() record extent')
                records.append(dict(value=rows[position]['value'], raw_hex=raw.hex()))
            system_info = dict(format_hex=pattern.hex(), records=records)
            if formatter is not None:
                system_data = bytearray(size)
                struct.pack_into('<I', system_data, 0, epid)
                for position in range(index, end):
                    layout = descriptors[position]
                    system_data[layout.offset:layout.offset + layout.size] = fields[position][1]
                _, command = formatter.render_system(pattern, descriptors[index:end], system_data)
                system_info['command'] = command
            row['system'] = system_info
            if on_system is not None:
                on_system(system_info)
            consumed = end
            continue
        if (runtime_options is not None and desc.action == DTRACEACT_LIBACT
                and desc.arg in SETOPT_ACTIONS):
            if index + 1 >= len(fields):
                raise DtraceError('DTrace setopt() is missing its value record')
            following = descriptors[index + 1]
            # Stock pairs these operands by native action and full action
            # argument. The opaque record cookie has no role in the gate.
            if (following.action, following.arg) != (desc.action, desc.arg):
                raise DtraceError('Invalid DTrace setopt() value record')
            name_raw = fields[index][1]
            name_bytes, name_end, _ = name_raw.partition(b'\0')
            name = name_bytes.decode('utf-8', 'replace')
            raw = fields[index + 1][1]
            value_bytes, value_end, _ = raw.partition(b'\0')
            text = value_bytes.decode('utf-8', 'replace') if len(raw) > 8 else '1'
            consumed = index + 2
            try:
                if not name_end or (len(raw) > 8 and not value_end):
                    if ((name == 'version' or (not name_end and 'version'.startswith(name)))
                            and compiler_version is not None):
                        compiler_version.operand_unavailable(text, terminated=len(raw) <= 8 or bool(value_end))
                    raise CaptureOptionUnresolved(f'Captured {name} SETOPT string has no recorded NUL terminator')
                preceding_byte = None
                if (name == 'preallocate' and not text and len(name_raw) == desc.size
                        and len(raw) == following.size and desc.offset + desc.size == following.offset):
                    preceding_byte = name_raw[-1]
                option, new_value, native_value = runtime_setting(name, text,
                                                                  compiler_version=compiler_version,
                                                                  preceding_byte=preceding_byte,
                                                                  ctf_files=ctf_files)
            except CaptureOptionUnresolved as error:
                row['setopt_compatibility'] = dict(name=name, operand=text, message=str(error))
                continue
            except DtraceError as error:
                if on_library_fault is None:
                    raise
                on_library_fault(str(error))
                continue
            if option is None:
                row['setopt'] = dict(name=name, previous=0, value=new_value)
                if on_option is not None:
                    on_option(row['setopt'])
                continue
            fallback = OPTION_UNSET if (name in AGGSORT_OPTIONS or name == 'stackindent') else None
            if name in ('aggrate', 'switchrate'):
                fallback = DEFAULT_HOST_RATE
            previous = runtime_options.get(option, fallback)
            row['setopt'] = dict(name=name, previous=previous, value=new_value)
            if name in HOST_BOOLEAN_OPTIONS:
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
        if formatter is None and symbols is not None and desc.action in ADDRESS_ACTIONS and 'address' in row:
            if label := address_label(desc.action, row.get('pid'), row['address'], symbols):
                emit_text(row, pad_address_label(label))
        if formatter is None and (desc.action not in (DTRACEACT_LIBACT, DTRACEACT_PRINTA) or aggregations is None):
            continue
        render_scalar = (render_trace or runtime_options is not None
                         and any(runtime_options.get(OPTIONS[name]) for name in ('quiet', 'rawbytes')))
        record = {'buffered_record': desc} if buffered else {}
        if desc.action == DTRACEACT_DIFEXPR and desc.size and (render_scalar or buffered):
            field = desc._replace(offset=8, format_id=0)
            _, text = formatter.render(None, [field], bytes(8) + fields[index][1], event=(epid, index), **record)
            if render_scalar:
                emit_text(row, text)
            continue
        if desc.action in STACK_ACTIONS:
            emit_text(row, formatter.render_stack(desc, fields[index][1], (epid, index)))
            continue
        if desc.action in ADDRESS_ACTIONS:
            emit_text(row, formatter.render_address(desc, fields[index][1]))
            continue
        if desc.action not in (DTRACEACT_PRINTF, DTRACEACT_PRINTA, DTRACEACT_LIBACT):
            continue
        if desc.action == DTRACEACT_PRINTF:
            if system_positions is None:
                system_positions = [i for i, item in enumerate(descriptors) if item.action == DTRACEACT_SYSTEM]
                system_positions.append(len(descriptors))
            end = system_positions[bisect_right(system_positions, index)]
            group = descriptors[index:end]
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
            if formatter is None:
                consumed = end
                if desc.action == DTRACEACT_LIBACT:
                    operation = AGG_LIBACT.get((desc.arg, len(group)))
                    aggregations.consume_action(operation, fields[index:end])
                else:
                    if any(len(raw) != 8 for _, raw in fields[index:end]):
                        raise DtraceError('Invalid DTrace printa() variable ID')
                    variables = [value(raw) for _, raw in fields[index:end]]
                    order = AggregationOrder(runtime_options)
                    if len(variables) == 1:
                        snapshot = aggregations.printa_rows(variables[0], formatted=pattern is not None, order=order)
                        field = 'aggregations'
                    else:
                        snapshot = aggregations.joined_printa_rows(variables, order=order)
                        field = 'joined_aggregations'
                    if snapshot is not None:
                        row[field] = snapshot
                continue
            if desc.action == DTRACEACT_LIBACT:
                operation = AGG_LIBACT.get((desc.arg, len(group)))
                if operation is None:
                    continue
                group = [field._replace(arg=operation) for field in group]
        if data is None:
            data = bytearray(size)
            struct.pack_into('<I', data, 0, epid)
            for layout, (_, raw) in zip(descriptors, fields):
                if layout.action != DTRACEACT_SYSTEM:
                    data[layout.offset:layout.offset + layout.size] = raw
        if event is None:
            count, rendered = formatter.render(pattern, group, data)
            emit_text(row, rendered)
        else:
            count, rendered = formatter.render(pattern, group, data, event=event, **record)
            if desc.action in (DTRACEACT_PRINTF, DTRACEACT_PRINTA):
                emit_text(row, rendered)
        consumed = index + count
    return rows


def merge_aggregate(kind, previous, words):
    if kind == 'min':
        return min(previous[0], words[0]),
    if kind == 'max':
        return max(previous[0], words[0]),
    if kind in ('count', 'sum', 'avg', 'stddev') or kind in HISTOGRAMS:
        # libdtrace adds each native 64-bit word independently, including
        # both halves of stddev's sum of squares.
        merged = tuple(signed_word(a + b, 64) for a, b in zip(previous, words))
    else:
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


def stddev_order(words):
    moments = aggregate_values('stddev', words)
    count = signed_word(moments['count'], 64)
    if count <= 0:
        raise DtraceError('DTrace stddev trunc() requires positive sample counts for ranking')
    mean = abs(signed_word(moments['sum'], 64)) // count
    variance = moments['sum_squares'] // count - mean * mean
    if variance < 0:
        raise DtraceError('Invalid DTrace stddev aggregation moments')
    return math.isqrt(variance)


def fits_binary64_precision(number):
    dropped = max(number.bit_length() - 53, 0)
    return number % (1 << dropped) == 0


def weighted_histogram_order(operation, weights, counts):
    total = 0
    for weight, count in zip(weights, counts):
        product = weight * count
        total += product
        # Stock uses the caller's x87 precision. Exact products and sums
        # agree under both 53- and 64-bit precision, even at large magnitudes.
        if not fits_binary64_precision(product) or not fits_binary64_precision(total):
            raise DtraceError(f'This DTrace {operation} trunc() comparison requires --formatter')
    zero_count = next((count for weight, count in zip(weights, counts) if weight == 0), 0)
    return total, zero_count


def lquantize_order(words):
    encoded, *counts = words
    base = signed_word(encoded, 32)
    levels, step = (encoded >> 32) & 0xffff, (encoded >> 48) & 0xffff
    if len(words) != lquantize_word_count(encoded):
        raise DtraceError('Invalid DTrace lquantize aggregation layout')
    positions = [signed_word(base + level * step, 32) for level in range(levels)]
    weights = [signed_word(base - 1, 32), *positions, signed_word(base + levels * step + 1, 32)]
    return weighted_histogram_order('lquantize', weights, counts)


def lquantize_word_count(parameter):
    levels, step = (parameter >> 32) & 0xffff, (parameter >> 48) & 0xffff
    return levels + 3 if levels and step else 0


def aggregation_word_count(kind, parameter):
    if kind == 'lquantize':
        return lquantize_word_count(parameter)
    return QUANTIZE_BUCKETS if kind == 'quantize' else FIXED_AGGREGATION_WORDS.get(kind)


def empty_join_words(kind, width, parameter):
    if kind == 'stddev':
        # The native comparator requires a nonzero sample count.
        return None
    if not width or width != aggregation_word_count(kind, parameter):
        return None
    if kind == 'lquantize':
        return (signed_word(parameter, 64),) + (0,) * (width - 1)
    return (0,) * width


def aggregation_sort_key(action, raw):
    if len(raw) in SCALAR_KEY_WIDTHS:
        return int.from_bytes(raw, 'little')
    if action in USER_ADDRESS_ACTIONS:
        if len(raw) != 16:
            raise DtraceError('Invalid DTrace aggregation address key')
        return struct.unpack('<QQ', raw)
    return raw


def aggregation_key_order(keys):
    return tuple((len(raw), aggregation_sort_key(action, raw)) for action, raw in keys)


class AggregationOrder:
    def __init__(self, settings=None):
        settings = settings or {}
        self.key_first = settings.get(OPTIONS['aggsortkey'], OPTION_UNSET) != OPTION_UNSET
        self.reverse = settings.get(OPTIONS['aggsortrev'], OPTION_UNSET) != OPTION_UNSET
        self.value_position = settings.get(OPTIONS['aggsortpos'], OPTION_UNSET)
        self.key_position = settings.get(OPTIONS['aggsortkeypos'], OPTION_UNSET)

    @staticmethod
    def rotate(fields, position):
        if 0 < position < len(fields):
            return fields[position:] + fields[:position]
        return fields

    def row_key(self, keys, ranks):
        key_order = aggregation_key_order(keys)
        key_order = self.rotate(key_order, self.key_position)
        values = self.rotate(ranks, self.value_position)
        return (key_order, values) if self.key_first else (values, key_order)

    def join_placeholders_match(self, variables, columns, key_count):
        position = self.value_position
        if not 0 < position < len(variables):
            return True
        rotated = self.rotate(variables, position)
        # The SDK maps retained rows through the forward rotation, but
        # writes zero-cell IDs through the inverse rotation. Duplicate
        # columns reference the first matching slot in the rotated list.
        return all(
            len(column) == key_count or variables[(rotated.index(variable) - position) % len(variables)] == variable
            for variable, column in columns.items()
        )


def compiled_aggregation_id(program, members, token):
    first = members[0]['difo']
    if first is None or members[0]['action'] != DTRACEACT_DIFEXPR or any(row['user_arg'] != token for row in members):
        return None
    difo = program.difo(first, program.sections[first])
    result, instructions = difo['return_type'], difo['instructions']
    if result['size'] != 8 or result['flags'] or len(instructions) != 2:
        return None
    load, ret = instructions
    if (load['mnemonic'] != 'setx' or ret['mnemonic'] != 'ret'
            or load['operands'][1:] != ret['operands'] or not ret['operands'][0]['register']):
        return None
    variable = load['operands'][0].get('value', 0)
    return variable if 0 < variable < (1 << 32) else None


def aggregation_stack_key_width(action, argument):
    if action == DTRACEACT_STACK:
        return 4 * argument
    depth, strings = argument & 0xffffffff, argument >> 32
    return (depth + 1) * 8 + ((strings + 3) & ~3) if depth else 0


def compiled_aggregation_keys(program, members, kind):
    keys = []
    for position, member in enumerate(members[1:], 1):
        action, argument = member['action'], member['argument']
        if action in AGGREGATION_STACK_KEYS:
            keys.append((action, aggregation_stack_key_width(action, argument), argument))
            continue
        index = member['difo']
        if index is None or action not in (*ADDRESS_ACTIONS, DTRACEACT_DIFEXPR):
            return None
        result = program.difo(index, program.sections[index])['return_type']
        width = result['size']
        if action in ADDRESS_ACTIONS:
            if width != 8 or result['flags'] & DIF_TF_BYREF:
                return None
            width = 16 if action in USER_ADDRESS_ACTIONS else 8
        elif not width and not (result['kind'] == DIF_TYPE_STRING and result['flags'] & DIF_TF_BYREF):
            # The trailing size-zero integer is a histogram increment and
            # has no exported record. A size-zero string still takes strsize.
            if (AGG_ACTIONS[kind] in HISTOGRAMS and position == len(members) - 1
                    and result['kind'] == DIF_TYPE_CTF and result['ctf_kind'] == CTF_K_INTEGER
                    and not result['flags']):
                continue
            return None
        keys.append((action, width, argument))
    return tuple(keys)


def matches_aggregation_key(field, compiled):
    action, width, argument = compiled
    if field.action != action or field.size <= 0 or (width and field.size != width):
        return False
    if action in AGGREGATION_STACK_KEYS and not width:
        # ENABLE supplies the target's default depth for stack() or ustack().
        return (field.size == aggregation_stack_key_width(action, field.arg)
                and (action != DTRACEACT_USTACK or field.arg >> 32 == argument >> 32))
    return field.arg == argument


def compiled_aggregation_tokens(programs, *, include_key_layout=False):
    """Map compiler statement tokens to the variable ID, action and exported tuple."""
    tokens = {}
    try:
        for image in programs:
            program = SavedProgram(image)
            for index, section in enumerate(program.sections):
                if section.kind != DOF_SECT_ECBDESC:
                    continue
                actions = program.clause(index, section)['actions']
                for offset, action in enumerate(actions):
                    token, kind, tuples = action['user_arg'], action['action'], action['tuples']
                    if not token or kind not in AGG_ACTIONS:
                        continue
                    members = actions[offset - tuples:offset] if 0 < tuples <= offset else ()
                    variable = compiled_aggregation_id(program, members, token) if members else None
                    keys = compiled_aggregation_keys(program, members, kind) if variable is not None else None
                    identity = (variable, kind, keys) if keys is not None else None
                    if tokens.setdefault(token, identity) != identity:
                        tokens[token] = None
    except ValueError:
        # Older images can lack the metadata needed for this optional snapshot.
        return {}
    if include_key_layout:
        return {token: identity for token, identity in tokens.items() if identity is not None}
    return {token: (identity[0], identity[1], len(identity[2]) + 1)
            for token, identity in tokens.items() if identity is not None}


def numeric_aggregation_key_storage(kind, descriptors, wire_record):
    if kind not in NATIVE_AGGREGATION_KINDS or wire_record is None or not descriptors or len(descriptors) < 3:
        return None
    variable, *keys, value = descriptors
    if variable[:3] != (DTRACEACT_DIFEXPR, 8, 8) or AGG_ACTIONS.get(value.action) != kind:
        return None
    position = 16
    fields = []
    for key in keys:
        if key.action != DTRACEACT_DIFEXPR or key.size not in SCALAR_KEY_WIDTHS:
            return None
        position = (position + key.size - 1) & -key.size
        if key.offset != position:
            return None
        fields.append((position - 16, key.size))
        position += key.size
    value_offset = (position + 7) & ~7
    parameter = value.arg if kind == 'lquantize' else None
    words = aggregation_word_count(kind, parameter)
    if not words or (value.size, value.offset) != (8 * words, value_offset):
        return None
    if len(wire_record) != value_offset + value.size:
        return None
    if kind == 'lquantize' and int.from_bytes(wire_record[value_offset:value_offset + 8], 'little') != parameter:
        return None
    return tuple(fields), bytes(wire_record[16:value_offset]), (len(wire_record), parameter)


def signed_byte_sum(data):
    return sum(byte if byte < 128 else byte - 256 for byte in data)


class Aggregations:
    def __init__(self, symbols=None, *, describe_variable=None):
        self.rows = {}
        self.normalizations = {}
        self.per_cpu = {}
        self.key_fields = {}
        self.record_layouts = {}
        self.scalar_aliases = {}
        self.scalar_projections = {}
        self.compound_aliases = {}
        self.compound_entries = {}
        self.symbols = symbols
        self.describe_variable = describe_variable

    def consume_action(self, operation, fields):
        if operation not in (AGG_CLEAR, AGG_NORMALIZE, AGG_DENORMALIZE, AGG_TRUNCATE):
            return
        raw = fields[0][1]
        if len(raw) != 8:
            raise DtraceError('Invalid DTrace aggregation variable ID')
        variable, = struct.unpack('<Q', raw)
        if operation == AGG_CLEAR:
            self.clear(variable)
            return
        if operation == AGG_DENORMALIZE:
            self.normalize(variable, 1)
            return
        raw_value = fields[1][1]
        if len(raw_value) not in (1, 2, 4, 8):
            raise DtraceError('Invalid DTrace aggregation control value size')
        if operation == AGG_TRUNCATE:
            self.truncate(variable, int.from_bytes(raw_value, 'little', signed=True))
        else:
            self.normalize(variable, int.from_bytes(raw_value, 'little'))

    def clear(self, variable):
        for index, words in self.rows.items():
            if index[0] == variable:
                # Linear histogram layouts store their parameters in word 0.
                prefix = int(index[1] in ('lquantize', 'llquantize'))
                self.rows[index] = words[:prefix] + (0,) * (len(words) - prefix)

    def normalize(self, variable, factor):
        # The SDK visits newest keys first. A zero divisor restores 1 on
        # the first matching row and stops the native walk.
        for index in reversed(self.rows):
            if index[0] != variable:
                continue
            if factor > 1:
                self.normalizations[index] = factor
            else:
                self.normalizations.pop(index, None)
            if factor == 0:
                break

    def truncate(self, variable, limit):
        matching = [index for index in self.rows if index[0] == variable]
        keep = abs(limit)
        if keep >= len(matching):
            return
        if keep:
            self.sort_by_value(matching, reverse=limit > 0)
        for index in matching[keep:]:
            del self.rows[index]
            del self.key_fields[index]
            del self.record_layouts[index]
            for projection in self.scalar_projections.pop(index, ()):
                candidates = self.scalar_aliases[projection]
                del candidates[index]
                if not candidates:
                    del self.scalar_aliases[projection]
            compound = self.compound_entries.pop(index, None)
            if compound is not None:
                scope, hashed = compound
                _, buckets = self.compound_aliases[scope]
                del buckets[hashed][index]
                if not buckets[hashed]:
                    del buckets[hashed]
                if not buckets:
                    del self.compound_aliases[scope]
            self.normalizations.pop(index, None)
            self.per_cpu.pop(index, None)

    def sort_by_value(self, matching, *, reverse=False, order=None):
        layouts = {(kind, len(self.rows[variable, kind, keys]), tuple(action for action, _ in keys))
                   for variable, kind, keys in matching}
        if len(layouts) != 1 or not self.can_order_key_layouts(matching):
            raise DtraceError('DTrace trunc() on mixed aggregation layouts requires --formatter')
        display = order if order is not None else AggregationOrder()
        if order is not None:
            reverse = order.reverse

        def key_order(index):
            return display.rotate(aggregation_key_order(index[2]), display.key_position)

        if display.key_first:
            matching.sort(key=key_order, reverse=reverse)
            return

        use_offsets = all(self.record_layouts[index] is not None for index in matching)
        value_rank = lru_cache(maxsize=None)(self.value_order)
        groups = {}
        for index in matching:
            self.validate_value_for_order(index[1], self.rows[index], value_rank)
            offsets = self.record_layouts[index][0] if use_offsets else ()
            groups.setdefault(offsets, []).append(index)

        def value_key(index):
            return value_rank(index[1], self.rows[index]), key_order(index)

        # The native comparer decides unequal physical offsets before ever
        # comparing values. Equal raw words in a layout also tie in every
        # precision mode, so only the other groups need numeric ranks.
        sorted_rows = []
        for offsets in sorted(groups, reverse=reverse):
            group = groups[offsets]
            first = self.rows[group[0]]
            needs_rank = any(self.rows[index] != first for index in group[1:])
            group.sort(key=value_key if needs_rank else key_order, reverse=reverse)
            sorted_rows.extend(group)
        matching[:] = sorted_rows

    def can_order_key_layouts(self, indices):
        widths = {index: tuple(len(raw) for _, raw in index[2]) for index in indices}
        if len(set(widths.values())) <= 1:
            return True
        # Equal extents permit aliases. Only rank those mixed layouts
        # when the original wire records supported native-style coalescing.
        if any(self.record_layouts[index] is None for index in indices):
            return False
        unverified = set()
        scopes = {}
        for index in indices:
            extent = self.record_layouts[index][1]
            projections = self.scalar_projections.get(index)
            scope = projections[0][0] if projections else self.compound_entries.get(index, (None,))[0]
            if scope is None or scopes.setdefault(extent, scope) != scope:
                unverified.add(extent)
        seen = {}
        for index, layout in widths.items():
            extent = self.record_layouts[index][1]
            if seen.setdefault(extent, layout) != layout and extent in unverified:
                return False
        return True

    def printa_rows(self, variable, *, formatted=False, order=None):
        # The formatted SDK callback compares the low word of the ID. The
        # native walk still sorts by full signed variable ID before values.
        mask = 0xffffffff if formatted else (1 << 64) - 1
        expected = variable & mask
        return self.ordered_rows((index for index in self.rows if (index[0] & mask) == expected), order)

    def ordered_rows(self, indices, order=None):
        order = order if order is not None else AggregationOrder()
        groups = {}
        for index in indices:
            groups.setdefault(index[0], []).append(index)
        snapshot = []
        for variable_id in sorted(groups, key=lambda identifier: signed_word(identifier, 64), reverse=order.reverse):
            matching = groups[variable_id]
            if len(matching) > 1:
                try:
                    self.sort_by_value(matching, order=order)
                except DtraceError:
                    return None  # This ordering requires the native formatter.
            snapshot.extend(self.result_row(index) for index in matching)
        return snapshot

    def joined_printa_rows(self, variables, *, order=None):
        order = order if order is not None else AggregationOrder()
        # Stock validates positive IDs and indexes its column map by the low word.
        if any(not 0 < variable < (1 << 32) for variable in variables):
            return None
        columns = {variable: {} for variable in variables}
        templates = {}
        key_actions = set()
        for index in self.rows:
            variable, kind, keys = index
            if variable not in columns:
                continue
            template = templates.get(variable)
            if kind not in NATIVE_AGGREGATION_KINDS:
                return None
            if template is not None and (template[1] != kind or len(self.rows[template]) != len(self.rows[index])):
                return None
            columns[variable][keys] = index
            templates[variable] = index
            key_actions.add(tuple(action for action, _ in keys))

        if not templates:
            return []
        if len(key_actions) != 1:
            return None
        actions, = key_actions
        all_keys = set().union(*columns.values())
        if not order.join_placeholders_match(variables, columns, len(all_keys)):
            return None
        empty_columns = {}
        with_offsets = set()
        for variable, column in columns.items():
            if column:
                indices = column.values()
                if not self.can_order_key_layouts(indices):
                    return None
                if all(self.record_layouts[index] is not None for index in indices):
                    with_offsets.add(variable)
                continue
            description = self.describe_variable(variable) if self.describe_variable is not None else None
            if description is None or tuple(action for action, _ in description[1]) != actions:
                return None
            kind, _, words = description
            empty_columns[variable] = kind, words

        joined = []
        value_rank = lru_cache(maxsize=None)(self.value_order)
        for keys in all_keys:
            cells = []
            values = []
            shared_keys = None
            for variable in variables:
                index = columns[variable].get(keys)
                template = templates.get(variable)
                if index is None:
                    if template is None:
                        kind, words = empty_columns[variable]
                    else:
                        kind = template[1]
                        stored = self.rows[template]
                        words = empty_join_words(kind, len(stored), stored[0])
                        if words is None:
                            return None
                    cell = dict(kind='aggregation', variable=variable, operation=kind,
                                missing=True, **aggregate_values(kind, words))
                    # The descriptor-only template uses divisor one. Otherwise
                    # the SDK uses the newest row's divisor for the column.
                    if normal := self.normalizations.get(template):
                        cell['normalization'] = normal
                else:
                    kind = index[1]
                    words = self.rows[index]
                    cell = self.result_row(index)
                    decoded_keys = cell.pop('keys')
                    if shared_keys is not None and shared_keys != decoded_keys:
                        return None
                    shared_keys = decoded_keys
                cells.append(cell)
                try:
                    self.validate_value_for_order(kind, words, value_rank)
                except DtraceError:
                    return None
                layout_index = index if index is not None else template
                offsets = self.record_layouts[layout_index][0] if variable in with_offsets else ()
                values.append((offsets, kind, words))
            key_order = order.rotate(aggregation_key_order(keys), order.key_position)
            value_order = order.rotate(values, order.value_position)
            joined.append((key_order, value_order, dict(keys=shared_keys, columns=cells)))
        try:
            self.sort_joined_rows(joined, order, value_rank)
        except DtraceError:
            return None
        return [row for _, _, row in joined]

    @staticmethod
    def sort_joined_rows(joined, order, value_rank):
        # Grouping emitted a single bundle per key, so key-first order
        # never reaches the stock comparison of equal keys by value.
        if order.key_first:
            joined.sort(key=lambda entry: entry[0], reverse=order.reverse)
            return

        def compare(left, right):
            left_key, left_values, _ = left
            right_key, right_values, _ = right
            for a, b in zip(left_values, right_values):
                left_offsets, kind, left_words = a
                right_offsets, _, right_words = b
                if left_offsets != right_offsets:
                    return -1 if left_offsets < right_offsets else 1
                if left_words == right_words:
                    continue
                left_rank, right_rank = value_rank(kind, left_words), value_rank(kind, right_words)
                if left_rank != right_rank:
                    return -1 if left_rank < right_rank else 1
            return (left_key > right_key) - (left_key < right_key)

        joined.sort(key=cmp_to_key(compare), reverse=order.reverse)

    @staticmethod
    def value_order(kind, words):
        if kind in ('count', 'sum', 'min', 'max'):
            rank = (signed_word(words[0], 64),)
        elif kind == 'avg':
            count, total = (signed_word(word, 64) for word in words)
            mean = abs(total) // abs(count) if count else 0
            if (total < 0) != (count < 0):
                mean = -mean
            # The SDK uses a signed integer quotient truncated toward zero.
            rank = (signed_word(mean, 64),)
        elif kind == 'stddev':
            rank = (stddev_order(words),)
        elif kind == 'quantize':
            if len(words) != QUANTIZE_BUCKETS:
                raise DtraceError('Invalid DTrace quantize aggregation layout')
            weights = [quantize_bucket_value(index) for index in range(QUANTIZE_BUCKETS)]
            rank = weighted_histogram_order(kind, weights, words)
        elif kind == 'lquantize':
            rank = lquantize_order(words)
        else:
            raise DtraceError(f'DTrace trunc() on {kind} aggregations requires --formatter')
        return rank

    @staticmethod
    def validate_value_for_order(kind, words, value_rank):
        if kind not in NATIVE_AGGREGATION_KINDS:
            raise DtraceError(f'DTrace trunc() on {kind} aggregations requires --formatter')
        if not words or len(words) != aggregation_word_count(kind, words[0]):
            raise DtraceError(f'Invalid DTrace {kind} aggregation layout')
        # Invalid stddev moments remain unsupported even when ordering
        # can skip the native numeric comparison.
        if kind == 'stddev':
            value_rank(kind, words)

    def remember_scalar_key(self, index, scope, slot):
        keys = index[2]
        # The stock lookup hashes the signed bytes of the declared key, then
        # compares bytes at the incoming width against the retained wire slot.
        # Each prefix with the same hash is an eligible incoming key.
        hashed = signed_byte_sum(keys[0][1])
        projections = tuple((scope, slot[:width]) for width in SCALAR_KEY_WIDTHS
                            if signed_byte_sum(slot[:width]) == hashed)
        self.scalar_projections[index] = projections
        for projection in projections:
            self.scalar_aliases.setdefault(projection, {})[index] = None

    def match_compound_key(self, scope, key_layout, hashed, keys):
        existing = self.compound_aliases.get(scope)
        if existing is None or existing[0] == key_layout:
            return None
        _, buckets = existing
        # Stock searches newest first and compares every incoming field at
        # its own offset, including any retained padding that it overlaps.
        for index, slot in reversed(buckets.get(hashed, {}).items()):
            if all(slot[offset:offset + size] == raw for (offset, size), (_, raw) in zip(key_layout, keys)):
                return index
        return None

    def remember_compound_key(self, index, scope, key_layout, hashed, slot):
        prior, buckets = self.compound_aliases.get(scope, (key_layout, {}))
        buckets.setdefault(hashed, {})[index] = slot
        self.compound_aliases[scope] = (key_layout if prior == key_layout else None, buckets)
        self.compound_entries[index] = scope, hashed

    def update(self, aggid, fields, *, normal=1, descriptors=None, per_cpu=(), combine=True, wire_record=None):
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
        expected = FIXED_AGGREGATION_WORDS.get(kind)
        if expected is not None and len(words) != expected:
            raise DtraceError(f'Invalid DTrace {kind} aggregation size')
        index = variable, kind, keys
        if combine:
            storage = numeric_aggregation_key_storage(kind, descriptors, wire_record)
            match = None
            if storage is not None:
                key_layout, slot, shape = storage
                scope = variable, kind, len(keys), shape
                if len(keys) == 1:
                    candidates = self.scalar_aliases.get((scope, keys[0][1]))
                    if candidates:
                        match = next(reversed(candidates))
                else:
                    hashed = sum(signed_byte_sum(raw) for _, raw in keys)
                    match = self.match_compound_key(scope, key_layout, hashed, keys)
                if match is not None:
                    index = match
            previous = self.rows.get(index)
            record_layout = ((tuple(field.offset for field in descriptors),
                              descriptors[-1].offset + descriptors[-1].size) if descriptors else None)
            if previous is None:
                layouts = descriptors[1:-1] if descriptors is not None else [None] * len(keys)
                self.key_fields[index] = [record_field(action, raw, layout, self.symbols)
                                          for layout, (action, raw) in zip(layouts, keys)]
                self.record_layouts[index] = record_layout
                if storage is not None:
                    if len(keys) == 1:
                        self.remember_scalar_key(index, scope, slot)
                    else:
                        self.remember_compound_key(index, scope, key_layout, hashed, slot)
            else:
                parameterized = kind in ('lquantize', 'llquantize')
                if len(previous) != len(words) or (parameterized and previous[0] != words[0]):
                    raise DtraceError(f'Inconsistent aggregation layout for variable {variable}')
                words = merge_aggregate(kind, previous, words)
                if match is None and record_layout != self.record_layouts[index]:
                    self.record_layouts[index] = None
            self.rows[index] = words
            if normal != 1:
                self.normalizations[index] = normal
        if per_cpu:
            cpu_words = tuple(value_layout.unpack(raw) for raw in per_cpu)
            if index in self.per_cpu:
                cpu_words = tuple(merge_aggregate(kind, prior, words)
                                  for prior, words in zip(self.per_cpu[index], cpu_words))
            self.per_cpu[index] = cpu_words

    def result_row(self, index):
        variable, kind, _ = index
        row = dict(kind='aggregation', variable=variable, operation=kind,
                   keys=self.key_fields[index], **aggregate_values(kind, self.rows[index]))
        if normal := self.normalizations.get(index):
            row['normalization'] = normal
        if index in self.per_cpu:
            row['per_cpu'] = [dict(cpu=cpu, **aggregate_values(kind, values))
                              for cpu, values in enumerate(self.per_cpu[index])]
        return row

    def results(self, *, native_order=False):
        for index in self.rows if native_order else sorted(self.rows):
            yield self.result_row(index)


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
        if (attributes['name'] not in STABILITIES or attributes['data'] not in STABILITIES
                or attributes['dependency'] not in DEPENDENCIES):
            raise ValueError('Invalid probe stability attributes')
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


def saved_probe_report(lines, *, verbose=False, resolve_type=None):
    def valid_text(text):
        return isinstance(text, str) and not any(ch in text for ch in '\0\r\n')

    yield probe_listing_row(*PROBE_TABLE_HEADING)
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            probe = json.loads(line)
            if not isinstance(probe, dict) or type(probe.get('id')) is not int or not 0 < probe['id'] < 0xffffffff:
                raise ValueError('Expected a native probe ID')
            if not all(valid_text(probe.get(field)) for field in PROBE_NAME_FIELDS):
                raise ValueError('Expected four probe name fields')
            if not verbose:
                yield probe_listing_row(probe['id'], *(probe[field] for field in PROBE_NAME_FIELDS))
                continue
            if 'provider_info' in probe and 'arguments' in probe:
                arguments = probe['arguments']
                if not isinstance(arguments, list) or len(arguments) > MAX_PROBE_ARGUMENTS or any(
                        not isinstance(arg, dict) or not all(valid_text(arg.get(field))
                                                            for field in ('native_type', 'translated_type'))
                        for arg in arguments):
                    raise ValueError('Invalid saved argument descriptors')
            yield probe_report(probe, resolve_type)
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(f'Saved DTrace probe on line {number}: {error}') from error


def list_probes(dt, selector, output, *, bulk=False, probe_info=False, text_report=False,
                verbose_report=False, formatter=None):
    try:
        dt.hello()
        dt.open()
        providers = lru_cache(maxsize=None)(dt.provider) if probe_info or verbose_report else None
        resolve_type = lru_cache(maxsize=None)(formatter.type_name) if formatter is not None else None
        probes = dt.all_probes(selector) if bulk else dt.probes(selector)
        if text_report or verbose_report:
            output.write(probe_listing_row(*PROBE_TABLE_HEADING))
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


def run_host_system_command(row):
    """Execute a formatted DTrace system() command via the host shell (stock dtrace_system semantics)."""
    command = row.get('command')
    if command is None:
        return 0
    # Match C system(const char *) at libdtrace10.dll:0x1002ffb2:
    # ignore nonzero child exit codes, and abort only if spawning the shell fails (-1 / OSError).
    try:
        subprocess.run(command.split('\0', 1)[0], shell=True)
    except OSError as error:
        raise DtraceError(f'DTrace system() failed: {error}') from error
    return 0


def trace(dt, program, seconds, output, formatter=None, symbols=None, overrides=None,
          *, bulk=False, show_options=False, stop_requested=None, hardware_context=None,
          diagnostics=False, show_enabled=False, allow_unmatched=False, text_output=None,
          buffered_output=None, drop_output=None, drop_tags=False, fault_output=None, aggpercpu=False,
          symbol_modules=(), option_output=None, drop_handler=None, fault_handler=None, option_handler=None,
          system_handler=None, buffered_handler=None, sample_drop_output=None, stock_aggregation_refresh=False,
          target_exit=None, display_overrides=None, initial_language_version=None, library_fault_output=None,
          ctf_outputs=True):
    """Capture a program image or ordered image sequence on one handle.

    Return SDK DTRACE_HANDLE_ABORT (-1) or the legacy runner value 1 to stop consumption.
    Buffered callbacks require a Formatter and receive byte data and the
    native flags, presence bits, probe, record and aggregation metadata.
    A sample drop stream reports only the status and snapshot data the capture already reads.
    A library fault stream reports host-side action failures independently of the target ERROR enabling.
    The stop predicate can return a signal to select the fallback exit code.
    A target exit reader can return a native LOADP terminal notice to end the capture.
    Stock aggregation refresh polls again before consuming each software CPU buffer.
    When destructive actions (-w / destructive) are enabled with a Formatter and no explicit
    system_handler is supplied, formatted system() commands execute via the host shell after
    flushing output, matching stock libdtrace dtrace_system() semantics.
    """
    diagnostics = diagnostics or fault_output is not None
    trace_errors = diagnostics or fault_handler is not None
    refresh_drop_status = diagnostics or drop_output is not None or drop_handler is not None
    drop_text = drop_output if drop_output is not None else sample_drop_output
    buffering = buffered_output is not None or buffered_handler is not None
    display_aggregations = text_output is not None and not buffering
    interrupt_signal = signal.SIGINT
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
    compiler_version = ActiveCompilerVersion(initial_language_version)
    killed = False
    active_system_handler = system_handler
    ctf_files = ActiveCtfFiles() if ctf_outputs else None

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

    @lru_cache(maxsize=1)
    def aggregation_tokens():
        return compiled_aggregation_tokens(programs, include_key_layout=True)

    descriptor_shapes = {}
    next_descriptor = 1

    def describe_aggregation(variable):
        nonlocal next_descriptor
        tokens = aggregation_tokens()
        empty_kinds = NATIVE_AGGREGATION_KINDS - {'stddev'}
        if not any(identifier == variable and AGG_ACTIONS[action] in empty_kinds
                   for identifier, action, _ in tokens.values()):
            return None
        # The target leaves dtagd_varid unset. Compare the echoed statement
        # token with the compiled tuple instead of interpreting it as a pointer.
        while variable not in descriptor_shapes:
            try:
                _, fields = agg_layout(next_descriptor)
            except DtraceIoctlError as error:
                if error.result != 0x80010016:  # The first unknown aggregation ID.
                    raise
                break
            next_descriptor += 1
            token = fields[0].uarg if fields else 0
            identity = tokens.get(token)
            if identity is None:
                continue
            identifier, action, keys = identity
            kind = AGG_ACTIONS[action]
            if (kind in empty_kinds and len(fields) == len(keys) + 2
                    and all(field.uarg == token for field in fields)
                    and fields[0].action == DTRACEACT_DIFEXPR and fields[0].size == 8
                    and all(matches_aggregation_key(field, key) for field, key in zip(fields[1:-1], keys))
                    and fields[-1].action == action and fields[-1].size % 8 == 0):
                words = empty_join_words(kind, fields[-1].size // 8, fields[-1].arg)
                if words is not None:
                    layout = tuple((field.action, field.size) for field in fields[1:-1])
                    descriptor_shapes.setdefault(identifier, (kind, layout, words))
        return descriptor_shapes.get(variable)

    aggregations = Aggregations(symbols, describe_variable=describe_aggregation)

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
            row = dict(kind='fault', cpu=cpu, epid=epid, probe_id=probe, probe=description,
                       action=-1, dif_offset=-1, fault=1000, tag='DTRACEFLT_LIBRARY',
                       address=0, message=message)
            emit_fault(row)
            if fault_output is None and library_fault_output is not None:
                library_fault_output.write(fault_message(row))
            summary['library_faults'] = summary.get('library_faults', 0) + 1

        def option_changed(option):
            nonlocal drop_tags
            if option['name'] == 'droptags':
                drop_tags = True
            deliver_callback(option_handler, dict(kind='option_change', cpu=cpu, epid=epid,
                                                  probe_id=probe, probe=description, **option))

        header_written = False

        def write_text(chunk=''):
            nonlocal header_written
            if text_output is None:
                return
            if not header_written:
                text_output.write(heading + label)
                header_written = True
            if chunk:
                text_output.write(chunk)

        def system_action(system_info):
            if text_output is not None:
                write_text()
                if hasattr(text_output, 'flush'):
                    text_output.flush()
            if active_system_handler is run_host_system_command:
                if buffered_output is not None and hasattr(buffered_output, 'flush'):
                    buffered_output.flush()
                if output is not None and hasattr(output, 'flush'):
                    output.flush()
            deliver_callback(active_system_handler, dict(kind='system', cpu=cpu, epid=epid,
                                                         probe_id=probe, probe=description, **system_info))

        if buffering:
            formatter.buffered_probe = description
        row = dict(kind='event', cpu=cpu, epid=epid, probe_id=probe, probe=description,
                   fields=event_fields(epid, size, descriptors, fields, format_string, formatter,
                                       symbols, runtime_options=settings,
                                       on_library_fault=(library_fault if trace_errors or library_fault_output is not None
                                                         else None),
                                       render_trace=text_output is not None,
                                       buffered=buffering,
                                       on_option=option_changed,
                                       on_system=(system_action if text_output is not None
                                                  or active_system_handler is not None else None),
                                       on_text=write_text if text_output is not None else None,
                                       display_values=display_values, aggregations=aggregations,
                                       compiler_version=compiler_version, ctf_files=ctf_files))
        if flow is not None:
            row['flow'] = dict(flow, text=label)
            if heading:
                row['flow']['heading'] = heading
        if text_output is not None:
            write_text()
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
            for aggid, fields, wire_record in records(data, agg_layout, include_record=True):
                identifiers.add(aggid)
                if not native_aggs:
                    aggregations.update(aggid, fields, descriptors=agg_layout(aggid)[1], wire_record=wire_record)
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
                agg_poll.reanchor(time.monotonic_ns())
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
    if ctf_files is not None:
        stack.callback(ctf_files.close)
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
        destructive = settings.get(OPTIONS['destructive'], OPTION_UNSET) != OPTION_UNSET
        if active_system_handler is None and destructive and formatter is not None:
            active_system_handler = run_host_system_command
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
        if formatter is None and OPTIONS['stackindent'] in format_settings:
            raise ValueError('DTrace stack indentation requires --formatter')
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
                sleep_now = time.monotonic_ns()
                wake = min(deadline, status_poll.next_poll(sleep_now, status_rate))
                if switching:
                    wake = min(wake, agg_poll.next_poll(sleep_now, runtime_interval(settings, 'aggrate')),
                               buf_poll.next_poll(sleep_now, runtime_interval(settings, 'switchrate')))
                remaining = (wake - sleep_now) / 10**9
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
    ordered = None
    if sorted_rows and not (native_aggs or aggpercpu):
        ordered = aggregations.ordered_rows(aggregations.rows, AggregationOrder(settings))
        if ordered is None:
            summary['aggregation_sort_unavailable'] = True
    if ordered is None:
        ordered = aggregations.results(native_order=sorted_rows and (native_aggs or aggpercpu))
    for row in ordered:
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
    parser.add_argument('--socket', '--control', dest='socket', type=Path, help='DECI4p control socket for target operations')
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
    source.add_argument('--read-probes', type=Path, metavar='JSONL',
                        help='format saved --list JSONL as an SDK probe table without a target')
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
                        help='print probe argument and stability details with --list or --read-probes')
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
    parser.add_argument('--compiler', help='native D compiler command receiving SCRIPT OUTPUT.dof, such as dtrace-compile')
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
                        help='apply host options and recorded language version from the compiler companion')
    parser.add_argument('--initial-language-version', type=sdk_language_version, metavar='VERSION',
                        help='known starting SDK compiler language version for captured setopt("version", ...) actions')
    parser.add_argument('--options-out', type=Path, metavar='FILE',
                        help='save a new file containing the target\'s effective options DOF after GO')
    parser.add_argument('-b', '--bufsize', dest='trace_options', action=TraceOptionAction, metavar='SIZE',
                        help='set the per-CPU trace buffer size')
    parser.add_argument('-x', dest='trace_options', action=TraceOptionAction, metavar='OPTION[=VALUE]',
                        help='set a runtime option (' + ', '.join(sorted(SUPPORTED_OPTIONS))
                        + '), or retain per-CPU aggregations with -x aggpercpu (requires --formatter). '
                          'Use -x core for an exit-time host core dump. '
                          'Use -x droptags for tagged drop reports on stderr. '
                          'With D source, accepts compiler flags (' + ', '.join(sorted(COMPILER_SOURCE_FLAGS))
                          + ') and compiler options with values (' + ', '.join(sorted(COMPILER_SOURCE_VALUES)) + '). '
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
    source_host_options = set()
    compiler_language_version = None
    if args.host_options is not None:
        if args.dof is None:
            parser.error('--host-options requires precompiled --dof inputs')
        source_host_options, compiler_language_version = read_host_options(args.host_options, include_version=True)
        core_requested |= 'core' in source_host_options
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
    drop_tags = trace_options.pop('droptags', False) or 'droptags' in source_host_options
    saved_report = any(path is not None for path in
                       (args.read_options, args.read_histograms, args.read_program, args.read_probes))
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
    if args.verbose_probes and list_selector is None and args.read_probes is None:
        parser.error('-v probe reports require --list or --read-probes')
    if args.buffered and not args.formatter:
        parser.error('-B requires --formatter')
    aggpercpu = trace_options.pop('aggpercpu', False) or 'aggpercpu' in source_host_options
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
                or args.trace_options or args.initial_language_version is not None
                or args.show_options or args.show_enabled or diagnostics or args.hardware_trace
                or args.text_out or args.buffered
                or ((metadata or saved_report) and (args.bulk or args.allow_unmatched))):
            parser.error('This query does not use capture settings, formatting or symbol maps')
        if args.read_probes is not None:
            with args.read_probes.open(encoding='utf-8') as source, \
                    (Formatter(args.formatter) if args.formatter else nullcontext()) as formatter:
                resolve_type = lru_cache(maxsize=None)(formatter.type_name) if formatter is not None else None
                report = list(saved_probe_report(source, verbose=args.verbose_probes, resolve_type=resolve_type))
            with (args.out.open('x', encoding='utf-8') if args.out else nullcontext(sys.stdout)) as output:
                output.writelines(report)
            return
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
                    source_host_options, compiler_language_version = read_host_options(host_options, include_version=True)
                    if 'core' in source_host_options and not core_requested:
                        atexit.register(abort_for_host_core)
            drop_tags |= 'droptags' in source_host_options
            aggpercpu |= 'aggpercpu' in source_host_options
            if aggpercpu and not args.formatter:
                parser.error('Source option aggpercpu requires --formatter')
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
    kernel_ranges = []
    symbols = target_symbols(args.elf, module_ranges=kernel_ranges) if args.elf else []
    module_ranges = [(None, *entry) for entry in kernel_ranges]
    scoped = process_symbols(args.socket, args.user_elf, module_ranges=module_ranges)
    symbol_modules = []
    if args.find_user_elf:
        paths = elf_search_paths(args.elf_path, os.environ)
        if not paths:
            parser.error('Provide --elf-path or set SCE_PSP2_DTRACE_SELF_DIR or SCE_PSP2_DTRACE_UPRX_DIR')
        dt = Dtracep(args.socket, verbose=args.verbose)
        try:
            dt.hello()
            discovered, symbol_modules = find_process_symbols(dt, args.find_user_elf, paths, explicit=scoped,
                                                               module_ranges=module_ranges)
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
        if formatter is not None and (symbols or scoped or module_ranges):
            formatter.symbols(symbols, scoped=scoped, module_ranges=module_ranges)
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
                     StackSymbols(symbols, scoped, module_ranges=module_ranges), options,
                     bulk=args.bulk, show_options=args.show_options,
                     stop_requested=stop_requested, hardware_context=hardware_context,
                     diagnostics=diagnostics, show_enabled=args.show_enabled,
                     allow_unmatched=args.allow_unmatched, text_output=None if args.buffered else display_output,
                     buffered_output=display_output if args.buffered else None,
                     drop_output=sys.stderr if args.buffered or drop_tags else None,
                     sample_drop_output=sys.stderr,
                     library_fault_output=sys.stderr,
                     drop_tags=drop_tags, fault_output=sys.stderr if diagnostics else None, aggpercpu=aggpercpu,
                     symbol_modules=symbol_modules, option_output=option_output,
                     stock_aggregation_refresh=args.stock_aggregation_refresh, target_exit=target_exit,
                     display_overrides=display_overrides,
                     initial_language_version=args.initial_language_version or compiler_language_version)


if __name__ == '__main__':
    try:
        status = main()
        sys.exit(status & 0xff if isinstance(status, int) else status)
    except (OSError, ValueError, DtraceError, subprocess.CalledProcessError) as error:
        sys.exit(f'dtrace_script: {error}')
