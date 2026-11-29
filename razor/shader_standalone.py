"""Run the exported GXP analyzer from the SDK's standalone 32-bit DLL."""
from hashlib import sha256
import math
import struct

from sgx_capture import inspect_gxp
from shader_debug import annotate_disassembly, disassembly_sources
from shader_sdk import Runtime, ShaderSdkError, UINT32
from unicorn import UC_HOOK_CODE, UcError
from unicorn.x86_const import UC_X86_REG_EBP, UC_X86_REG_EBX, UC_X86_REG_ESP


SDK_SHA256 = 'f0a7145b359fbfe271f067d8e316e92aabf402f0a40151f227aeb40d058348fd'
# Exports in the 3.570 x86 DLL, verified in IDA.
INITIALIZE_OPTIONS, ANALYZE, DESTROY_OUTPUT = 0x1020, 0x1740, 0x1550
ANALYSIS_READY, MESSAGES = 0x2490, 0x360e8
MESSAGE_COUNT = 58
# The 3.570 DLL's emitted-listing sites for a decoded instruction, branch and synthetic label.
LISTING_INSTRUCTION, LISTING_BRANCH, LISTING_LABEL = 0x9b22, 0x987b, 0x9ccb
OUTPUT = struct.Struct('<8If7I')
STATISTICS = (
    ('alu', 50, (21,)), ('memory', 51, (27, 28, 29)), ('texture', 57, (18, 19)),
    ('float', 52, (26,)), ('integer', 53, (25,)), ('pack', 54, (22,)),
    ('move', 55, (23,)), ('nop', 56, (24,)),
)
CONSTANTS = {
    'GetTickCount': (0, 1),
    'HeapCreate': (3, 1),
    'InitializeCriticalSectionAndSpinCount': (2, 1),
    'GetACP': (0, 1252),
    'GetStdHandle': (1, UINT32),
    'GetModuleHandleW': (1, 1),
    'GetProcAddress': (2, 0),
    'EnumSystemLocalesA': (2, 1),
    'FreeEnvironmentStringsW': (1, 1),
}


class StandaloneRuntime(Runtime):
    """The static CRT's heap and ANSI startup calls within the guest."""

    def __init__(self, image):
        super().__init__(image)
        self.allocations = {}
        self.last_error = 0

    def _import(self, uc, pc, size, data):
        _, name = self.traps[pc]
        stack = uc.reg_read(UC_X86_REG_ESP)

        def args(count):
            return self._read(stack + 4, count)

        if name in CONSTANTS:
            cleanup, value = CONSTANTS[name]
            self._return(value, cleanup)
        elif name in ('HeapAlloc', 'HeapReAlloc'):
            reallocate = name == 'HeapReAlloc'
            parameters = args(4 if reallocate else 3)
            length = parameters[-1]
            pointer = self.alloc(length)
            if reallocate:
                old = parameters[2]
                count = min(length, self.allocations.pop(old, 0))
                if count:
                    uc.mem_write(pointer, bytes(uc.mem_read(old, count)))
            self.allocations[pointer] = length
            self._return(pointer, len(parameters))
        elif name == 'HeapFree':
            self.allocations.pop(args(3)[2], None)
            self._return(1, 3)
        elif name == 'HeapSize':
            self._return(self.allocations.get(args(3)[2], UINT32), 3)
        elif name in ('InterlockedIncrement', 'InterlockedDecrement'):
            address, = args(1)
            value = self._read(address)[0] + (1 if name == 'InterlockedIncrement' else -1)
            self._write(address, value)
            self._return(value, 1)
        elif name == 'GetLastError':
            self._return(self.last_error)
        elif name == 'SetLastError':
            self.last_error, = args(1)
            self._return(0, 1)
        elif name == 'SetHandleCount':
            self._return(args(1)[0], 1)
        elif name in ('GetCommandLineA', 'GetEnvironmentStringsW'):
            self._return(self.put(bytes(4)))
        elif name == 'GetStartupInfoW':
            uc.mem_write(args(1)[0], struct.pack('<I', 68) + bytes(64))
            self._return(0, 1)
        elif name == 'GetModuleFileNameA':
            _, address, limit = args(3)
            path = b'C:\\SDK\\psp2shaderperf.dll'
            self._return(self.write_ansi(address, limit, path), 3)
        elif name == 'IsValidCodePage':
            self._return(int(args(1)[0] == 1252), 1)
        elif name == 'GetCPInfo':
            page, address = args(2)
            if page not in (0, 1252):
                raise ShaderSdkError(f'Unsupported standalone SDK codepage {page}')
            uc.mem_write(address, struct.pack('<I', 1) + b'?\0' + bytes(14))
            self._return(1, 2)
        elif name == 'MultiByteToWideChar':
            page, _, source, length, target, capacity = args(6)
            if page not in (0, 1252) or length > 16384:
                raise ShaderSdkError('Unsupported standalone SDK ANSI conversion')
            raw = bytes(uc.mem_read(source, length))
            value = raw.decode('cp1252', errors='replace').encode('utf-16-le')
            self._return(self.write_wide(target, capacity, value), 6)
        elif name == 'GetStringTypeW':
            kind, address, length, target = args(4)
            if kind != 1:
                raise ShaderSdkError(f'Unsupported SDK character classification {kind}')
            text = self.read_wide(address, length)
            flags = [character_flags(c) for c in text]
            uc.mem_write(target, struct.pack(f'<{len(flags)}H', *flags))
            self._return(1, 4)
        elif name == 'LCMapStringW':
            _, mode, address, length, target, capacity = args(6)
            if mode not in (0x100, 0x200):
                raise ShaderSdkError(f'Unsupported SDK locale mapping {mode:#x}')
            text = self.read_wide(address, length)
            mapped = (c.lower() if mode == 0x100 else c.upper() for c in text)
            value = ''.join(change if len(change) == 1 else char
                            for char, change in zip(text, mapped)).encode('utf-16-le')
            self._return(self.write_wide(target, capacity, value), 6)
        else:
            super()._import(uc, pc, size, data)

    def write_ansi(self, address, limit, value):
        if limit:
            self.uc.mem_write(address, value[:limit - 1] + b'\0')
        return min(len(value), limit)

    def read_wide(self, address, length):
        if length > 16384:
            raise ShaderSdkError('Invalid standalone SDK character span')
        return bytes(self.uc.mem_read(address, length * 2)).decode('utf-16-le')

    def write_wide(self, address, capacity, value):
        length = len(value) // 2
        if address:
            if length > capacity:
                return 0
            self.uc.mem_write(address, value)
        return length

    def output_text(self, address):
        if not address:
            return None
        data = bytearray()
        # Keep disassembly text reads inside each mapped page.
        limit = 4 << 20
        while len(data) < limit:
            block = self.uc.mem_read(address, min(limit - len(data), 4096 - address % 4096))
            part, zero, _ = block.partition(b'\0')
            data.extend(part)
            if zero:
                return data.decode('utf-8', errors='replace')
            address += len(block)
        raise ShaderSdkError('Unterminated standalone SDK output')


def character_flags(char):
    return (int(char.isupper()) | int(char.islower()) << 1 | int(char.isdigit()) << 2 |
            int(char.isspace()) << 3 | int(char.isprintable() and not (char.isalnum() or char.isspace())) << 4 |
            int(ord(char) < 32 or 127 <= ord(char) < 160) << 5 | int(char in ' \t') << 6 |
            int(char in '0123456789abcdefABCDEF') << 7 | int(char.isalpha()) << 8 | 0x200)


class StandaloneShaderModel:
    def __init__(self, dll):
        self.image = dll.read_bytes()
        if sha256(self.image).hexdigest() != SDK_SHA256:
            raise ShaderSdkError('Expected the PSP2 SDK 3.570 x86 psp2shaderperf.dll')

    def gxp(self, data, *, language='en', disasm=False, symbols=False, stats=False, debug=None):
        if language not in ('en', 'jp'):
            raise ShaderSdkError('Expected en or jp for standalone SDK diagnostics')
        info = inspect_gxp(data)
        runtime = StandaloneRuntime(self.image)
        try:
            if runtime.call(runtime.entry, runtime.base, 1, 0) != 1:
                raise ShaderSdkError('The standalone SDK analyzer failed to initialize')
            options = runtime.alloc(16)
            runtime.call(runtime.base + INITIALIZE_OPTIONS, options)
            runtime._write(options, runtime.put(data[:info['size']]), int(language == 'jp'), int(disasm), int(symbols))
            analysis = []
            locations = []
            sources = disassembly_sources(debug) if disasm and debug is not None else {}

            def snapshot(uc, *_):
                # The exported result copies only the timing fields from this object before destruction.
                analysis.extend(runtime._read(uc.reg_read(UC_X86_REG_EBX), 30))

            def listing(uc, address, *_):
                location = None
                if address == runtime.base + LISTING_INSTRUCTION:
                    program = bool(uc.mem_read(uc.reg_read(UC_X86_REG_EBX) + 2, 1)[0])
                    instruction, = runtime._read(uc.reg_read(UC_X86_REG_EBP) - 0x15c)
                    location = program, instruction
                locations.append(location)

            hooks = []
            if stats:
                after_analysis = runtime.base + ANALYSIS_READY
                hooks.append(runtime.uc.hook_add(UC_HOOK_CODE, snapshot, begin=after_analysis, end=after_analysis))
            if sources:
                for offset in (LISTING_INSTRUCTION, LISTING_BRANCH, LISTING_LABEL):
                    address = runtime.base + offset
                    hooks.append(runtime.uc.hook_add(UC_HOOK_CODE, listing, begin=address, end=address))
            try:
                address = runtime.call(runtime.base + ANALYZE, options)
            finally:
                for hook in hooks:
                    runtime.uc.hook_del(hook)
            if not address:
                raise ShaderSdkError('The standalone SDK rejected the shader options')
            try:
                (error, assembly, symbol_table, warnings, profile, nondependent, conditional, unconditional,
                 cost, loops, starts, costs, primary, secondary, temporary, parallel) = OUTPUT.unpack(
                    runtime.uc.mem_read(address, OUTPUT.size))
                if error:
                    raise ShaderSdkError(runtime.output_text(error))
                instructions = sum(section['instructions'] for section in info['code'].values())
                if loops > instructions or not math.isfinite(cost) or profile != int(info['stage'] == 'fragment'):
                    raise ShaderSdkError('Invalid standalone SDK shader result')
                loop_costs = list(struct.unpack(f'<{loops}f', runtime.uc.mem_read(costs, 4 * loops))) if loops else []
                if not all(map(math.isfinite, loop_costs)):
                    raise ShaderSdkError('Invalid standalone SDK loop cycle cost')
                result = dict(stage=info['stage'], sha256=info['sha256'], estimated_cycles=cost,
                              primary_registers=primary, secondary_registers=secondary, temporary_registers=temporary,
                              parallel_mode=bool(parallel), language=language, loop_count=loops, loop_costs=loop_costs,
                              loop_starts=list(runtime._read(starts, loops)) if loops else [],
                              texture_queries=dict(nondependent=nondependent, dependent_conditional=conditional,
                                                   dependent_unconditional=unconditional),
                              performance_warnings=runtime.output_text(warnings))
                if disasm:
                    text = runtime.output_text(assembly)
                    result['disassembly'] = annotate_disassembly(text, locations, sources) if sources and text else text
                if symbols:
                    result['symbols'] = runtime.output_text(symbol_table)
                if stats:
                    if len(analysis) != 30:
                        raise ShaderSdkError('Invalid standalone SDK instruction-statistics result')
                    counts = {name: sum(analysis[index] for index in indices) for name, _, indices in STATISTICS}
                    table = runtime.base + MESSAGES + 4 * MESSAGE_COUNT * int(language == 'jp')
                    messages = runtime._read(table, MESSAGE_COUNT)
                    result['instruction_statistics'] = counts
                    result['instruction_statistics_text'] = '\n' + runtime.output_text(messages[49]) + ''.join(
                        runtime.output_text(messages[index]) % counts[name] for name, index, _ in STATISTICS)
                return result
            finally:
                runtime.call(runtime.base + DESTROY_OUTPUT, address)
        except UcError as error:
            raise ShaderSdkError(f'Unable to read the standalone SDK result: {error}') from error
        finally:
            runtime.close()
