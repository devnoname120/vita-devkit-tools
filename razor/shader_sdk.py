"""Run the SDK shader model offline with its own machine code and a small CRT shim."""
import hashlib
import math
import re
import struct

from usse import INSTRUCTION, prepare_for_timing
from unicorn import Uc, UcError, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_32
from unicorn.x86_const import (UC_X86_REG_CS, UC_X86_REG_DS, UC_X86_REG_EAX, UC_X86_REG_EBP,
                              UC_X86_REG_ECX, UC_X86_REG_EIP, UC_X86_REG_ES, UC_X86_REG_ESP,
                              UC_X86_REG_FS, UC_X86_REG_GDTR, UC_X86_REG_SS)


SDK_SHA256 = '05999dcf63d8c01b3ad577e77b110da080b6b786ad5aec3b909975b1186f13cb'
SERVICE_GUID = (0xf81e1ebe, 0x4a65fe77, 0xbbb97eb5, 0x8b70c52a)
# QueryService is the only exported method of this pinned SDK DLL.
QUERY_SERVICE_RVA = 0x1ac0

GDT, TEB = 0x1f000000, 0x1f001000
TRAMPOLINES, IMPORT_TRAPS = 0x1f002000, 0x1f003000
RETURN = TRAMPOLINES
FLOAT_RETURN, FLOAT_OUTPUT = TRAMPOLINES + 0x40, TRAMPOLINES + 0x80
INIT, INIT_E = TRAMPOLINES + 0x100, TRAMPOLINES + 0x180
HEAP = 0x20000000
HEAP_BYTES = 96 * 1024 * 1024
STACK = 0x28000000
STACK_BYTES = 2 * 1024 * 1024
UINT32 = (1 << 32) - 1
PRINTF = re.compile(rb'%([-+ #0]*)([0-9]*|\*)(?:\.([0-9]*|\*))?([diuoxXcsfFeEgG%])')

WIN32_CONSTANTS = {
    'GetSystemDefaultLangID': (0, 1033), 'GetUserDefaultLangID': (0, 1033),
    'GetCurrentProcessId': (0, 1), 'GetCurrentThreadId': (0, 1),
    'InitializeCriticalSection': (1, 0), 'EnterCriticalSection': (1, 0),
    'LeaveCriticalSection': (1, 0), 'DeleteCriticalSection': (1, 0),
    'IsDebuggerPresent': (0, 0), 'IsProcessorFeaturePresent': (1, 0),
}


class ShaderSdkError(ValueError):
    """The SDK could not produce shader metrics."""


def signed32(value):
    return (value ^ 0x80000000) - 0x80000000


def descriptor(base, limit, access, flags):
    return ((limit & 0xffff) | ((base & 0xffffff) << 16) | (access << 40) |
            ((limit & 0xf0000) << 32) | (flags << 52) | ((base >> 24) << 56))


class Runtime:
    """A single-threaded Win32 address space for this specific shader service."""

    def __init__(self, image):
        self.uc = Uc(UC_ARCH_X86, UC_MODE_32)
        self.heap_end = HEAP
        self.tls = {}
        self.next_tls = 0
        self.traps = {}
        self._map_image(image)
        self._init_memory()
        self._bind_imports()
        self.hook = self.uc.hook_add(UC_HOOK_CODE, self._import, begin=IMPORT_TRAPS, end=IMPORT_TRAPS + 0xfff)

    def close(self):
        self.uc.hook_del(self.hook)

    def _map_image(self, image):
        pe, = struct.unpack_from('<I', image, 0x3c)
        count, = struct.unpack_from('<H', image, pe + 6)
        opt_size, = struct.unpack_from('<H', image, pe + 20)
        opt = pe + 24
        entry, = struct.unpack_from('<I', image, opt + 16)
        self.base, = struct.unpack_from('<I', image, opt + 28)
        size, headers = struct.unpack_from('<II', image, opt + 56)
        self.entry = self.base + entry
        self.import_table = self.base + struct.unpack_from('<I', image, opt + 104)[0]
        self.uc.mem_map(self.base, size)
        self.uc.mem_write(self.base, image[:headers])
        for index in range(count):
            section = opt + opt_size + 40 * index
            address, length, offset = struct.unpack_from('<III', image, section + 12)
            if length:
                self.uc.mem_write(self.base + address, image[offset:offset + length])

    def _init_memory(self):
        self.uc.mem_map(GDT, 0x4000)
        self.uc.mem_map(HEAP, HEAP_BYTES)
        self.uc.mem_map(STACK, STACK_BYTES)
        gdt = (0, descriptor(0, 0xfffff, 0x9b, 0xc), descriptor(0, 0xfffff, 0x93, 0xc),
               descriptor(TEB, 0xfff, 0x93, 4))
        self.uc.mem_write(GDT, struct.pack('<4Q', *gdt))
        self.uc.reg_write(UC_X86_REG_GDTR, (0, GDT, 31, 0))
        for register, value in ((UC_X86_REG_CS, 8), (UC_X86_REG_DS, 16), (UC_X86_REG_ES, 16),
                                (UC_X86_REG_SS, 16), (UC_X86_REG_FS, 24)):
            self.uc.reg_write(register, value)
        self._write(TEB, UINT32, STACK + STACK_BYTES, STACK)
        self._write(TEB + 0x18, TEB)

        # Run the actual native initializers. Each thunk preserves EBX/ESI,
        # iterates a cdecl function pointer range and returns to the CRT.
        # _initterm_e returns the first failed initializer's code.
        header = '53 56 8b74240c 8b5c2410 39de'
        loop = '8b06 83c604 85c0 74f3 ffd0'
        self.uc.mem_write(INIT, bytes.fromhex(f'{header} 730d {loop} ebef 31c0 5e 5b c3'))
        self.uc.mem_write(INIT_E, bytes.fromhex(f'{header} 7311 {loop} 85c0 7504 ebeb 31c0 5e 5b c3'))
        # The SDK returns its estimates via x87. Convert ST(0) in the
        # guest as the Windows host does before copying each value out.
        self.uc.mem_write(FLOAT_RETURN, b'\xd9\x1d' + struct.pack('<I', FLOAT_OUTPUT) +
                          b'\xe9' + struct.pack('<i', RETURN - FLOAT_RETURN - 11))

    def _bind_imports(self):
        address = self.import_table
        while True:
            lookup, _, _, name, iat = self._read(address, 5)
            if not name:
                return
            module = self._string(self.base + name).decode('ascii').upper()
            source = self.base + (lookup or iat)
            target = self.base + iat
            while True:
                string, = self._read(source)
                if not string:
                    break
                function = self._string(self.base + string + 2).decode('ascii')
                trap = IMPORT_TRAPS + len(self.traps) * 8
                self.traps[trap] = module, function
                self._write(target, trap)
                source += 4
                target += 4
            address += 20

    def _read(self, address, count=1):
        return struct.unpack(f'<{count}I', self.uc.mem_read(address, count * 4))

    def _write(self, address, *values):
        self.uc.mem_write(address, struct.pack(f'<{len(values)}I', *(value & UINT32 for value in values)))

    def alloc(self, size):
        address = self.heap_end
        self.heap_end = (address + max(1, size) + 15) & ~15
        if self.heap_end > HEAP + HEAP_BYTES:
            raise ShaderSdkError('The shader model exceeded its guest heap')
        return address

    def put(self, data):
        address = self.alloc(len(data))
        if data:
            self.uc.mem_write(address, data)
        return address

    def _string(self, address, encoding='ascii'):
        value = bytearray()
        step = 2 if encoding == 'utf-16-le' else 1
        for _ in range(8192):
            part = self.uc.mem_read(address, step)
            if not any(part):
                return bytes(value)
            value.extend(part)
            address += step
        raise ShaderSdkError('Unterminated string in the SDK model')

    def _return(self, value=0, cleanup=0):
        stack = self.uc.reg_read(UC_X86_REG_ESP)
        self.uc.reg_write(UC_X86_REG_EAX, value & UINT32)
        self.uc.reg_write(UC_X86_REG_EIP, self._read(stack)[0])
        self.uc.reg_write(UC_X86_REG_ESP, stack + 4 * (1 + cleanup))

    def _printf(self, format_address, arguments):
        # The known SDK formats its diagnostics with these cdecl specifiers.
        format_string = self._string(format_address)
        result = bytearray()

        def next_word():
            nonlocal arguments
            value, = self._read(arguments)
            arguments += 4
            return value

        start = 0
        while (offset := format_string.find(b'%', start)) >= 0:
            result.extend(format_string[start:offset])
            spec = PRINTF.match(format_string, offset)
            if not spec:
                raise ShaderSdkError('Unsupported SDK diagnostic format')
            flags, width, precision, kind = spec.groups()
            start = spec.end()
            if kind == b'%':
                result.append(ord('%'))
                continue
            values = [signed32(next_word()) for field in (width, precision) if field == b'*']
            if any(abs(value) > 8192 for value in values):
                raise ShaderSdkError('Invalid SDK diagnostic precision or width')
            if kind in b'fFeEgG':
                low, high = next_word(), next_word()
                value, = struct.unpack('<d', struct.pack('<II', low, high))
            else:
                value = next_word()
                if kind in (b'd', b'i'):
                    value = signed32(value)
                elif kind == b's':
                    value = self._string(value) if value else b'(null)'
                elif kind == b'c':
                    value &= 255
            result.extend(spec[0] % (*values, value))
        result.extend(format_string[start:])
        return bytes(result)

    def _import(self, uc, pc, _size, _):
        module, function = self.traps[pc]
        stack = uc.reg_read(UC_X86_REG_ESP)

        def args(count):
            return self._read(stack + 4, count)

        if module == 'KERNEL32.DLL':
            if function in WIN32_CONSTANTS:
                cleanup, value = WIN32_CONSTANTS[function]
                self._return(value, cleanup)
            elif function in ('DecodePointer', 'EncodePointer'):
                self._return(args(1)[0], 1)
            elif function == 'TlsAlloc':
                self._return(self.next_tls)
                self.next_tls += 1
            elif function == 'TlsGetValue':
                self._return(self.tls.get(args(1)[0], 0), 1)
            elif function == 'TlsSetValue':
                index, value = args(2)
                self.tls[index] = value
                self._return(1, 2)
            elif function == 'TlsFree':
                self.tls.pop(args(1)[0], None)
                self._return(1, 1)
            elif function in ('QueryPerformanceCounter', 'GetSystemTimeAsFileTime'):
                # These imports feed the CRT security cookie.
                self._write(args(1)[0], 100, 0)
                self._return(int(function == 'QueryPerformanceCounter'), 1)
            elif function == 'WideCharToMultiByte':
                page, _, source, length, dest, space, _, used = args(8)
                if page not in (0, 1252, 65001):
                    raise ShaderSdkError(f'Unsupported SDK string codepage {page}')
                if length != UINT32 and length > 16384:
                    raise ShaderSdkError('Invalid SDK wide string extent')
                text = self._string(source, 'utf-16-le') + b'\0\0' if length == UINT32 else bytes(
                    uc.mem_read(source, length * 2))
                data = text.decode('utf-16-le').encode('utf-8' if page == 65001 else 'cp1252', errors='replace')
                if used:
                    self._write(used, 0)
                if not dest or not space:
                    self._return(len(data), 8)
                elif len(data) <= space:
                    uc.mem_write(dest, data)
                    self._return(len(data), 8)
                else:
                    self._return(0, 8)
            else:
                raise ShaderSdkError(f'Unsupported SDK OS call {function}')
            return

        if function in ('_initterm', '_initterm_e'):
            uc.reg_write(UC_X86_REG_EIP, INIT if function == '_initterm' else INIT_E)
        elif function in ('malloc', '_malloc_crt', '_calloc_crt'):
            size, = args(1)
            if function == '_calloc_crt':
                size *= args(2)[1]
            self._return(self.alloc(size))
        elif function in ('memmove', 'memcpy', 'memset'):
            dest, source, length = args(3)
            if length > HEAP_BYTES:
                raise ShaderSdkError('Invalid SDK CRT memory extent')
            if length:
                data = bytes([source & 255]) * length if function == 'memset' else bytes(uc.mem_read(source, length))
                uc.mem_write(dest, data)
            self._return(dest)
        elif function == 'memchr':
            address, value, length = args(3)
            if length > HEAP_BYTES:
                raise ShaderSdkError('Invalid SDK CRT search extent')
            offset = bytes(uc.mem_read(address, length)).find(bytes([value & 255])) if length else -1
            self._return(address + offset if offset >= 0 else 0)
        elif function in ('_lock', '_unlock', '_set_output_format', '_set_abort_behavior', '_setjmp3',
                          '_crt_debugger_hook', 'free'):
            # Bump allocations are reclaimed together when this analysis ends.
            self._return()
        elif function in ('_onexit', '__dllonexit'):
            self._return(args(1)[0])
        elif function == 'setlocale':
            self._return(self.put(b'C\0'))
        elif function == 'atoi':
            value = re.match(rb'\s*([+-]?[0-9]+)', self._string(args(1)[0]))
            self._return(int(value.group(1)) if value else 0)
        elif function == '_vsnprintf_s':
            address, size, count, format_address, arguments = args(5)
            if not 0 < size <= 16384:
                raise ShaderSdkError('Invalid SDK diagnostic buffer')
            data = self._printf(format_address, arguments)
            keep = min(size - 1, count)
            uc.mem_write(address, data[:keep] + b'\0')
            self._return(len(data) if len(data) <= keep else -1)
        else:
            raise ShaderSdkError(f'Unsupported SDK CRT call {function}')

    def call(self, address, *arguments, this=0, x87=False):
        stack = STACK + STACK_BYTES - 4 * (1 + len(arguments))
        self._write(stack, FLOAT_RETURN if x87 else RETURN, *arguments)
        self.uc.reg_write(UC_X86_REG_ESP, stack)
        self.uc.reg_write(UC_X86_REG_EBP, 0)
        self.uc.reg_write(UC_X86_REG_ECX, this)
        try:
            self.uc.emu_start(address, RETURN, timeout=10_000_000, count=100_000_000)
        except UcError as error:
            pc = self.uc.reg_read(UC_X86_REG_EIP)
            raise ShaderSdkError(f'SDK execution stopped at {pc:#010x}: {error}') from error
        if self.uc.reg_read(UC_X86_REG_EIP) != RETURN:
            raise ShaderSdkError('The shader model reached its execution limit')
        if x87:
            value, = struct.unpack('<f', self.uc.mem_read(FLOAT_OUTPUT, 4))
            if not math.isfinite(value):
                raise ShaderSdkError('The shader model returned a nonfinite cycle estimate')
            return value
        return self.uc.reg_read(UC_X86_REG_EAX)

    def method(self, obj, slot, *arguments, x87=False):
        vtable, = self._read(obj)
        address, = self._read(vtable + 4 * slot)
        return self.call(address, *arguments, this=obj, x87=x87)

    def initialize(self):
        if self.call(self.entry, self.base, 1, 0) != 1:
            raise ShaderSdkError('The SDK shader model failed to initialize')
        output = self.alloc(4)
        result = self.call(self.base + QUERY_SERVICE_RVA, *SERVICE_GUID, output)
        interface, = self._read(output)
        if result != 0 or not interface:
            raise ShaderSdkError(f'The SDK shader service is unavailable ({result:#010x})')
        self.method(interface, 3, 0)
        return interface

    def report(self, output):
        # Getter order follows the host's SDK-result adapter at 10249C20.
        native_values = {slot: self.method(output, slot) for slot in (1, 2, *range(9, 19))}
        return dict(
            estimated_cycles=self.method(output, 6, x87=True),
            alternate_path_cycles=[self.method(output, 8, index, x87=True)
                                   for index in range(self.method(output, 7))],
            modeled_instructions=self.method(output, 12),
            primary_registers=self.method(output, 3),
            secondary_registers=self.method(output, 4),
            temporary_registers=self.method(output, 5),
            # This interface exports per-instance mode, while psp2shaderperf's
            # public output describes the inverse as parallelMode.
            parallel_mode=not bool(native_values[2]),
            native_values=native_values,
            diagnostics=[self._string(self.method(output, 20, index)).decode('cp1252', errors='replace')
                         for index in range(self.method(output, 19))],
        )


class ShaderModel:
    def __init__(self, dll):
        self.image = dll.read_bytes()
        if hashlib.sha256(self.image).hexdigest() != SDK_SHA256:
            raise ShaderSdkError('This shader runner supports the known PSP2 SDK 3.60 RazorShaderPerf.dll')

    def _analyze(self, slot, primary, secondary, entry, flags, metadata):
        if not primary or len(primary) % INSTRUCTION.size or len(secondary) % INSTRUCTION.size:
            raise ShaderSdkError('Invalid shader instruction stream length')
        if not 0 <= entry <= len(primary) // 4 - 2:
            raise ShaderSdkError('Primary shader entry lies outside its instruction stream')
        runtime = Runtime(self.image)
        try:
            interface = runtime.initialize()
            result = runtime.alloc(4)
            model_details = None

            def capture_model(uc, _address, _size, _data):
                nonlocal model_details
                model, = runtime._read(uc.reg_read(UC_X86_REG_ESP) + 4)
                # The SDK's result adapter copies the costs but omits the
                # corresponding basic-block vector. Its entries carry the
                # loop's starting instruction index at offset 56.
                start, stop, capacity = runtime._read(model + 40, 3)
                count, extra = divmod(stop - start, 4)
                if not 0 <= start <= stop <= capacity or extra or count > (len(primary) + len(secondary)) // 8:
                    raise ShaderSdkError('Invalid SDK shader loop vector')
                starts = [runtime._read(block + 56)[0] for block in runtime._read(start, count)] if count else []
                nondependent, conditional, unconditional = runtime._read(model + 52, 3)
                queries = dict(nondependent=nondependent, dependent_conditional=conditional,
                               dependent_unconditional=unconditional)
                model_details = dict(loop_starts=starts, texture_queries=queries)

            adapter = runtime.base + 0x4d70
            runtime.uc.hook_add(UC_HOOK_CODE, capture_model, begin=adapter, end=adapter)
            code = runtime.method(interface, slot, runtime.put(prepare_for_timing(primary, entry)),
                                  len(primary) // INSTRUCTION.size, runtime.put(prepare_for_timing(secondary)),
                                  len(secondary) // INSTRUCTION.size, entry, *flags, runtime.put(metadata), result)
            output, = runtime._read(result)
            if code != 0 or not output:
                raise ShaderSdkError(f'SDK shader analysis failed ({code:#010x})')
            report = runtime.report(output)
            if model_details is None or len(model_details['loop_starts']) != len(report['alternate_path_cycles']):
                raise ShaderSdkError('SDK shader model loop starts and costs disagree')
            report.update(model_details, loop_count=len(model_details['loop_starts']),
                          loop_costs=report['alternate_path_cycles'])
            runtime.method(interface, 8, output)
            return report
        finally:
            runtime.close()

    def gxp(self, gxp, primary, secondary, entry=0):
        """Run the GXP analysis method with the compiler's instruction streams."""
        return self._analyze(6, primary, secondary, entry, (), gxp)

    def captured(self, metadata, primary, secondary, entry, gpu_pc, fragment):
        """Run the captured-program analysis method with native SGX metadata."""
        if len(metadata) != 32 or not 0 <= gpu_pc <= UINT32:
            raise ShaderSdkError('Invalid native shader metadata')
        mode = int(bool(metadata[28])) | (2 if fragment else 0)
        return self._analyze(7, primary, secondary, entry, (mode, gpu_pc), struct.pack('<32I', *metadata))
