"""Run the ProDG Cortex-A9 static pipeline analyzer in Unicorn."""
import hashlib
from pathlib import Path
import struct


SDK_SHA256 = '174e0bc8f1490991176f4a7889722182e96419998fb78b3b1f850dcf7cdd174e'
STACK = 0x20000000
RETURN = 0x200ff000
HEAP = 0x21000000
HEAP_BYTES = 0x400000
CALLBACKS = 0x22000000

# PSP2DebugServer_x64.exe 3.60.1.2. Addresses are for the
# verified image above. The callbacks supply instructions and ISA mode.
CONSTRUCT_DISASSEMBLER = 0x140182c10
DISASSEMBLE = 0x140182250
ANALYZE_INSTRUCTION = 0x14019b030
RECORD_BYTES = 344


def map_pe_image(uc, image):
    """Map the sections of a verified x64 SDK image at its preferred address."""
    pe, = struct.unpack_from('<I', image, 0x3c)
    sections, = struct.unpack_from('<H', image, pe + 6)
    header_bytes, = struct.unpack_from('<H', image, pe + 20)
    optional = pe + 24
    base, = struct.unpack_from('<Q', image, optional + 24)
    span, headers = struct.unpack_from('<II', image, optional + 56)
    uc.mem_map(base, span)
    uc.mem_write(base, image[:headers])
    for index in range(sections):
        entry = optional + header_bytes + index * 40
        _, rva, size, offset = struct.unpack_from('<4I', image, entry + 8)
        if size:
            uc.mem_write(base + rva, image[offset:offset + size])


class SDKPipeline:
    def __init__(self, path, data, address, thumb):
        try:
            from unicorn import Uc, UcError, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64
            from unicorn import x86_const
        except ImportError as error:
            raise ValueError('SDK pipeline analysis requires the Unicorn Python package') from error
        try:
            image = Path(path).read_bytes()
        except OSError as error:
            raise ValueError(f'Cannot read the SDK debug server: {error}') from error
        if hashlib.sha256(image).hexdigest() != SDK_SHA256:
            raise ValueError('Expected PSP2DebugServer_x64.exe version 3.60.1.2')
        if address < 0 or address + len(data) > 1 << 32 or address % (2 if thumb else 4):
            raise ValueError('Invalid executable address range for SDK pipeline analysis')
        self.data, self.address = data, address
        self.registers, self.emulation_error = x86_const, UcError
        self.arguments = (x86_const.UC_X86_REG_RCX, x86_const.UC_X86_REG_RDX,
                          x86_const.UC_X86_REG_R8, x86_const.UC_X86_REG_R9)
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        map_pe_image(self.uc, image)
        self.uc.mem_map(STACK, 0x100000)
        self.uc.mem_map(HEAP, HEAP_BYTES)
        self.uc.mem_map(CALLBACKS, 0x1000)
        self.heap_end = HEAP
        self.context = self.allocate(1104)
        no_symbol = CALLBACKS + 32
        table = self.load(struct.pack('<8Q', no_symbol, no_symbol, 0, 0, 0, 0, CALLBACKS, CALLBACKS + 16))
        reader = self.load(struct.pack('<Q', table))
        self.text = self.allocate(256)
        self.instruction_size = self.allocate(16)
        history = self.allocate(RECORD_BYTES * 256)
        self.pipeline = self.load(struct.pack('<4Q', 0, self.context, 0, history))
        callbacks = {
            CALLBACKS: self.read_instructions,
            CALLBACKS + 16: lambda *_: 2 if thumb else 1,
            no_symbol: lambda *_: 0,
            0x14010e21c: lambda size, *_: self.allocate(size),
            0x14010f1c6: lambda size, *_: self.allocate(size),
            0x14010e278: lambda *_: 0,
            0x14010f1c0: lambda *_: 0,
            0x14010f19c: self.memset,
            0x14010f196: self.copy_bytes,
            0x1402f96f0: self.copy_bytes,
            0x140182750: lambda *_: 0,  # The SDK's disassembly text formatter.
        }
        for location, callback in callbacks.items():
            self.uc.hook_add(UC_HOOK_CODE, self.intercept, callback, begin=location, end=location)
        self.call(CONSTRUCT_DISASSEMBLER, self.context, reader, 0, 0)

    def allocate(self, size):
        start = self.heap_end
        self.heap_end += (max(size, 1) + 15) & ~15
        if self.heap_end > HEAP + HEAP_BYTES:
            raise ValueError('SDK analyzer exhausted its emulated heap')
        return start

    def load(self, value):
        address = self.allocate(len(value))
        self.uc.mem_write(address, value)
        return address

    def copy_bytes(self, target, source, size, _):
        self.uc.mem_write(target, bytes(self.uc.mem_read(source, size)))
        return target

    def memset(self, target, value, size, _):
        self.uc.mem_write(target, bytes([value & 255]) * size)
        return target

    def read_instructions(self, _, address, size, target):
        offset = address - self.address
        if not 0 <= offset < len(self.data):
            return 0
        # The decoder fetches a word even for a final 16-bit Thumb instruction.
        fragment = self.data[offset:offset + size]
        self.uc.mem_write(target, fragment.ljust(size, b'\0'))
        return 1

    def intercept(self, uc, _, __, callback):
        ret = callback(*(uc.reg_read(register) for register in self.arguments))
        regs = self.registers
        stack = uc.reg_read(regs.UC_X86_REG_RSP)
        pc, = struct.unpack('<Q', uc.mem_read(stack, 8))
        uc.reg_write(regs.UC_X86_REG_RSP, stack + 8)
        uc.reg_write(regs.UC_X86_REG_RAX, ret)
        uc.reg_write(regs.UC_X86_REG_RIP, pc)

    def call(self, entry, *args):
        regs = self.registers
        stack = STACK + 0xefff8
        # Microsoft x64 ABI return address and four shadow slots.
        words = (RETURN, 0, 0, 0, 0, *args[4:])
        self.uc.mem_write(stack, struct.pack(f'<{len(words)}Q', *words))
        self.uc.reg_write(regs.UC_X86_REG_RSP, stack)
        for index, register in enumerate(self.arguments):
            self.uc.reg_write(register, args[index] if index < len(args) else 0)
        try:
            self.uc.emu_start(entry, RETURN, count=1000000)
        except self.emulation_error as error:
            raise ValueError(f'SDK pipeline analyzer failed at {self.uc.reg_read(regs.UC_X86_REG_RIP):#x}: {error}') from error
        if self.uc.reg_read(regs.UC_X86_REG_RIP) != RETURN:
            raise ValueError('SDK pipeline analyzer did not return')
        return self.uc.reg_read(regs.UC_X86_REG_RAX)

    def analyze(self):
        offset = 0
        while offset < len(self.data):
            address = self.address + offset
            self.call(DISASSEMBLE, self.context, address, self.text, 256, self.instruction_size, 0, 0, 0, 0)
            size, = struct.unpack('<I', self.uc.mem_read(self.instruction_size, 4))
            if size not in (2, 4) or offset + size > len(self.data):
                raise ValueError(f'Truncated instruction at {address:#010x}')
            record = self.call(ANALYZE_INSTRUCTION, self.pipeline, address, 1)
            flags, issue = struct.unpack('<II', self.uc.mem_read(record + 12, 8))
            mode = flags & 3
            if mode:
                stall, predecessor = struct.unpack('<IQ', self.uc.mem_read(record + 332, 12))
                vfp = mode == 2 or (mode == 3 and flags & 0x40)
                yield dict(address=address, instruction=self.data[offset:offset + size].hex(),
                           model='sdk', modeled=True, pipeline='vfp' if vfp else 'neon',
                           ambiguous_pipeline=mode == 3,
                           issue_cycles=issue, stall_cycles=stall, cycles=issue + stall,
                           depends_on=None if predecessor == (1 << 64) - 1 else predecessor,
                           pipeline_flush=bool(flags & 0x80))
            offset += size
