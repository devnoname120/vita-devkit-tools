"""Find the next instruction for an ARM or Thumb software single-step."""
import struct


NOP_ENCODINGS = {(False, 4): b'\x00\xf0\x20\xe3',
                 (True, 2): b'\x00\xbf', (True, 4): b'\xaf\xf3\x00\x80'}


def instruction_bytes(read, address, thumb):
    if not thumb:
        return read(address, 4)
    raw = read(address, 2)
    if struct.unpack('<H', raw)[0] >> 11 >= 29:
        raw += read(address + 2, 2)
    return raw


def condition_passed(condition, cpsr, arm):
    if condition in (arm.ARM_CC_INVALID, arm.ARM_CC_AL):
        return True
    n, z, c, v = (bool(cpsr & (1 << bit)) for bit in (31, 30, 29, 28))
    tests = (z, not z, c, not c, n, not n, v, not v,
             c and not z, not c or z, n == v, n != v, not z and n == v, z or n != v)
    if not arm.ARM_CC_EQ <= condition <= arm.ARM_CC_LE:
        raise ValueError('Unsupported ARM instruction condition')
    return tests[condition - arm.ARM_CC_EQ]


def next_instruction(registers, read):
    """Return (address, Thumb) for a supported instruction using the stopped state."""
    try:
        import capstone
        from capstone import arm_const as arm
    except ImportError as error:
        raise ValueError('GDB software single-step requires the Capstone Python package') from error

    words = struct.unpack('<17I', registers)
    pc, cpsr = words[15:]
    thumb = bool(cpsr & 0x20)
    if not thumb and pc & 3:
        raise ValueError('Misaligned stopped ARM instruction address')
    # CPSR.E selects the byte order of data loads in BE-8. The instruction
    # and debugger register bytes keep their little-endian encoding.
    data_order = 'big' if cpsr & 0x200 else 'little'
    pc &= ~1

    def read_exact(address, size):
        if not 0 <= address <= (1 << 32) - size:
            raise ValueError(f'Invalid single-step memory extent at {address:#010x}')
        data = read(address, size)
        if len(data) != size:
            raise ValueError(f'Incomplete single-step memory at {address:#010x}')
        return data

    raw = instruction_bytes(read_exact, pc, thumb)
    decoder = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB if thumb else capstone.CS_MODE_ARM)
    decoder.detail = True
    instruction = next(decoder.disasm(raw, pc, count=1), None)
    if instruction is None:
        raise ValueError(f'Cannot decode the instruction at {pc:#010x}')

    def align(address, target_thumb):
        return (address & 0xffffffff) & (~1 if target_thumb else ~3), target_thumb

    def exchange(address):
        if address & 3 == 2:
            raise ValueError('Misaligned ARM interworking target')
        return align(address, bool(address & 1))

    def register_value(register):
        name = instruction.reg_name(register)
        alias = {'sb': 9, 'sl': 10, 'fp': 11, 'ip': 12, 'sp': 13, 'lr': 14, 'pc': 15}
        index = alias.get(name)
        if index is None:
            if not name.startswith('r') or not name[1:].isdigit() or int(name[1:]) > 15:
                raise ValueError(f'Unsupported ARM address register {name}')
            index = int(name[1:])
        return pc + (4 if thumb else 8) if index == 15 else words[index]

    def shifted(value, kind, count):
        if not kind:
            return value
        register_shifts = {
            arm.ARM_SFT_LSL_REG: arm.ARM_SFT_LSL, arm.ARM_SFT_LSR_REG: arm.ARM_SFT_LSR,
            arm.ARM_SFT_ASR_REG: arm.ARM_SFT_ASR, arm.ARM_SFT_ROR_REG: arm.ARM_SFT_ROR,
        }
        if kind in register_shifts:
            kind, count = register_shifts[kind], register_value(count) & 255
            if count == 0:
                return value
        if kind == arm.ARM_SFT_LSL:
            return (value << count) & 0xffffffff
        if kind == arm.ARM_SFT_LSR:
            return value >> (count or 32)
        if kind == arm.ARM_SFT_ASR:
            signed = value - (1 << 32) if value & (1 << 31) else value
            return (signed >> (count or 32)) & 0xffffffff
        if kind == arm.ARM_SFT_RRX:
            return ((cpsr & (1 << 29)) << 2) | (value >> 1)
        if kind == arm.ARM_SFT_ROR and count:
            count %= 32
            return ((value >> count) | (value << (32 - count))) & 0xffffffff
        raise ValueError('Unsupported shift on an indirect single-step target')

    def scalar(operand):
        if operand.type == arm.ARM_OP_REG:
            return shifted(register_value(operand.reg), operand.shift.type, operand.shift.value)
        if operand.type == arm.ARM_OP_IMM:
            return operand.imm
        raise ValueError('Unsupported operand on an indirect single-step target')

    def load_pc(address):
        target = int.from_bytes(read_exact(address & 0xffffffff, 4), data_order)
        return exchange(target)

    sequential = align(pc + instruction.size, thumb)
    # Capstone sees just this instruction. The current predicate of an IT
    # block is in the saved CPSR, split across bits 15:10 and 26:25.
    itstate = ((cpsr >> 8) & 0xfc) | ((cpsr >> 25) & 3)
    condition = arm.ARM_CC_EQ + (itstate >> 4) if thumb and itstate & 15 else instruction.cc
    if not condition_passed(condition, cpsr, arm):
        return sequential
    ident, operands = instruction.id, instruction.operands
    if ident == arm.ARM_INS_SVC and cpsr & 0x1f == 0x10:
        # A returning syscall resumes at the next user instruction. Native
        # stops or process exits during the call still take precedence.
        return sequential
    if ident in (arm.ARM_INS_B, arm.ARM_INS_BL):
        return align(operands[0].imm, thumb)
    if ident in (arm.ARM_INS_BX, arm.ARM_INS_BLX):
        target = operands[0]
        if target.type == arm.ARM_OP_REG:
            return exchange(register_value(target.reg))
        return align(target.imm, not thumb)
    if ident in (arm.ARM_INS_CBZ, arm.ARM_INS_CBNZ):
        zero = register_value(operands[0].reg) == 0
        return align(operands[1].imm, thumb) if zero == (ident == arm.ARM_INS_CBZ) else sequential
    if ident in (arm.ARM_INS_TBB, arm.ARM_INS_TBH):
        table = operands[0].mem
        width = 2 if ident == arm.ARM_INS_TBH else 1
        entry_address = (register_value(table.base) + width * register_value(table.index)) & 0xffffffff
        entry = int.from_bytes(read_exact(entry_address, width), data_order)
        return align(pc + 4 + 2 * entry, True)
    if ident == arm.ARM_INS_POP and operands[-1].reg == arm.ARM_REG_PC and not instruction.usermode:
        return load_pc(words[13] + 4 * (len(operands) - 1))
    if ident in (arm.ARM_INS_LDM, arm.ARM_INS_LDMIB, arm.ARM_INS_LDMDA, arm.ARM_INS_LDMDB):
        if operands[-1].reg == arm.ARM_REG_PC and not instruction.usermode:
            # PC is the highest register and uses the highest address.
            delta = {arm.ARM_INS_LDM: 4 * (len(operands) - 2),
                     arm.ARM_INS_LDMIB: 4 * (len(operands) - 1),
                     arm.ARM_INS_LDMDA: 0, arm.ARM_INS_LDMDB: -4}[ident]
            return load_pc(register_value(operands[0].reg) + delta)
    if ident == arm.ARM_INS_LDR and operands[0].reg == arm.ARM_REG_PC:
        operand = operands[1]
        source = operand.mem
        base = register_value(source.base)
        if source.base == arm.ARM_REG_PC:
            base &= ~3
        displacement = source.disp
        if source.index:
            displacement = shifted(register_value(source.index), operand.shift.type, operand.shift.value)
            if operand.subtracted or source.scale < 0:
                displacement = -displacement
        if len(operands) > 2:  # Post-indexed address.
            displacement = 0
        return load_pc(base + displacement)
    if operands and operands[0].type == arm.ARM_OP_REG and operands[0].reg == arm.ARM_REG_PC:
        if thumb and not instruction.update_flags:
            if ident == arm.ARM_INS_MOV:
                return align(scalar(operands[1]), True)
            if ident == arm.ARM_INS_ADD and len(operands) == 2 and operands[1].reg != arm.ARM_REG_PC:
                return align(register_value(arm.ARM_REG_PC) + scalar(operands[1]), True)
        # In A32 the encoding distinguishes a PC write from an exception
        # return. Capstone also marks the no-S ADC/SBC/RSC forms as updating flags.
        word = int.from_bytes(raw, 'little')
        # A32 data processing with a register-supplied shift cannot use PC as Rd.
        if not thumb and not word & (1 << 20) and (word & 0x02000010) != 0x10:
            if ident in (arm.ARM_INS_LSL, arm.ARM_INS_LSR, arm.ARM_INS_ASR, arm.ARM_INS_ROR):
                return exchange(scalar(operands[1]))
            if ident == arm.ARM_INS_RRX:
                return exchange(shifted(register_value(operands[1].reg), arm.ARM_SFT_RRX, 0))
            if ident in (arm.ARM_INS_MOV, arm.ARM_INS_MVN):
                value = scalar(operands[1])
                return exchange(~value if ident == arm.ARM_INS_MVN else value)
            if ident in (arm.ARM_INS_ADD, arm.ARM_INS_ADC, arm.ARM_INS_SUB, arm.ARM_INS_SBC,
                         arm.ARM_INS_RSB, arm.ARM_INS_RSC, arm.ARM_INS_AND, arm.ARM_INS_EOR,
                         arm.ARM_INS_ORR, arm.ARM_INS_BIC):
                left, right = map(scalar, operands[1:3])
                carry = (cpsr >> 29) & 1
                value = {arm.ARM_INS_ADD: left + right, arm.ARM_INS_ADC: left + right + carry,
                         arm.ARM_INS_SUB: left - right, arm.ARM_INS_SBC: left - right + carry - 1,
                         arm.ARM_INS_RSB: right - left, arm.ARM_INS_RSC: right - left + carry - 1,
                         arm.ARM_INS_AND: left & right, arm.ARM_INS_EOR: left ^ right,
                         arm.ARM_INS_ORR: left | right, arm.ARM_INS_BIC: left & ~right}[ident]
                return exchange(value)
    # Some Capstone versions leave system transfers out of the control-flow
    # groups. Handle those explicitly to avoid choosing a fallthrough.
    system_transfers = (arm.ARM_INS_RFEDA, arm.ARM_INS_RFEDB, arm.ARM_INS_RFEIA, arm.ARM_INS_RFEIB,
                        arm.ARM_INS_ERET, arm.ARM_INS_HVC, arm.ARM_INS_SMC, arm.ARM_INS_SVC)
    _, written = instruction.regs_access()
    control_groups = (capstone.CS_GRP_JUMP, capstone.CS_GRP_CALL, capstone.CS_GRP_RET,
                      capstone.CS_GRP_IRET, capstone.CS_GRP_INT)
    if (ident in system_transfers or arm.ARM_REG_PC in written
            or any(instruction.group(group) for group in control_groups)):
        raise ValueError(f'Unsupported single-step at {pc:#010x}: {instruction.mnemonic} {instruction.op_str}')
    return sequential
