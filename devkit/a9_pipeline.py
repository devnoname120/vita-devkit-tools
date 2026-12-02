#!/usr/bin/env python3
"""Analyze static VFP and NEON issue timing in a linear Cortex-A9 code range."""

import argparse
from collections import deque
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys


@dataclass(frozen=True)
class Timing:
    """Issue interval, forwarded result latency and pipeline occupancy."""
    pipeline: str
    issue: int
    result: int
    busy: int
    product_bits: int = 0
    accumulator_bits: int = 0


# Cortex-A9 VFP and Advanced SIMD execution timings (Arm DDI 0409I,
# chapter 3). Transfer and ambiguous-mode forms also use stock annotation
# comparisons. Values describe the static scheduler, not wall-clock timing.
VFP = {
    **dict.fromkeys(('vadd', 'vsub', 'vcvt', 'vcvtr'), (1, 4, 4)),
    **dict.fromkeys(('vabs', 'vneg', 'vmov', 'vcvtb', 'vcvtt'), (1, 1, 2)),
    **dict.fromkeys(('vcmp', 'vcmpe'), (1, 1, 4)),
    'vmrs': (1, 10, 10),
    'vmsr': (1, 0, 0),
}
VFP_PRODUCT = frozenset(('vmul', 'vnmul'))
VFP_ACCUMULATE = frozenset(('vmla', 'vmls', 'vnmla', 'vnmls'))
VFP_SLOW = {
    'vdiv': ((10, 15, 15), (20, 25, 25)),
    'vsqrt': ((13, 17, 17), (28, 32, 32)),
}
VFP_BLOCK_LOAD = frozenset(('vldmia', 'vldmdb', 'vpop'))
VFP_BLOCK_STORE = frozenset(('vstmia', 'vstmdb', 'vpush'))

NEON_FLOAT = frozenset((
    'vadd', 'vsub', 'vabd', 'vmul', 'vceq', 'vcge', 'vcgt', 'vcle', 'vclt',
    'vacge', 'vacgt', 'vmax', 'vmin', 'vabs', 'vneg', 'vrecpe', 'vrsqrte', 'vcvt',
    'vpadd', 'vpmax', 'vpmin',
))
NEON_COMPARE = frozenset(('vceq', 'vcge', 'vcgt', 'vcle', 'vclt'))
NEON_FIXED = {
    **dict.fromkeys(('vrev16', 'vrev32', 'vrev64', 'vtrn', 'vdup'), 2),
    **dict.fromkeys(('vadd', 'vsub', 'vaddl', 'vsubl', 'vaddw', 'vsubw',
                     'vand', 'vorr', 'veor', 'vbic', 'vorn', 'vmvn', 'vmov',
                     'vmovl', 'vmovn', 'vpadd', 'vpaddl', 'vshr'), 3),
    **dict.fromkeys(('vabd', 'vaddhn', 'vsubhn', 'vraddhn', 'vrsubhn',
                     'vceq', 'vcge', 'vcgt', 'vmax', 'vmin', 'vpmax', 'vpmin',
                     'vhadd', 'vhsub', 'vrhadd', 'vqadd', 'vqsub', 'vtst', 'vqabs',
                     'vqneg', 'vqmovn', 'vqmovun', 'vqshl', 'vqshlu', 'vqrshl', 'vqshrn',
                     'vqshrun', 'vqrshrn', 'vqrshrun', 'vshll', 'vshrn', 'vrshrn',
                     'vrshr', 'vsra'), 4),
    **dict.fromkeys(('vaba', 'vabal', 'vabdl', 'vpadal', 'vrsra'), 6),
}
NEON_VARIABLE = {
    **dict.fromkeys(('vext', 'vswp'), 2),
    **dict.fromkeys(('vbsl', 'vbit', 'vbif', 'vcls', 'vclz', 'vcnt', 'vshl',
                     'vrshl', 'vsli', 'vsri'), 3),
}
NEON_MUL = frozenset(('vmul', 'vmla', 'vmls', 'vqdmulh', 'vqrdmulh'))
NEON_LONG_MUL = frozenset(('vmull', 'vmlal', 'vmlsl', 'vqdmull', 'vqdmlal', 'vqdmlsl'))
STRUCT_LOAD = frozenset(('vld1', 'vld2', 'vld3', 'vld4'))
STRUCT_STORE = frozenset(('vst1', 'vst2', 'vst3', 'vst4'))
CORE_REGISTERS = {**{f'r{i}': i for i in range(16)}, 'sb': 9, 'sl': 10, 'fp': 11,
                  'ip': 12, 'sp': 13, 'lr': 14, 'pc': 15}
SPECIAL_REGISTERS = {'fpscr': 80, 'fpscr_nzcv': 80, 'apsr': 81, 'apsr_nzcv': 81, 'cpsr': 82}
READ = 1
WRITE = 2
MAX_TIMED_OPERANDS = 18
UNMODELED = object()
VECTOR_WIDTH = re.compile(r'[a-z]?(\d+)')
VFP_MOVE_ALIASES = frozenset(('fconsts', 'fconstd', 'fmdhr', 'fmdlr'))


def register_mask(name):
    if name in CORE_REGISTERS:
        return 1 << (64 + CORE_REGISTERS[name])
    if name in SPECIAL_REGISTERS:
        return 1 << SPECIAL_REGISTERS[name]
    if name and name[0] in 'sdq' and name[1:].isdecimal():
        lanes = {'s': 1, 'd': 2, 'q': 4}[name[0]]
        return ((1 << lanes) - 1) << (int(name[1:]) * lanes)
    return 0


def timing(insn, opcode, registers, arm):
    if not opcode.startswith('v') and opcode != 'fmstat':
        return None
    formats = insn.mnemonic.split('.')[1:]
    width_match = VECTOR_WIDTH.fullmatch(formats[0]) if formats else None
    width = int(width_match[1]) if width_match else 0
    fp = 'f32' in formats
    wide = any(reg.startswith('q') for reg in registers)
    lane = any(op.neon_lane >= 0 or op.vector_index >= 0 for op in insn.operands)
    immediate = any(op.type in (arm.ARM_OP_IMM, arm.ARM_OP_FP) for op in insn.operands)
    vector = insn.group(arm.ARM_GRP_NEON) or wide or opcode in ('vacge', 'vacgt')

    if opcode in STRUCT_LOAD or opcode in STRUCT_STORE:
        if '[]' in insn.op_str:
            # The stock analyzer omits replicate-to-all-lanes transfers.
            return None
        count = sum(reg.startswith('d') for reg in registers)
        memory = insn.op_str.rsplit('[', 1)[-1].partition(']')[0]
        issue = (count + 1) // 2 if lane or ':' in memory else max(2, min(count, 3))
        return Timing('neon', issue, issue, issue + 5) if opcode in STRUCT_LOAD else Timing('neon', issue, 0, 0)
    if opcode in VFP_BLOCK_LOAD or opcode in VFP_BLOCK_STORE:
        count = sum(reg.startswith(('s', 'd')) and reg[1:].isdecimal() for reg in registers)
        if not 0 < count <= 32:
            return UNMODELED
        issue = count if any(reg.startswith('d') for reg in registers) else (count + 1) // 2
        return Timing('either', issue, issue, issue) if opcode in VFP_BLOCK_LOAD else Timing('either', issue, 0, 0)
    if opcode == 'vldr':
        return Timing('either', 1, 1, 1)
    if opcode == 'vstr':
        return Timing('either', 1, 0, 0)
    if opcode == 'vmov' and (not vector or lane):
        from_core = any(reg in CORE_REGISTERS for reg in registers)
        dual_transfer = len(registers) >= 3 and from_core
        if lane:
            pipe = 'either' if width == 32 else 'neon'
        elif dual_transfer or not immediate and not from_core:
            pipe = 'either'
        else:
            pipe = 'vfp'
        if registers and registers[0] in CORE_REGISTERS:
            return Timing(pipe, 1, 0, 0) if dual_transfer else Timing(pipe, 1, 10, 10)
        return Timing(pipe, 1, 1, 2)
    if not vector:
        double = int('f64' in formats)
        bits = 64 if double else 32
        if opcode in VFP_PRODUCT:
            return Timing('vfp', 1 + double, 5 + double, 5 + double, product_bits=bits)
        if opcode in VFP_ACCUMULATE:
            return Timing('vfp', 1 + double, 8 + double, 8 + double, accumulator_bits=bits)
        if opcode in VFP_SLOW:
            return Timing('vfp', *VFP_SLOW[opcode][double])
        if opcode == 'fmstat':
            opcode = 'vmrs'
        return Timing('vfp', *VFP[opcode]) if opcode in VFP else UNMODELED

    if opcode in ('vrecps', 'vrsqrts') or opcode in ('vmla', 'vmls') and (fp or lane and width == 32):
        return Timing('neon', 1 + wide, 9 + wide, 10 + wide)
    if opcode in NEON_LONG_MUL:
        issue = 2 if width == 32 else 1
        return Timing('neon', issue, issue + 5, issue + 5)
    if opcode in NEON_MUL and (not fp or lane):
        issue = 2 * (1 + wide) if width == 32 or fp else 1
        if width != 32 and not fp and (lane or opcode in ('vmla', 'vmls')):
            issue += wide
        if lane and wide and width == 16 and opcode in ('vmla', 'vmls'):
            return Timing('neon', 2, 6, 6)
        return Timing('neon', issue, issue + 5, issue + 5)
    if opcode == 'vcvt' and 'f16' in formats:
        return Timing('neon', 2, 6, 7)
    if (opcode in NEON_FLOAT and fp or opcode in ('vabs', 'vneg', 'vrecpe', 'vrsqrte')
            or opcode in NEON_COMPARE and immediate):
        return Timing('neon', 1 + wide, 5 + wide, 6 + wide)
    if opcode in ('vzip', 'vuzp'):
        return Timing('neon', 3, 4, 8) if wide and opcode == 'vzip' else (
            Timing('neon', 3, 3, 7) if wide else Timing('neon', 1, 2, 6))
    if opcode in ('vtbl', 'vtbx'):
        issue = 2 if len(registers) <= 4 else 3
        return Timing('neon', issue, issue + 1, issue + 5)
    if opcode == 'vshl' and immediate:
        return Timing('neon', 1, 3, 6)
    if opcode in NEON_VARIABLE:
        return Timing('neon', 1 + wide, NEON_VARIABLE[opcode] + wide, 6 + wide)
    if opcode in NEON_FIXED:
        # A D-register OR move can execute on either pipeline.
        pipe = 'either' if opcode == 'vorr' and not wide and len(registers) == 3 and registers[1] == registers[2] else 'neon'
        return Timing(pipe, 1, NEON_FIXED[opcode], 6)
    return UNMODELED


def datapath_operands(insn, opcode, arm):
    operands = insn.operands
    registers = [insn.reg_name(o.reg) for o in operands if o.type == arm.ARM_OP_REG]
    if opcode in STRUCT_LOAD or opcode in STRUCT_STORE:
        access = WRITE if opcode in STRUCT_LOAD else READ
        return [(name, access if name.startswith('d') else READ) for name in registers] + [
            (insn.reg_name(op.mem.base), READ) for op in operands if op.type == arm.ARM_OP_MEM]
    if opcode in VFP_BLOCK_LOAD or opcode in VFP_BLOCK_STORE:
        if opcode in ('vpop', 'vpush'):
            return [('sp', READ), *((name, WRITE if opcode == 'vpop' else READ) for name in registers), ('sp', WRITE)]
        base, *payload = registers
        access = WRITE if opcode in VFP_BLOCK_LOAD else READ
        # This transfer form treats the end of the register range as an
        # input marker, although it still contributes to the issue cost.
        return [(base, READ), *([(base, WRITE)] if insn.writeback else []),
                *((name, access) for name in payload[:max(1, len(payload) - 1)]), (payload[-1], READ)]
    if opcode in ('vcmp', 'vcmpe'):
        return [(registers[0], WRITE), *((reg, READ) for reg in registers[1:])]
    if opcode == 'fmstat':
        return [('apsr_nzcv', READ), ('fpscr', READ)]
    if opcode in ('vmrs', 'vmsr'):
        first, second = registers
        return [(first, READ if first == 'apsr_nzcv' else WRITE), (second, READ)]
    if opcode in ('vtrn', 'vzip', 'vuzp', 'vswp'):
        first, second = registers
        second_access = READ | WRITE if opcode in ('vzip', 'vuzp') else WRITE
        return [(first, READ | WRITE), (second, second_access)]
    if opcode in ('vacge', 'vacgt', 'vtbx', 'vcvt', 'vcvtb', 'vcvtt'):
        return [(registers[0], WRITE), *((name, READ) for name in registers[1:])]
    if opcode == 'vmov' and any(op.neon_lane >= 0 or op.vector_index >= 0 for op in operands):
        return [(registers[0], WRITE), *((name, READ) for name in registers[1:])]
    access = [(insn.reg_name(op.reg), op.access or (READ if op.vector_index >= 0 else 0))
              for op in operands if op.type == arm.ARM_OP_REG]
    access += [(insn.reg_name(op.mem.base), READ) for op in operands if op.type == arm.ARM_OP_MEM]
    return access


def control_boundary(insn, opcode, thumb, arm):
    """Recognize places where the static analyzer drops linear history."""
    if not thumb and insn.cc not in (arm.ARM_CC_INVALID, arm.ARM_CC_AL):
        return False
    if opcode == 'b' and thumb:
        bits = int.from_bytes(insn.bytes, 'little')
        return bits & 0xf800 == 0xe000 if insn.size == 2 else bool(bits & 0x10000000)
    if opcode in ('b', 'bl', 'bx', 'blx', 'bkpt', 'svc', 'tbb', 'tbh', 'rfe',
                  'rfeia', 'rfeib', 'rfeda', 'rfedb'):
        return True
    pc = arm.ARM_REG_PC
    operands = insn.operands
    if opcode in ('pop', 'ldm', 'ldmdb', 'ldmda', 'ldmib'):
        return bool(operands and operands[-1].type == arm.ARM_OP_REG and operands[-1].reg == pc
                    and (insn.size == 2 or not thumb))
    return bool(operands and operands[0].type == arm.ARM_OP_REG and operands[0].reg == pc
                and operands[0].access & WRITE)


@dataclass(frozen=True)
class Slot:
    address: int
    pipeline: str
    issue: int
    busy: int
    stall: int
    result: int
    writes: tuple = ()
    product_bits: int = 0


def schedule(history, cost, reads):
    pipeline = cost.pipeline
    stall = flush = elapsed = 0
    predecessor = None
    previous_pipeline = None
    for prior in reversed(history):
        elapsed += prior.issue + prior.stall
        if prior.pipeline:
            if previous_pipeline is None:
                previous_pipeline = prior.pipeline
                if pipeline == 'either':
                    pipeline = prior.pipeline
                if pipeline != prior.pipeline:
                    flush = max(0, max(prior.issue, prior.busy) + prior.stall + 4 - elapsed)
                    if flush:
                        stall, predecessor = flush, prior.address
            remaining = []
            for mask, accumulator in reads:
                if any(mask & written for written in prior.writes):
                    ready = prior.result
                    if accumulator and cost.accumulator_bits and cost.accumulator_bits == prior.product_bits:
                        ready = min(ready, 5)
                    delay = prior.stall + ready - elapsed - 1
                    if delay > stall:
                        stall, predecessor = delay, prior.address
                else:
                    remaining.append((mask, accumulator))
            reads = remaining
            if not reads:
                break
        if elapsed >= 20:
            break
    return ('neon' if pipeline == 'either' else pipeline), stall, predecessor, flush


def analyze(data, address, thumb=False):
    """Yield timing annotations for the supported VFP and NEON instruction forms."""
    try:
        import capstone
        from capstone import arm_const as arm
    except ImportError as error:
        raise ValueError('Pipeline analysis requires the Capstone Python package') from error
    alignment = 2 if thumb else 4
    if address < 0 or address + len(data) > 1 << 32 or address % alignment:
        raise ValueError('Invalid executable address range for pipeline analysis')
    decoder = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB if thumb else capstone.CS_MODE_ARM)
    decoder.detail = True
    history = deque(maxlen=20)
    cycle = epoch = 0
    end = address
    for insn in decoder.disasm(data, address):
        end = insn.address + insn.size
        opcode = decoder.insn_name(insn.id)
        if opcode in VFP_MOVE_ALIASES:
            opcode = 'vmov'
        registers = [insn.reg_name(op.reg) for op in insn.operands if op.type == arm.ARM_OP_REG]
        cost = timing(insn, opcode, registers, arm)
        if cost is None:
            if control_boundary(insn, opcode, thumb, arm):
                history.clear()
            else:
                history.append(Slot(insn.address, '', 1, 1, 0, 0))
            cycle += 1
            continue
        row = dict(address=insn.address, instruction=f'{insn.mnemonic} {insn.op_str}'.rstrip(),
                   model='cortex-a9', epoch=epoch)
        if cost is UNMODELED:
            yield dict(row, modeled=False)
            history.clear()
            cycle = 0
            epoch += 1
            continue
        # Register-list transfers still use the full list for issue timing.
        # Only the displayed model's bounded operand list contributes edges.
        operands = datapath_operands(insn, opcode, arm)[:MAX_TIMED_OPERANDS]
        access = [(register_mask(name), action) for name, action in operands]
        reads = [(mask, bool(action & WRITE)) for mask, action in access if mask and action & READ]
        writes = tuple(mask for mask, action in access if mask and action & WRITE)
        pipe, stall, predecessor, flush = schedule(history, cost, reads)
        issue = cycle + stall
        yield dict(row, modeled=True, pipeline=pipe, ambiguous_pipeline=cost.pipeline == 'either',
                   issue_cycles=cost.issue, stall_cycles=stall, cycles=cost.issue + stall,
                   pipeline_flush=bool(flush), depends_on=predecessor, issue_cycle=issue,
                   result_cycle=issue + cost.result, writeback_cycle=issue + cost.busy,
                   pipeline_flush_cycles=flush)
        history.append(Slot(insn.address, pipe, cost.issue, cost.busy, stall, cost.result, writes, cost.product_bits))
        cycle = issue + cost.issue
    if end != address + len(data):
        raise ValueError(f'Invalid or truncated instruction at {end:#010x}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path, help='raw ARM instructions')
    parser.add_argument('--address', type=lambda value: int(value, 0), default=0)
    parser.add_argument('--thumb', action='store_true')
    args = parser.parse_args()
    print(json.dumps(list(analyze(args.image.read_bytes(), args.address, args.thumb)), indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f'a9_pipeline: {error}')
