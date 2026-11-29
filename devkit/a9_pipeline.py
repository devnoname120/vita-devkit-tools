#!/usr/bin/env python3
"""Analyze VFP and NEON timing for a linear Cortex-A9 instruction sequence."""
import argparse
import json
from pathlib import Path
import re
import sys


# Arm DDI 0409I tables 3-2, 3-4 and 3-8. Values are
# (issue interval, forwarded result, writeback, earliest operand read).
VFP = {
    **dict.fromkeys(('vadd', 'vsub', 'vcvt'), (1, 4, 4, 1)),
    **dict.fromkeys(('vabs', 'vneg', 'vmov'), (1, 1, 2, 1)),
    'vcmp': (1, 1, 4, 1), 'vcmpe': (1, 1, 4, 1),
}
VFP_WIDTH = {
    **dict.fromkeys(('vmul', 'vnmul'), ((1, 5, 5, 1), (2, 6, 6, 1))),
    **dict.fromkeys(('vmla', 'vmls', 'vnmla', 'vnmls'), ((1, 8, 8, 1), (2, 9, 9, 1))),
    'vdiv': ((10, 15, 15, 1), (20, 25, 25, 1)),
    'vsqrt': ((13, 17, 17, 1), (28, 32, 32, 1)),
}
SIMD_FLOAT = {
    **dict.fromkeys(('vadd', 'vsub', 'vabd', 'vmul', 'vceq', 'vcge', 'vcgt', 'vcle', 'vclt',
                     'vacge', 'vacgt', 'vmax', 'vmin', 'vabs', 'vneg', 'vrecpe', 'vrsqrte', 'vcvt'),
                    ((1, 5, 6, 2), (2, 6, 7, 2))),
    **dict.fromkeys(('vpadd', 'vpmax', 'vpmin'), ((1, 5, 6, 1), None)),
    **dict.fromkeys(('vmla', 'vmls', 'vrecps', 'vrsqrts'), ((1, 9, 10, 2), (2, 10, 11, 2))),
}
SIMD_INTEGER = {
    **dict.fromkeys(('vadd', 'vand', 'vorr', 'veor', 'vbic', 'vorn'), (1, 3, 6, 2)),
    **dict.fromkeys(('vsub', 'vaddl', 'vsubl', 'vaddw', 'vsubw'), (1, 3, 6, 1)),
    **dict.fromkeys(('vhadd', 'vrhadd', 'vqadd', 'vtst'), (1, 4, 6, 2)),
}


def lanes(names):
    result = set()
    for name in names:
        match = re.fullmatch(r'([sdq])(\d+)', name)
        if match:
            width = {'s': 1, 'd': 2, 'q': 4}[match[1]]
            result.update(range(int(match[2]) * width, (int(match[2]) + 1) * width))
        elif name == 'fpscr':
            result.add(64)
    return result


def analyze(data, address, thumb=False, sdk_debug_server=None):
    try:
        import capstone
        from capstone.arm_const import ARM_GRP_NEON
    except ImportError as error:
        if sdk_debug_server is None:
            raise ValueError('Pipeline estimates require the Capstone Python package') from error
        instructions = ()
    else:
        engine = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB if thumb else capstone.CS_MODE_ARM)
        engine.detail = sdk_debug_server is None
        instructions = engine.disasm(data, address)
    if sdk_debug_server is not None:
        from a9_sdk import SDKPipeline

        labels = {ins.address: f'{ins.mnemonic} {ins.op_str}'.rstrip() for ins in instructions}
        for row in SDKPipeline(sdk_debug_server, data, address, thumb).analyze():
            row['instruction'] = labels.get(row['address'], row['instruction'])
            yield row
        return
    forward, writeback = {}, {}
    next_issue = epoch = 0
    previous = None
    for instruction in instructions:
        opcode = engine.insn_name(instruction.id)
        if not opcode.startswith('v'):
            next_issue += 1
            continue
        read, written = instruction.regs_access()
        source = [instruction.reg_name(reg) for reg in read]
        destination = [instruction.reg_name(reg) for reg in written]
        fp = '.f' in instruction.mnemonic
        wide = any(name.startswith('q') for name in [*source, *destination])
        vector = instruction.group(ARM_GRP_NEON) or wide
        pipe = 'neon' if vector else 'vfp'
        cost = None
        if vector and fp and opcode in SIMD_FLOAT:
            cost = SIMD_FLOAT[opcode][int(wide)]
        elif vector and not fp:
            cost = SIMD_INTEGER.get(opcode)
        elif not vector:
            if opcode in VFP_WIDTH:
                cost = VFP_WIDTH[opcode][int('.f64' in instruction.mnemonic)]
            else:
                cost = VFP.get(opcode)
        row = dict(address=instruction.address, instruction=f'{instruction.mnemonic} {instruction.op_str}',
                   pipeline=pipe, epoch=epoch)
        if cost is None:
            yield dict(row, modeled=False)
            forward.clear()
            writeback.clear()
            previous = None
            next_issue = 0
            epoch += 1
            continue
        interval, result, written_at, read_at = cost
        inputs, outputs = lanes(source), lanes(destination)
        drain = max(writeback.values(), default=0) if previous and previous != pipe else 0
        dependency = max((forward.get(lane, 0) - read_at for lane in inputs), default=0)
        hazard = max((writeback.get(lane, 0) - written_at for lane in outputs), default=0)
        issue = max(next_issue, drain, dependency, hazard)
        yield dict(row, modeled=True, issue_cycle=issue, result_cycle=issue + result,
                   writeback_cycle=issue + written_at, stall_cycles=issue - next_issue,
                   pipeline_flush_cycles=max(0, drain - next_issue))
        for lane in outputs:
            forward[lane] = issue + result
            writeback[lane] = issue + written_at
        next_issue = issue + interval
        previous = pipe


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path, help='raw ARM instructions')
    parser.add_argument('--address', type=lambda value: int(value, 0), default=0)
    parser.add_argument('--thumb', action='store_true')
    parser.add_argument('--sdk-debug-server', type=Path, metavar='FILE',
                        help='use the SDK model in PSP2DebugServer_x64.exe')
    args = parser.parse_args()
    rows = analyze(args.image.read_bytes(), args.address, args.thumb, args.sdk_debug_server)
    print(json.dumps(list(rows), indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f'a9_pipeline: {error}')
