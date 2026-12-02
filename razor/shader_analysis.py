"""Analyze compiled SGX543 shader words and their local control flow."""
from __future__ import annotations

import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from graphlib import CycleError, TopologicalSorter

from sgx_pds import TEXCOORD_OUTPUTS
from shader_diagnostics import ShaderDiagnostic, validate_gxp_version
from usse import (FAMILIES, INSTRUCTION, instruction_ends, is_direct_absolute_branch, is_extended_moe,
                  is_immediate_phase, is_link_restore,
                  is_link_save, is_phase, phase_target, prepare_for_timing)


PARAMETER = struct.Struct('<i4B2I')
CONTAINER = struct.Struct('<4H')
LITERAL = struct.Struct('<2I')
UNIFORM_BASE = struct.Struct('<HHi')
PARAMETER_CATEGORIES = ('attribute', 'uniform', 'sampler', 'auxiliary_surface', 'uniform_buffer')
PARAMETER_TYPES = ('f32', 'f16', 'c10', 'u32', 's32', 'u16', 's16', 'u8', 's8', 'aggregate')
STAT_FIELDS = ('alu', 'memory', 'texture', 'float', 'integer', 'pack', 'move', 'nop')
NESTED_PATH_STATES = 1 << 18
EXTRA_FAMILIES = {4: 'VDUAL', 5: 'VDUAL', 10: 'VBW', 11: 'VBW', 12: 'VBW', 13: 'VBW',
                  14: 'RLP', 0x1d: 'LD', 0x1e: 'ST'}


@dataclass(frozen=True)
class Operation:
    name: str
    category: str | None = None
    repeat: int = 1
    predicate: int = 0
    branch: int | None = None
    terminal: bool = False
    issue: int | None = 4
    derivative: bool = False
    phase_boundary: bool = False
    call: int | None = None
    link_temp: int | None = None
    stock_issue: int | None = None


def operation(low, high, index, *, page_word=None, prepared=False):
    family = high >> 27
    # The short predicate leaves bit 24 available for opcode or operand fields.
    predicate = (high >> 25) & 3 if family in (16, 17, 18, 19, 20, 21, 24, 25) else (high >> 24) & 7
    end = instruction_ends(high) or (family == 0x15 and bool(high & 0x40000))
    if is_phase(high):
        if prepared and (low, high) == (0xfffff, 0xfa440200):
            return Operation('PHAS', issue=0)
        if not high & (0x40000 | 0x80000):
            return Operation('PHAS.indirect', issue=None)
        phase = phase_target(low, high)
        if phase is not None and page_word is not None:
            return Operation('PHAS', branch=phase - page_word, issue=0)
        return Operation('PHAS', terminal=bool(high & 0x80000), issue=None if phase else 0)
    if family == 31:
        encoding = high & 0xf87001c0
        if encoding == 0xf8000040:
            delta = (low & 0xfffff) - (0x100000 if low & 0x80000 else 0)
            if high & 0x200:
                return Operation('CALL', predicate=predicate, issue=None, call=index + delta)
            return Operation('BR', predicate=predicate, branch=index + delta, issue=1)
        if encoding == 0xf8000000:
            if high & 0x200:
                target = None
                if page_word is not None and is_direct_absolute_branch(low, high):
                    target = low - page_word
                return Operation('CALL.absolute', predicate=predicate, issue=None, call=target)
            branch = None if page_word is None else (low & 0xfffff) - page_word
            return Operation('BR.absolute', predicate=predicate, branch=branch, issue=None if branch is None else 1)
        if encoding == 0xf8000080:
            return Operation('LAPC', predicate=predicate, terminal=True, issue=None)
        if is_link_save(low, high):
            temporary = low >> 21
            return Operation('MOV.save_link', 'alu', predicate=predicate,
                             link_temp=temporary if high == 0xf8000100 and temporary < 124 else None)
        if is_link_restore(low, high):
            temporary = (low >> 7) & 127
            return Operation('MOV.restore_link', 'alu', predicate=predicate,
                             link_temp=temporary if high == 0xf80000c0 and low >> 30 == 0 and temporary < 124 else None)
        if encoding == 0xf8000140:
            return Operation('NOP', 'nop', terminal=end)
        kind = high & 0xfff00000
        if kind in (0xfa100000, 0xfb100000, 0xfd100000):
            return Operation({0xfa100000: 'SMLSI', 0xfb100000: 'SMBO', 0xfd100000: 'MOE'}[kind],
                             'alu' if kind == 0xfb100000 else None, terminal=end, issue=0)
        if high & 0xf8300000 == 0xf8100000 and not reserved_special(low, high):
            # The SDK's stored issue cost is independent of unmodeled operand state.
            extended = is_extended_moe(high)
            category = 'alu' if extended or (high >> 24) & 7 not in (2, 5) else None
            return Operation('SPECIAL', category, issue=None, stock_issue=4 if extended else 0)
        special_opcode = kind & 0xff300000
        if special_opcode in (0xf8200000, 0xf9200000):
            return Operation('IDF' if special_opcode == 0xf8200000 else 'WDF', issue=0)
        if special_opcode in (0xfa200000, 0xfb200000, 0xff200000):
            name = {0xfa200000: 'SETM', 0xfb200000: 'EMIT', 0xff200000: 'WOP'}[special_opcode]
            return Operation(name, 'alu', terminal=end, issue=0)
        if special_opcode == 0xfc200000:
            return Operation('LIMM', 'move', predicate=(high >> 9) & 7, terminal=end)
        if special_opcode == 0xfd200000:
            return Operation('RELEASE' if low & 1 else 'LOCK', 'alu', issue=0)
        if special_opcode == 0xfe200000:
            store = bool(high & 0x80000)
            return Operation('STR' if store else 'LDR', 'alu', repeat=((high >> 12) & 15) + 1,
                             predicate=(high >> 9) & 3 if store else 0, issue=0)
        fragment_control = kind & ~0x800000
        if fragment_control == 0xf8300000:
            return Operation('PTOFF' if high & 0x8000 else 'PCOEFF', 'alu', terminal=end)
        if fragment_control in (0xf9300000, 0xfb300000):
            name = 'KILL' if fragment_control == 0xf9300000 else 'DEPTHF'
            return Operation(name, 'alu', predicate=(high >> 9) & 3, terminal=end)
        return Operation('SPECIAL', terminal=end, issue=None)

    name = EXTRA_FAMILIES.get(family, FAMILIES.get(family, f'OP_{family:02X}'))
    category, repeat = None, 1
    derivative = family == 1 and ((low >> 12) & 7) in (3, 4)
    if family in (0, 1, 2, 3, 6):
        category = 'float'
        if family == 3:
            repeat += (high >> 12) & 3
        elif family == 6:
            repeat += (high >> 12) & 15
    elif family in (4, 5):
        # The primary slot determines the classification of the issue.
        primary = (high >> 12) & 7
        if family == 4 and high & 0x400000:
            category = 'alu' if primary < 6 else None
        elif primary == 5:
            category = 'move'
        elif primary >= 6:
            category = 'alu'
        else:
            category = 'float'
    elif family == 7:
        category = 'move'
        repeat += (high >> 12) & 3
    elif family == 8:
        category = 'move' if (high >> 9) & 7 == (high >> 6) & 7 else 'pack'
        repeat += (high >> 12) & 15
    elif family in (9, 15):
        unit, test = (low >> 18) & 3, (low >> 14) & 15
        derivative = unit == 0 and test in (11, 12) and bool(high & 0x8000)
        if ((unit == 1 and 6 <= test <= 13) or (unit == 2 and test <= 9)
                or (unit == 3 and (test < 6 or test == 7))):
            category = 'integer'
        elif unit == 0 and 2 <= test <= 14 and not (high & 0x8000 and test in (8, 11, 12, 14)):
            category = 'float'
        else:
            category = 'alu'
        repeat += (high >> 12) & 3
    elif family in (10, 11, 12, 13, 14):
        category = 'integer'
        repeat += (high >> 12) & 15
    elif family in (16, 17, 18, 19, 20, 21, 24, 25, 26):
        category = 'integer'
        if family in (16, 19, 20, 21, 24, 25, 26):
            repeat += (high >> 12) & 7
    elif family in (22, 23):
        # ShaderPerf counts these SGX543 forms as ALU issues.
        category = 'alu'
        repeat += (high >> 12) & (7 if family == 22 else 3)
    elif family == 28:
        category = 'texture'
        repeat += (high >> 12) & 3
    elif family in (29, 30):
        category = 'memory'
        # The count is active only in repeat mode.
        if high & (1 << 21):
            repeat += (high >> 12) & 15
    return Operation(name, category, repeat, predicate, terminal=end, issue=4 if category else None,
                     derivative=derivative)


def operations(code, *, page_word=None, prepared=False):
    if len(code) % INSTRUCTION.size:
        raise ValueError('Invalid USSE instruction stream length')
    result = []
    for index, (low, high) in enumerate(INSTRUCTION.iter_unpack(code)):
        op = operation(low, high, index, page_word=page_word, prepared=prepared)
        following = (index + 1) * INSTRUCTION.size
        if page_word is None and op.name == 'NOP' and op.terminal and following < len(code):
            phase_low, phase_high = INSTRUCTION.unpack_from(code, following)
            if phase_low == 0 and is_phase(phase_high) and (phase_high >> 8) & 7 == 7:
                # The unrelocated discard phase ends before the shader's
                # separately declared main phase.
                op = Operation('NOP', 'nop', phase_boundary=True)
        result.append(op)
    return result


def captured_operations(primary, prepared, page_word):
    """Follow a recorded forward phase target only after the current phase ends."""
    decoded = operations(prepared, page_word=page_word, prepared=True)
    for index, op in enumerate(decoded.copy()):
        if op.name != 'PHAS' or op.branch is None:
            continue
        target = op.branch
        # Only bridge two recorded phases with an identified END and
        # timing preparation padding between END and the target header.
        decoded[index] = replace(op, branch=None, issue=None)
        if not index < target < len(decoded):
            continue
        _, source_high = INSTRUCTION.unpack_from(primary, index * INSTRUCTION.size)
        _, target_high = INSTRUCTION.unpack_from(primary, target * INSTRUCTION.size)
        if (not is_immediate_phase(source_high) or not is_immediate_phase(target_high)
                or (target_high >> 8) & 7 != 7):
            continue
        end = next((position for position in range(index + 1, target) if instruction_ends(
            INSTRUCTION.unpack_from(primary, position * INSTRUCTION.size)[1])), None)
        if end is None or any(step.branch is not None or step.call is not None or step.name == 'LAPC'
                              for step in decoded[index + 1:end + 1]):
            continue
        if decoded[end].predicate or any(step.issue != 0 or step.branch is not None or step.terminal
                                         for step in decoded[end + 1:target]):
            continue
        decoded[index] = replace(op, branch=None)
        decoded[end] = replace(decoded[end], branch=target, terminal=False, phase_boundary=True)
    return decoded


def needs_general_paths(edges, loop_edges):
    """Identify crossing loops and edges that can bypass a loop's header."""
    ends = {}
    for start, end in loop_edges:
        ends[start] = max(end, ends.get(start, end))
    if not ends:
        return False
    containing = [None] * len(edges)
    stack = []
    for index in range(len(edges)):
        while stack and ends[stack[-1]] < index:
            stack.pop()
        if stack:
            containing[index] = stack[-1]
        if index in ends:
            if stack and ends[index] > ends[stack[-1]]:
                return True
            stack.append(index)
    for index, successors in enumerate(edges):
        for successor in successors:
            if successor < len(edges) and (start := containing[successor]) is not None and index < start:
                return True
    return False


def instruction_successors(op, index, count):
    if op.branch is not None:
        target = op.branch if 0 <= op.branch < count else count
        successors = (target, index + 1) if op.predicate and target != index + 1 else (target,)
        return successors + (count,) if op.terminal and op.predicate else successors
    if op.terminal:
        return (index + 1, count) if op.predicate and index + 1 < count else (count,)
    return (index + 1,)


def instruction_cost(op, parallel):
    issue = 4 if not parallel and op.issue == 1 else op.issue or 0
    return issue * op.repeat


def link_save_groups(instructions, entry, temporary_registers):
    """Find unpredicated saves/restores that enclose consecutive relative calls."""
    targets = {entry}
    targets.update(target for op in instructions for target in (op.branch, op.call) if target is not None)
    saved_calls, link_moves = {}, set()
    for start, op in enumerate(instructions):
        if op.name != 'MOV.save_link' or op.link_temp is None or op.link_temp >= temporary_registers:
            continue
        end = start + 1
        while end < len(instructions) and instructions[end].call is not None:
            end += 1
        if end == start + 1 or end >= len(instructions):
            continue
        restore = instructions[end]
        if restore.name != 'MOV.restore_link' or restore.link_temp != op.link_temp:
            continue
        if any(index in targets for index in range(start + 1, end + 1)):
            continue
        link_moves.update((start, end))
        saved_calls.update((index, op.link_temp) for index in range(start + 1, end))
    return saved_calls, link_moves


def linked_routine(instructions, blocks, entry, saved_calls, link_moves):
    """Collect a routine's local exits and structurally preserved nested calls."""
    count = len(instructions)
    pending = [entry]
    visited = set()
    returns, calls = set(), set()
    while pending:
        start = pending.pop()
        if start in visited:
            continue
        visited.add(start)
        end, successors, _ = blocks[start]
        for index in range(start, end):
            op = instructions[index]
            if op.name == 'LAPC' and not op.predicate:
                returns.add(index)
            elif op.call is not None:
                if index not in saved_calls or not 0 <= op.call < count:
                    return None
                calls.add(index)
            elif op.name in ('MOV.save_link', 'MOV.restore_link') and index not in link_moves:
                return None
            elif op.issue is None or op.terminal or (op.branch is not None and not 0 <= op.branch < count):
                return None
        if instructions[end - 1].name != 'LAPC':
            if count in successors:
                return None
            pending.extend(successors)
    return (returns, calls) if returns else None


def resolve_linked_calls(instructions, entry, parallel, temporary_registers):
    """Account for bounded relative calls that return through a preserved link."""
    count = len(instructions)
    if not 0 <= entry < count or not any(op.call is not None for op in instructions):
        return instructions, {}

    reachable = set()
    pending = [entry]
    while pending:
        index = pending.pop()
        if index == count or index in reachable:
            continue
        reachable.add(index)
        pending.extend(instruction_successors(instructions[index], index, count))
    roots = {op.call for index in reachable if (op := instructions[index]).call is not None and 0 <= op.call < count}
    if not roots:
        return instructions, {}

    branch_cost = 1 if parallel else 4
    with_returns = [replace(op, issue=branch_cost) if op.name == 'LAPC' else op for op in instructions]
    blocks = unstructured_blocks(with_returns, entry, parallel)
    saved_calls, link_moves = link_save_groups(instructions, entry, temporary_registers)
    routines, dependencies = {}, {}
    pending = sorted(roots)
    while pending:
        target = pending.pop()
        if target in routines:
            continue
        routine = linked_routine(with_returns, blocks, target, saved_calls, link_moves)
        routines[target] = routine
        if routine is not None:
            _, calls = routine
            dependencies[target] = {instructions[index].call for index in calls}
            pending.extend(dependencies[target])

    try:
        order = tuple(TopologicalSorter(dependencies).static_order())
    except CycleError:
        return instructions, {}

    call_blocks = defaultdict(list)
    for start, (end, _, _) in blocks.items():
        target = instructions[end - 1].call
        if target is not None:
            call_blocks[target].append(start)

    results, loop_costs = {}, {}
    budget = max(NESTED_PATH_STATES, 4 * count)
    for target in order:
        if routines.get(target) is None or any(child not in results for child in dependencies[target]):
            continue
        _, calls = routines[target]
        if any(saved_calls[index] in results[instructions[index].call][1] for index in calls):
            continue
        cost, revisited, budget = walk_general_paths(blocks, target, count, None, budget)
        if cost is None or cost < 0:
            continue
        used_temps = {saved_calls[index] for index in calls}
        for child in dependencies[target]:
            used_temps.update(results[child][1])
        results[target] = (cost, used_temps, revisited)
        for start in call_blocks[target]:
            end, successors, weight = blocks[start]
            blocks[start] = end, successors, weight + branch_cost + cost

    pending = sorted(roots & results.keys())
    if not pending:
        return instructions, {}
    resolved_targets, return_sites, headers = set(), set(), set()
    while pending:
        target = pending.pop()
        if target in resolved_targets:
            continue
        resolved_targets.add(target)
        return_sites.update(routines[target][0])
        headers.update(results[target][2])
        pending.extend(dependencies[target])
    for header in sorted(headers):
        cost, _, budget = walk_general_paths(blocks, header, count, header, budget)
        loop_costs[header] = cost / 4 if cost is not None else None

    resolved = []
    for index, op in enumerate(instructions):
        if op.call in resolved_targets:
            resolved.append(replace(op, issue=branch_cost + results[op.call][0], phase_boundary=True))
        elif op.name == 'LAPC':
            resolved.append(with_returns[index] if index in return_sites else op)
        elif op.terminal:
            # This static model keeps the lexical successor after END. A
            # LAPC ends the separate walk that estimates the callee's cost.
            resolved.append(replace(op, terminal=False, phase_boundary=True))
        else:
            resolved.append(op)
    return resolved, loop_costs


def unstructured_blocks(instructions, entry, parallel):
    count = len(instructions)
    boundaries = {entry, 0, count}
    for index, op in enumerate(instructions):
        if op.branch is not None and 0 <= op.branch < count:
            boundaries.add(op.branch)
        if op.call is not None and 0 <= op.call < count:
            boundaries.add(op.call)
        if op.branch is not None or op.call is not None or op.terminal or op.phase_boundary:
            boundaries.add(index + 1)
    ordered = sorted(boundaries)
    blocks = {}
    for start, end in zip(ordered, ordered[1:]):
        successors = instruction_successors(instructions[end - 1], end - 1, count)
        cost = sum(instruction_cost(op, parallel) for op in instructions[start:end])
        blocks[start] = end, successors, cost
    return blocks


def walk_general_paths(blocks, entry, terminal, goal, budget):
    """Walk simple block paths, terminating on an exit or a return to goal."""
    pending = [(entry, 0)]
    on_path = set()
    revisited = set()
    best = -1
    while pending:
        block, cost = pending.pop()
        if cost < 0:
            on_path.remove(block)
            continue
        if not budget:
            return None, revisited, 0
        budget -= 1
        if block == terminal or (block == goal and block in on_path):
            best = max(best, cost)
        elif block in on_path:
            revisited.add(block)
        else:
            _, successors, weight = blocks[block]
            on_path.add(block)
            pending.append((block, -1))
            pending.extend((successor, cost + weight) for successor in successors)
    return best, revisited, budget


def general_path_analysis(instructions, entry, parallel):
    count = len(instructions)
    blocks = unstructured_blocks(instructions, entry, parallel)
    reachable = bytearray(count)
    pending = [entry]
    issues = set()
    while pending:
        start = pending.pop()
        if start == count or reachable[start]:
            continue
        end, successors, _ = blocks[start]
        reachable[start:end] = bytes([1]) * (end - start)
        pending.extend(successors)
        for index in range(start, end):
            op = instructions[index]
            if op.issue is None:
                issues.add(f'Unmodeled {op.name} at instruction {index}')
            if op.branch is not None and not 0 <= op.branch < count:
                issues.add(f'Branch at instruction {index} leaves the primary stream')
            if op.name == 'PHAS' and op.branch is not None and op.branch <= index:
                issues.add(f'Back edge at instruction {index} reaches an unmodeled entry')
    if issues:
        return reachable, None, [], None, issues

    budget = max(NESTED_PATH_STATES, 4 * count)
    main, revisited, budget = walk_general_paths(blocks, entry, count, None, budget)
    headers = sorted(revisited)
    if main is None:
        issues.add('General path traversal exceeded the path search limit')
        return reachable, None, headers, None, issues
    costs = []
    for header in headers:
        cost, _, budget = walk_general_paths(blocks, header, count, header, budget)
        costs.append(cost / 4 if cost is not None else None)
        if cost is None:
            issues.add(f'General alternate at instruction {header} exceeded the path search limit')
    if main < 0:
        issues.add('No terminating path from the shader entry')
    return reachable, (main / 4 if main >= 0 else None), headers, costs, issues


def nested_path_cost(start, edges, back_edges, weights, best, limit):
    terminal = len(edges)
    path = set()
    pending = [(start, 0)]
    states = 0
    while pending:
        index, cost = pending.pop()
        if cost < 0:
            path.remove(index)
            continue
        if states >= limit:
            return None, states
        states += 1
        if index == terminal or (index == start and index in path):
            best = max(best, cost)
        elif index not in path:
            path.add(index)
            pending.append((index, -1))
            after = cost + weights[index]
            pending.extend((next_index, after) for next_index in edges[index])
            if index in back_edges:
                pending.append((back_edges[index], after))
    return best, states


def path_costs(instructions, edges, entry, loop_edges, parallel):
    """Return the best completed path and paths ending at each loop's own header."""
    weights = [instruction_cost(op, parallel) for op in instructions]
    count = len(edges)
    prefix = [-1] * (count + 1)
    prefix[entry] = 0
    for index, successors in enumerate(edges):
        if prefix[index] >= 0:
            after = prefix[index] + weights[index]
            for successor in successors:
                prefix[successor] = max(after, prefix[successor])

    suffix = [-1] * count + [0]
    for index in range(count - 1, entry - 1, -1):
        continuation = max((suffix[successor] for successor in edges[index]), default=-1)
        if continuation >= 0:
            suffix[index] = weights[index] + continuation

    loops = {}
    limits = {}
    for start, end in loop_edges:
        # The validated header lies on every forward path to this latch.
        # Subtract just the longest prefix before the header to get the
        # independent cost of one complete traversal back to it.
        around = prefix[end] + weights[end] - prefix[start]
        loops[start] = max(loops.get(start, -1), suffix[start], around)
        limits[start] = max(end, limits.get(start, end))

    # A path starting at an inner header has not visited its ancestors.
    # It may legally take an enclosing back edge before returning to its
    # own entry or reaching the terminal. This query is path-sensitive.
    # Bound search work and leave the affected estimate unknown if needed.
    back_edges = {end: start for start, end in loop_edges}
    budget = max(NESTED_PATH_STATES, 4 * count)
    enclosing_end = -1
    for start in sorted(loops):
        if start <= enclosing_end:
            loops[start], states = nested_path_cost(start, edges, back_edges, weights, loops[start], budget)
            budget -= states
        enclosing_end = max(enclosing_end, limits[start])
    return prefix[count], loops


def exit_dominators(postorder, predecessors, exit_block):
    """Find the ancestors of the exit in the immediate-dominator tree."""
    reverse = list(reversed(postorder))
    rank = {block: index for index, block in enumerate(reverse)}
    entry = reverse[0]
    parents = {entry: entry}
    changed = True
    while changed:
        changed = False
        for block in reverse[1:]:
            incoming = iter(node for node in predecessors[block] if node in parents)
            parent = next(incoming)
            for other in incoming:
                while other != parent:
                    if rank[parent] > rank[other]:
                        parent = parents[parent]
                    else:
                        other = parents[other]
            if parents.get(block) != parent:
                parents[block] = parent
                changed = True
    dominators = {exit_block}
    while exit_block != entry:
        exit_block = parents[exit_block]
        dominators.add(exit_block)
    return dominators


def lexical_successors(op, end, timing_edges, count, stock):
    if op.name == 'LAPC':
        return ()
    if op.branch is None:
        # END splits the lexical stream. Linked calls use the same
        # continuation, with their callee handled outside the block graph.
        return (end,)
    if stock and not 0 <= op.branch <= count:
        # The original gives an out-of-range BR label an empty block.
        return (op.branch, end) if op.predicate else (op.branch,)
    return timing_edges


def conditional_shader_blocks(instructions, entry, *, stock=False):
    """Return the reachable blocks that can be skipped on a path to the exit."""
    count = len(instructions)
    blocks = unstructured_blocks(instructions, entry, parallel=True)
    successors = {}
    predecessors = defaultdict(list)
    postorder = []
    pending = [(entry, False)]
    while pending:
        start, complete = pending.pop()
        if complete:
            postorder.append(start)
            continue
        if start in successors:
            continue
        edges = ()
        if start in blocks:
            end, timing_edges, _ = blocks[start]
            for op in instructions[start:end]:
                if op.issue is None or (not stock and op.branch is not None and not 0 <= op.branch < count):
                    return None
            edges = lexical_successors(instructions[end - 1], end, timing_edges, count, stock)
        successors[start] = edges
        pending.append((start, True))
        for target in edges:
            predecessors[target].append(start)
            pending.append((target, False))

    if count not in successors:
        return []
    mandatory = exit_dominators(postorder, predecessors, count)
    optional = (successors.keys() - mandatory) & blocks.keys()
    return [(start, blocks[start][0], start in successors[start]) for start in sorted(optional)]


def derivative_sites(instructions, blocks):
    return [index for start, end, self_edge in blocks if end - start > 7 or self_edge
            for index in range(start, end) if instructions[index].derivative]


def conditional_derivatives(instructions, entry, *, stock=False):
    blocks = conditional_shader_blocks(instructions, entry, stock=stock)
    return derivative_sites(instructions, blocks) if blocks is not None else None


def shader_flow_counts(instructions, entry, needs_graph, *, stock=False):
    texture_total = sum(op.category == 'texture' for op in instructions)
    if not texture_total:
        derivatives = conditional_derivatives(instructions, entry, stock=stock) if needs_graph else []
        return (derivatives, 0, 0) if derivatives is not None else (None, None, None)
    blocks = conditional_shader_blocks(instructions, entry, stock=stock)
    if blocks is None:
        return None, None, None
    # Each stored SAMPLE contributes one query. Its own predicate does not
    # change the block's classification. Out-of-line callees and dead blocks
    # remain in the stored total and do not add conditional queries.
    conditional = sum(op.category == 'texture' for start, end, _ in blocks for op in instructions[start:end])
    return derivative_sites(instructions, blocks), conditional, texture_total - conditional


def stock_shader_operations(instructions):
    """Use the SDK's lexical flow and modeled costs for PC-control words."""
    lexical = []
    for op in instructions:
        if op.stock_issue is not None:
            lexical.append(replace(op, issue=op.stock_issue))
        elif op.name in ('BR.absolute', 'CALL.absolute'):
            lexical.append(replace(op, branch=None, call=None, issue=1))
        elif op.name in ('PHAS', 'PHAS.indirect'):
            lexical.append(replace(op, branch=None, call=None, issue=0))
        elif op.name == 'LAPC' or op.call is not None:
            # A relative linked call splits blocks and names its compiled
            # target, but the classifier only follows its lexical successor.
            lexical.append(replace(op, issue=1))
        else:
            lexical.append(op)
    return lexical


@dataclass
class StockPathQuery:
    entry: int
    pending: list[tuple[int, int]]
    on_path: set[int]
    best: int = 0


def walk_stock_paths(blocks, calls, entry, goal, budget):
    """Walk a query with separate visited paths for each relative linked call."""
    frames = [StockPathQuery(entry, [(entry, 0)], set())]
    active = {entry}
    finished = {}
    revisited = set()
    while frames:
        query = frames[-1]
        if not query.pending:
            finished[query.entry] = query.best
            active.remove(query.entry)
            frames.pop()
            continue
        block, cost = query.pending.pop()
        if cost < 0:
            query.on_path.remove(block)
            continue
        if not budget:
            return None, revisited, 0
        budget -= 1
        if block == goal and query.on_path and cost > query.best:
            query.best = cost
            continue
        if block in query.on_path:
            revisited.add(block)
            continue

        successors, weight = blocks.get(block, ((), 0))
        if weight is None:
            return None, revisited, budget
        target = calls.get(block)
        if target is not None and target not in finished:
            if target in active:
                return None, revisited, budget
            # Resume this block after the callee's independent path query.
            query.pending.append((block, cost))
            frames.append(StockPathQuery(target, [(target, 0)], set()))
            active.add(target)
            continue

        after = cost + weight + finished.get(target, 0)
        if successors:
            query.on_path.add(block)
            query.pending.append((block, -1))
            query.pending.extend((successor, after) for successor in reversed(successors))
        else:
            query.best = max(query.best, after)
    return finished[entry], revisited, budget


def stock_path_estimates(instructions, entry, parallel):
    """Return the SDK's static primary cost and independent loop alternatives."""
    count = len(instructions)
    if entry == count:
        return dict(estimated_cycles=0.0, loop_count=0, loop_starts=[], loop_costs=[])
    blocks = {}
    calls = {}
    for start, (end, timing_edges, weight) in unstructured_blocks(instructions, entry, parallel).items():
        last = instructions[end - 1]
        successors = lexical_successors(last, end, timing_edges, count, stock=True)
        blocks[start] = (successors, None if any(op.issue is None for op in instructions[start:end]) else weight)
        if last.call is not None:
            calls[start] = last.call
    budget = max(NESTED_PATH_STATES, 4 * count)
    if not calls and all(target > start or target not in blocks
                         for start, (edges, _) in blocks.items() for target in edges):
        # All stored successors follow their predecessors. Compute the
        # longest path without enumerating independent branch combinations.
        forward_costs = {}
        for start in reversed(blocks):
            edges, weight = blocks[start]
            tails = [forward_costs.get(target, 0) for target in edges]
            forward_costs[start] = None if weight is None or None in tails else weight + max(tails, default=0)
        main, revisited = forward_costs[entry], set()
    else:
        main, revisited, budget = walk_stock_paths(blocks, calls, entry, count, budget)
    if main is None:
        return dict(estimated_cycles=None, loop_count=None, loop_starts=None, loop_costs=None)
    headers = sorted(revisited)
    costs = []
    for header in headers:
        cost, _, budget = walk_stock_paths(blocks, calls, header, header, budget)
        costs.append(cost / 4 if cost is not None else None)
    return dict(estimated_cycles=main / 4, loop_count=len(headers), loop_starts=headers, loop_costs=costs)


def stock_shader_analysis(ops, entry, parallel, nondependent, instruction_count):
    lexical = stock_shader_operations(ops)
    sites, conditional, unconditional = shader_flow_counts(lexical, entry, needs_graph=True, stock=True)
    warnings, checked = flow_warnings(sites, lexical, instruction_count)
    return dict(stock_texture_queries=dict(nondependent=nondependent, dependent_conditional=conditional,
                                          dependent_unconditional=unconditional),
                stock_instruction_statistics=instruction_statistics(lexical),
                stock_path_estimates=stock_path_estimates(lexical, entry, parallel),
                stock_performance_warnings=list(reversed(warnings)), stock_warning_kinds_analyzed=checked)


def instruction_statistics(instructions):
    statistics = dict.fromkeys(STAT_FIELDS, 0)
    for op in instructions:
        category = op.category
        if category in ('float', 'integer', 'pack', 'move'):
            statistics[category] += op.repeat
            statistics['alu'] += op.repeat
        elif category == 'texture':
            # ShaderPerf reports one texture site and counts its repeated
            # memory issues separately.
            statistics['texture'] += 1
            statistics['memory'] += op.repeat
        elif category is not None:
            statistics[category] += op.repeat
    return statistics


def primary_analysis(instructions, entry=0, *, parallel=True, allow_terminal_entry=False):
    """Count reachable operations and estimate a single traversal of the local graph."""
    count = len(instructions)
    if not 0 <= entry < count and not (allow_terminal_entry and entry == count):
        raise ValueError('Primary USSE entry lies outside its instruction stream')
    reachable = bytearray(count)
    if entry < count:
        reachable[entry] = 1
    edges = [[] for _ in instructions]
    loop_edges, issues = [], set()
    general_paths = False

    for index in range(entry, count):
        if not reachable[index]:
            continue
        op = instructions[index]
        target = op.branch
        back_edge = target is not None and 0 <= target <= index
        if op.issue is None:
            issues.add(f'Unmodeled {op.name} at instruction {index}')
        if back_edge:
            if op.name == 'PHAS':
                issues.add(f'Back edge at instruction {index} reaches an unmodeled entry')
            else:
                loop_edges.append((target, index))
                general_paths |= target < entry or not reachable[target]
            # A revisit never completes the shader's main path. It can
            # complete only the independent path query for its own header.
            successors = (index + 1,) if op.predicate else ()
        elif target is None:
            successors = () if op.terminal and not op.predicate else (index + 1,)
        else:
            if not index < target < count:
                issues.add(f'Branch at instruction {index} leaves the primary stream')
                target = count
            successors = (target, index + 1) if op.predicate else (target,)
        if (not successors and not back_edge) or (op.terminal and op.predicate):
            successors += (count,)
        edges[index] = successors
        for successor in successors:
            if successor < count:
                reachable[successor] = 1

    general_paths |= needs_general_paths(edges, loop_edges)
    if general_paths:
        reachable, estimated_cycles, loops, loop_costs, issues = general_path_analysis(instructions, entry, parallel)

    statistics = instruction_statistics(op for op, is_reachable in zip(instructions, reachable) if is_reachable)

    if general_paths:
        complete = loop_costs is not None
    else:
        loops = sorted({start for start, _ in loop_edges})
        complete = not issues
        estimated_cycles, loop_costs = None, None
        if complete:
            terminal, alternate = path_costs(instructions, edges, entry, loop_edges, parallel)
            loop_costs = []
            for header in loops:
                cost = alternate[header]
                loop_costs.append(cost / 4 if cost is not None else None)
                if cost is None:
                    issues.add(f'Nested alternate at instruction {header} exceeded the path search limit')
            if terminal >= 0:
                estimated_cycles = terminal / 4
            else:
                issues.add('No terminating forward path from the shader entry')
    needs_graph = not complete or any(op.derivative or op.issue is None for op in instructions)
    derivatives, conditional, unconditional = shader_flow_counts(instructions, entry, needs_graph)
    if derivatives is None and complete:
        issues.add('Texture and derivative classification is unresolved for this control flow')
    return dict(estimated_cycles=estimated_cycles,
                loop_starts=loops, loop_count=len(loops), loop_costs=loop_costs,
                alternate_path_cycles=loop_costs,
                modeled_instructions=statistics['alu'] + statistics['memory'],
                instruction_statistics=statistics, diagnostics=sorted(issues),
                texture_queries=dict(dependent_conditional=conditional, dependent_unconditional=unconditional),
                conditional_derivative_instructions=derivatives,
                cost_scope='one traversal to the shader terminal or back to the selected loop header',
                statistics_scope='reachable primary USSE operations',
                analysis_complete=complete and derivatives is not None
                and (loop_costs is None or all(cost is not None for cost in loop_costs)))


def fragment_inputs(data):
    varying = 0x2c + struct.unpack_from('<i', data, 0x2c)[0]
    if varying == 0x2c:
        return []
    if not 0x94 <= varying <= len(data) - 20:
        raise ShaderDiagnostic('invalid_gxp_varying_header', stage='fragment', stage_jp='フラグメント')
    count, = struct.unpack_from('<H', data, varying + 12)
    field = varying + 16
    first = field + struct.unpack_from('<i', data, field)[0]
    if count and not 0x94 <= first <= len(data) - count * 16:
        raise ShaderDiagnostic('invalid_gxp_varying_table')
    return [dict(attribute=attribute, resource_index=resource, size=size, components=components,
                 texture_query=(attribute & 15) != 15)
            for attribute, resource, size, components in struct.iter_unpack('<4I', data[first:first + 16 * count])]


def gxp_table(data, field, record, name, japanese_name):
    count, = struct.unpack_from('<I', data, field)
    if not count:
        return ()
    if field + 8 > len(data):
        raise ShaderDiagnostic('truncated_gxp_table_header', table=name, table_jp=japanese_name)
    first = field + 4 + struct.unpack_from('<i', data, field + 4)[0]
    if not 0x94 <= first <= len(data) - count * record.size:
        raise ShaderDiagnostic('invalid_gxp_table', table=name, table_jp=japanese_name)
    return record.iter_unpack(data[first:first + count * record.size])


def register(bank, index):
    return dict(bank=bank, index=index)


def iterator_bindings(inputs):
    iterators, samplers = [], []
    offset = 0
    for row in inputs:
        word, size = row['attribute'], row['size']
        selector = (word >> 12) & 15
        sprite = bool(word & 0x40000000)
        if sprite or selector != 15:
            named = {10: 'COLOR0', 11: 'COLOR1', 12: 'FOG', 13: 'POSITION'}
            semantic = 'PSPRITE' if sprite else f'TEXCOORD{selector}' if selector <= 9 else named.get(selector)
            precision = word & 0x30100000
            if precision == 0:
                datatype = 'u8' if selector in (10, 11) else 'f32'
            else:
                datatype = {0x100000: 'f32', 0x10000000: 'c10', 0x20000000: 'f16'}.get(precision)
            extent = ((size >> 4) & 3) + 1
            iterators.append(dict(semantic=semantic, type=datatype, components=((word >> 22) & 3) + 1,
                                  centroid=bool(word & 0x10000), register=register('pa', offset), words=extent))
            offset += extent
        if row['texture_query']:
            extent = ((size >> 6) & 3) + 1
            samplers.append(dict(unit=row['resource_index'], register=register('pa', offset), words=extent,
                                 texcoord=word & 15, point_sprite=bool(word & 0x400)))
            offset += extent
    return iterators, samplers


def vertex_register_inputs(data, info):
    flags = int(info['flags'], 16)
    if not flags & 0x60000:
        return []
    varying = 0x2c + struct.unpack_from('<i', data, 0x2c)[0]
    if not 0x94 <= varying <= len(data) - 32:
        raise ShaderDiagnostic('invalid_gxp_varying_header', stage='vertex', stage_jp='頂点')
    offsets = struct.unpack_from('<2H', data, varying + 28)
    return [dict(semantic=semantic, register=register('pa', offset))
            for bit, semantic, offset in zip((0x20000, 0x40000), ('VERTEX_ID', 'INSTANCE_ID'), offsets) if flags & bit]


def bindings(data, info):
    containers = {index: dict(base=base, words=words) for index, _, base, words in
                  gxp_table(data, 0x90, CONTAINER, 'parameter container', 'パラメーターコンテナー')}
    rows = []
    start = info['parameter_offset']
    for i in range(info['parameter_count']):
        offset = start + i * PARAMETER.size
        offset_name, kind, shape, semantic, semantic_index, array, index = PARAMETER.unpack_from(data, offset)
        name = offset + offset_name
        if not 0x94 <= name < len(data) or (end := data.find(b'\0', name)) == -1:
            raise ShaderDiagnostic('invalid_gxp_parameter_name')
        category, datatype = kind & 15, kind >> 4
        container = shape >> 4
        destination = None
        if category == 0:
            destination = register('pa', index)
        elif category == 1 and container in containers and index < containers[container]['words']:
            destination = register('sa', containers[container]['base'] + index)
        elif category == 2:
            destination = register('texture', index)
        rows.append(dict(name=data[name:end].decode('utf-8', errors='replace'),
                         category=PARAMETER_CATEGORIES[category] if category < len(PARAMETER_CATEGORIES) else category,
                         type=PARAMETER_TYPES[datatype] if datatype < len(PARAMETER_TYPES) else datatype,
                         components=shape & 15, container=container, semantic=semantic,
                         semantic_index=semantic_index, array_size=array, resource_index=index,
                         register=destination))
    literal_base = containers.get(16, containers.get(19))
    literals = [dict(offset=offset, word=f'0x{word:08x}',
                     register=None if literal_base is None else register('sa', literal_base['base'] + offset))
                for offset, word in gxp_table(data, 0x70, LITERAL, 'literal', 'リテラル')]
    base = containers.get(19)
    uniform_bases = [dict(buffer=buffer, byte_offset=offset,
                          register=register('sa', base['base'] + reg) if base is not None else None)
                     for buffer, reg, offset in gxp_table(data, 0x78, UNIFORM_BASE, 'uniform buffer base',
                                                        'ユニフォームバッファーのベース')]
    inputs = fragment_inputs(data) if info['stage'] == 'fragment' else []
    iterators, nondependent = iterator_bindings(inputs)
    dependent = [dict(unit=unit, registers=[None if reg is None else register('sa', reg) for reg in desc])
                 for unit, desc in sorted(info['dependent_samplers'].items())]
    return dict(parameters=rows, containers=containers, literals=literals, uniform_buffer_bases=uniform_bases,
                vertex_register_inputs=vertex_register_inputs(data, info) if info['stage'] == 'vertex' else [],
                vertex_outputs=info.get('vertex_output_words'), fragment_inputs=inputs, iterators=iterators,
                nondependent_sampler_results=nondependent, dependent_sampler_descriptors=dependent)


def memory_ratio_counts(ops):
    alu = memory = 0
    for op in ops:
        if op.category in ('memory', 'texture'):
            memory += op.repeat
        elif op.category in ('alu', 'float', 'integer', 'pack', 'move'):
            alu += op.repeat
        elif op.issue is None and op.name not in (
                'BR.absolute', 'CALL', 'CALL.absolute', 'LAPC', 'PHAS', 'PHAS.indirect'):
            return None
    return alu, memory


def flow_warnings(sites, ops, instruction_count):
    warnings, checked = [], []
    # The warning uses stored instructions, including out-of-line functions
    # and dead blocks. The reachable instruction statistics are independent.
    counts = memory_ratio_counts(ops) if instruction_count > 10 else (0, 0)
    if counts is not None:
        checked.append('memory_operation_ratio')
        alu, memory = counts
        if 4 * memory > alu:
            warnings.append(dict(kind='memory_operation_ratio', memory=memory, alu=alu))
    if sites is not None:
        checked.append('conditional_derivatives')
        if sites:
            warnings.append(dict(kind='conditional_derivatives', instructions=sites))
    return warnings, checked


def vertex_texcoord_warning(coords, *, stock=False):
    offset = 0
    for index in range(10):
        selector = (coords >> (index * 3)) & 7
        if not selector:
            continue
        if offset & 1:
            return dict(kind='vertex_texcoord_alignment', texcoord=index, preceding_words=offset)
        components = TEXCOORD_OUTPUTS.get(selector)
        if components is None and not stock:
            break
        offset += len(components or ())
    return None


def performance_warnings(data, info, flow):
    warnings = []
    scratch, thread = struct.unpack_from('<2I', data, 0x50)
    if scratch:
        warnings.append(dict(kind='register_spill', bytes=scratch * 4))
    if thread:
        warnings.append(dict(kind='dynamic_local_storage', bytes=thread * 4))
    warnings.extend(flow)
    if output := info.get('vertex_output_words'):
        if warning := vertex_texcoord_warning(int(output['texcoord_outputs'], 16)):
            warnings.append(warning)
    return warnings


def add_stock_metadata_warnings(result, storage_words, coords):
    checked = result['stock_warning_kinds_analyzed']
    storage_kinds = ('register_spill', 'dynamic_local_storage')
    checked[:0] = storage_kinds
    warnings = result['stock_performance_warnings']
    # The SDK multiplies in an unsigned 32-bit temporary before displaying KB.
    warnings[:0] = [dict(kind=kind, bytes=(4 * words) & 0xffffffff)
                    for kind, words in zip(storage_kinds, storage_words) if words]
    if coords is not None:
        checked.append('vertex_texcoord_alignment')
        if warning := vertex_texcoord_warning(coords, stock=True):
            warnings.append(warning)


def disassembly(primary, secondary, sources, language, operands=None):
    operands = {} if operands is None else operands
    headings = ('Primary', 'Secondary') if language == 'en' else ('プライマリ', 'セカンダリ')
    lines = []
    for program, code in enumerate((primary, secondary)):
        if not code:
            continue
        lines.append(headings[program] + ' USSE')
        for index, (low, high) in enumerate(INSTRUCTION.iter_unpack(code)):
            op = operation(low, high, index)
            details = []
            target = op.branch if op.branch is not None else op.call
            if target is not None:
                details.append(f'-> {target}')
            if op.predicate:
                details.append(f'predicate={op.predicate}')
            if op.repeat > 1:
                details.append(f'repeat={op.repeat}')
            if op.name == 'PHAS':
                details.append(f'wait={(high >> 8) & 7}')
                if target := phase_target(low, high):
                    details.append(f'phase_target={target:#x}')
            if op.terminal:
                details.append('end')
            fallback = op.name
            if op.name == 'MOV.save_link' and op.link_temp is not None:
                fallback = f'MOV r{op.link_temp}, lnk0'
            elif op.name == 'MOV.restore_link' and op.link_temp is not None:
                fallback = f'MOV lnk0, r{op.link_temp}'
            mnemonic = ' | '.join(operands.get((program, index), (fallback,)))
            line = f'{index:4d}: {high:08x}{low:08x} {mnemonic}'
            if details:
                line += ' ' + ' '.join(details)
            if (program, index) in sources:
                line += ' // ' + sources[program, index]
            lines.append(line)
    return '\n'.join(lines) + '\n' if lines else ''


def instruction_counts(primary, secondary):
    counts = Counter()
    for code in (primary, secondary):
        counts.update(op.name for op in operations(code))
    return dict(counts)


VTST_ALU_OPS = (range(2, 15), range(6, 16), range(10), (0, 1, 2, 3, 4, 5, 7))
VDUAL_SCALAR_SOURCES = (3, 2, 2, 2, 1, 1)
VDUAL_VECTOR_SOURCES = (3, 2, 1, 2, 2, 1, 1, 1)


def reserved_vdual(low, high, family):
    primary_scalar = family == 4 and high & (1 << 22)
    secondary_scalar = high & (1 << 11)
    primary_opcode = (high >> 12) & 7
    secondary_opcode = (low >> 18) & 7
    if primary_scalar and primary_opcode >= len(VDUAL_SCALAR_SOURCES):
        return True
    if secondary_scalar and secondary_opcode >= len(VDUAL_SCALAR_SOURCES):
        return True
    if not secondary_scalar and secondary_opcode == 0:
        return True

    primary = (VDUAL_SCALAR_SOURCES if primary_scalar else VDUAL_VECTOR_SOURCES)[primary_opcode]
    secondary = (VDUAL_SCALAR_SOURCES if secondary_scalar else VDUAL_VECTOR_SOURCES)[secondary_opcode]
    routing = (low >> 16) & 3
    # A one-source primary permits all four routes. The paired operand table
    # restricts the remaining routes by the number of sources on both sides.
    return (primary == 2 and (secondary == 3 or routing == 3)) or (primary == 3 and secondary != 1)


def reserved_special(low, high):
    """Check the ordinary special-form selectors on SGX543."""
    group = (high >> 20) & 3
    operation = (high >> 24) & 7
    extended = high & (1 << 22)
    if group == 0:
        if not extended:
            return (high >> 6) & 7 > 5
        if operation == 2 and high & (1 << 18) and not high & (1 << 23):
            temporaries = (high >> 11) & 3
            dependency = (high >> 8) & 7
            return temporaries == 3 or 3 <= dependency <= 6
        return operation not in (2, 3, 4)
    if group == 1:
        if not extended:
            return operation >= 6
        operation = (high >> 6) & 7
        source = (high >> 2) & 15
        return operation >= 5 or (operation != 4 and 9 <= source <= 14)
    if group == 2:
        if operation == 3:
            data_format = (high >> 14) & 3
            return data_format == 3 or (data_format == 1 and (high >> 12) & 3 == 3)
        return operation == 5 and (low >> 4) & 15 >= 8
    return operation not in (0, 1, 3)


def reserved_usse(low, high):
    family = high >> 27
    if family in (4, 5):
        return reserved_vdual(low, high, family)
    if family == 6:
        return (high >> 21) & 3 == 3 or (high >> 7) & 3 == 3
    if family == 7:
        return (high >> 14) & 3 == 3 or (high >> 8) & 7 >= 6
    if family == 8:
        # SGX543 vector pack cannot convert format 7 to or from formats 0–4.
        formats = (high >> 6) & 7, (high >> 9) & 7
        return max(formats) == 7 and min(formats) < 5
    if family == 11:
        # The second opcode in this vector bitwise family is reserved.
        return bool(high & 8)
    if family in (16, 18):
        reserved_factors = (7,) if family == 16 else (4, 5)
        return (high >> 6) & 7 in reserved_factors or (high >> 3) & 7 in reserved_factors
    if family == 21:
        return (high >> 6) & 3 == 3
    if family == 22:
        # SGX543 lacks the capability required by form 1. Forms 2 and 3
        # use three entries of the two-bit source selector.
        form = (high >> 20) & 3
        return form == 1 or (form >= 2 and (high >> 8) & 3 == 3)
    if family == 23:
        # The fixed SGX543 profile always uses the ordinary selector table.
        return (high >> 8) & 3 == 3
    if family in (29, 30):
        # Load/store address mode 3 is reserved at every width.
        return (high >> 10) & 3 == 3
    if family == 28:
        dimensions = (high >> 10) & 3
        coordinate_format = (high >> 3) & 3
        result_conversion = (high >> 14) & 3
        return dimensions == 3 or coordinate_format == 3 or result_conversion == 1
    if family in (9, 15):
        # SGX543 uses the same accepted ALU selectors for both precision
        # encodings and for both TEST destination forms.
        alu_unit = (low >> 18) & 3
        alu_opcode = (low >> 14) & 15
        sign_test = (high >> 10) & 3
        zero_test = (high >> 8) & 3
        mask_type = (high >> 4) & 3
        return (alu_opcode not in VTST_ALU_OPS[alu_unit] or sign_test == 3 or zero_test == 3
                or (family == 15 and mask_type == 3))
    if family == 26:
        # SGX543 permits the two I32MAD2 result formats 0 and 1.
        return (high >> 20) & 3 > 1
    if family == 31:
        return reserved_special(low, high)
    return family == 27


def validate_usse_streams(primary, secondary):
    if any(reserved_usse(low, high) for code in (primary, secondary)
           for low, high in INSTRUCTION.iter_unpack(code)):
        raise ShaderDiagnostic('invalid_usse')


def linked_primary_analysis(ops, entry, parallel, temporary_registers, *, allow_terminal_entry=False):
    ops, linked_loops = resolve_linked_calls(ops, entry, parallel, temporary_registers)
    result = primary_analysis(ops, entry, parallel=parallel, allow_terminal_entry=allow_terminal_entry)
    if linked_loops:
        costs = result['loop_costs'] or [None] * result['loop_count']
        for start, cost in zip(result['loop_starts'], costs):
            if cost is not None or start not in linked_loops:
                linked_loops[start] = cost
        starts = sorted(linked_loops)
        costs = [linked_loops[start] for start in starts]
        result.update(loop_starts=starts, loop_count=len(starts), loop_costs=costs, alternate_path_cycles=costs)
        for start, cost in zip(starts, costs):
            if cost is None:
                result['analysis_complete'] = False
                result['diagnostics'].append(f'Linked alternate at instruction {start} is unresolved')
    return result


class NativeShaderModel:
    def __init__(self, standalone=False):
        self.standalone = standalone

    def gxp(self, gxp, primary, secondary, info):
        try:
            return self._gxp(gxp, primary, secondary, info)
        except MemoryError as error:
            if self.standalone:
                raise ShaderDiagnostic('fatal_internal_error') from error
            raise

    def _gxp(self, gxp, primary, secondary, info):
        validate_gxp_version(gxp)
        validate_usse_streams(primary, secondary)
        temporary = info['temporary_registers']
        blend, = struct.unpack_from('<H', gxp, 0x38)
        entry = 0
        if self.standalone:
            samples = 4 if int(info['flags'], 16) & 0x200 else 2 if int(info['flags'], 16) & 0x100 else 1
            temporary = max((temporary + 1) & ~1, samples * ((blend + 1) & ~1))
            relative, = struct.unpack_from('<i', gxp, 0x4c)
            if relative:
                address = 0x4c + relative
                if not 0x94 <= address <= len(gxp) - 4:
                    raise ShaderDiagnostic('invalid_gxp_entry_field')
                entry, = struct.unpack_from('<I', gxp, address)
            prepared = primary
        else:
            temporary += blend
            prepared = prepare_for_timing(primary)
        ops = operations(prepared, prepared=not self.standalone)
        parallel = info['parallel_mode']
        if self.standalone:
            # The stock builder requires a block at word zero in a nonempty
            # stage. A declared interior entry alone does not create it.
            if entry and ops and not any(op.branch == 0 or op.call == 0 for op in ops):
                raise ShaderDiagnostic('fatal_internal_error')
            # An entry after the stored code is an empty block in the stock
            # graph once the stored program has a valid first block.
            entry = min(entry, len(ops))
            result = linked_primary_analysis(ops, entry, parallel, info['temporary_registers'],
                                             allow_terminal_entry=True)
        else:
            result = primary_analysis(ops, entry, parallel=parallel)
        inputs = fragment_inputs(gxp) if info['stage'] == 'fragment' else ()
        nondependent = sum(row['texture_query'] for row in inputs)
        result['texture_queries']['nondependent'] = nondependent
        instruction_count = info['code']['primary']['instructions']
        result.update(stock_shader_analysis(ops, entry, parallel, nondependent, instruction_count))
        coords = None
        if info['stage'] == 'vertex':
            relative, = struct.unpack_from('<i', gxp, 0x2c)
            offset = 0x40 + relative
            if 0 <= offset <= len(gxp) - 4:
                coords, = struct.unpack_from('<I', gxp, offset)
        add_stock_metadata_warnings(result, struct.unpack_from('<2I', gxp, 0x50), coords)
        flow, checked = flow_warnings(result['conditional_derivative_instructions'], ops, instruction_count)
        result['performance_warnings'] = performance_warnings(gxp, info, flow)
        result['warning_kinds_analyzed'] = ['register_spill', 'dynamic_local_storage', *checked]
        if info['stage'] == 'vertex' and 'vertex_output_words' in info:
            result['warning_kinds_analyzed'].append('vertex_texcoord_alignment')
        return dict(primary_registers=info['primary_registers'], secondary_registers=info['secondary_registers'],
                    temporary_registers=temporary, parallel_mode=info['parallel_mode'],
                    stored_instruction_families=instruction_counts(primary, secondary), **result)

    def captured(self, metadata, primary, secondary, entry, gpu_pc, fragment):
        origin = gpu_pc - 4 * entry
        if (len(metadata) != 32 or entry < 0 or entry & 1 or gpu_pc % INSTRUCTION.size
                or not 0 <= origin <= gpu_pc < 0x800000 or origin + len(primary) > 0x800000):
            raise ShaderDiagnostic('invalid_captured_shader_metadata')
        if len(primary) % INSTRUCTION.size or len(secondary) % INSTRUCTION.size:
            raise ValueError('Invalid USSE instruction stream length')
        parallel = not bool(metadata[28])
        temporary = metadata[6] + metadata[24]
        prepared = prepare_for_timing(primary, entry)
        # Razor masks setup words before submitting either stream to slot 7.
        validate_usse_streams(prepared, prepare_for_timing(secondary))
        decoded = captured_operations(primary, prepared, origin // INSTRUCTION.size)
        result = linked_primary_analysis(decoded, entry // 2, parallel, temporary)
        # SGX register and stage metadata do not contain the fragment varying
        # descriptors. A missing descriptor table cannot establish zero queries.
        result['texture_queries']['nondependent'] = None if fragment else 0
        # Slot 7 synthesizes its header without GXP varying descriptors.
        result.update(stock_shader_analysis(operations(prepared, prepared=True), entry // 2, parallel, 0, len(decoded)))
        # Slot 7 copies the storage words and initializes vertex outputs to zero.
        add_stock_metadata_warnings(result, metadata[14:16], None if fragment else 0)
        result['performance_warnings'], result['warning_kinds_analyzed'] = flow_warnings(
            result['conditional_derivative_instructions'], decoded, len(decoded))
        return dict(primary_registers=metadata[22], secondary_registers=metadata[23],
                    temporary_registers=temporary, parallel_mode=parallel,
                    entry_page_offset=gpu_pc, stored_instruction_families=instruction_counts(primary, secondary),
                    **result)
