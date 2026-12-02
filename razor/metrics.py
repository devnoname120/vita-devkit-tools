"""SGX signal reconstruction and Razor metric expressions.

The catalog contains hardware facts extracted with IDA, not Sony binaries or
documentation. Counted multi-bit signals are reconstructed as weighted bit
counts, matching the reference GPU analyzer:101C6D70/101C7540. Sampled signals are masked
values from the eight SGX selector windows, matching 101CE4A0/101C7540.
"""
import ast
import json
from pathlib import Path


CATALOG = json.loads(Path(__file__).with_name('gpu_catalog.json').read_text())
GROUPS = CATALOG['groups']
LIVE_GROUPS = CATALOG['live_groups']
UINT64_MASK = (1 << 64) - 1

# Both the SDK's range (101C6D70) and series (101C7540) evaluators use
# unsigned 64-bit values, saturating subtraction and a zero quotient at /0.
OPS = {ast.Add: lambda a, b: (a + b) & UINT64_MASK,
       ast.Sub: lambda a, b: max(0, a - b),
       ast.Mult: lambda a, b: (a * b) & UINT64_MASK,
       ast.Div: lambda a, b: a // b if b else 0,
       ast.Gt: lambda a, b: int(a > b)}


class Expression:
    """Compile a Razor expression over unsigned counter values."""

    def __init__(self, source):
        self.dependencies = set()
        self.instructions = []

        def visit(node):
            if isinstance(node, ast.Name):
                self.dependencies.add(node.id)
                self.instructions.append(('name', node.id))
            elif isinstance(node, ast.Constant) and type(node.value) is int:
                if not 0 <= node.value <= UINT64_MASK:
                    raise ValueError('Metric constant outside the unsigned 64-bit range')
                self.instructions.append(('constant', node.value))
            elif isinstance(node, ast.BinOp) and type(node.op) in OPS:
                visit(node.left)
                visit(node.right)
                self.instructions.append(('binary', OPS[type(node.op)]))
            elif isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in OPS:
                visit(node.left)
                visit(node.comparators[0])
                self.instructions.append(('binary', OPS[type(node.ops[0])]))
            else:
                raise ValueError(f'Unsupported metric expression node: {type(node).__name__}')
        visit(ast.parse(source, mode='eval').body)

    def __call__(self, values):
        stack = []
        for kind, operand in self.instructions:
            if kind == 'name':
                stack.append(values[operand])
            elif kind == 'constant':
                stack.append(operand)
            else:
                right, left = stack.pop(), stack.pop()
                stack.append(operand(left, right))
        return stack[0]


def compile_metrics():
    definitions, invalid = [], []
    for ordinal, item in enumerate(CATALOG['metrics']):
        try:
            expression = Expression(item['expression'])
        except (SyntaxError, ValueError) as error:
            invalid.append(dict(ordinal=ordinal, id=item['id'], expression=item['expression'],
                                reason=str(error)))
        else:
            definitions.append((ordinal, item, expression))
    return definitions, invalid


DEFINITIONS, INVALID_EXPRESSIONS = compile_metrics()


class MetricDecoder:
    """Resolve all available signals/expressions for a captured selector layout."""

    def __init__(self, config, layout, metric_ids=None, signal_ids=()):
        self.config = config
        self.metric_ids = metric_ids
        self.signal_ids = frozenset(signal_ids)
        selectors = config.get('hw_selectors')
        if selectors is None:
            selectors = [dict(groups=config['hw_groups'], bits=config['hw_bits'])] * 4
        if len(selectors) != 4:
            raise ValueError('SGX selectors require four GPU cores')
        self.counted, self.sampled, self.plans = [], [], {}
        positions = {(core, bank * 32 + bit): index
                     for index, (core, bank, bit) in enumerate(layout)}
        for core, selector in enumerate(selectors):
            groups, starts = selector['groups'], selector['bits']
            if len(groups) != 8 or len(starts) != 8:
                raise ValueError('SGX requires eight group and bit-window selectors per core')
            if any(not 0 <= g <= 255 for g in groups) or any(not 0 <= b <= 31 for b in starts):
                raise ValueError('Invalid SGX hardware selector')
            # The SDK selector map (101CC330) lets the last window own a
            # repeated bit. For counted data consider only recorded columns.
            sampled_positions, counted_positions = {}, {}
            for slot, (group, start) in enumerate(zip(groups, starts)):
                for offset in range(min(8, 32 - start)):
                    key = group, start + offset
                    position = slot * 8 + offset
                    sampled_positions[key] = position
                    if (core, position) in positions:
                        counted_positions[key] = positions[core, position]
            counted, sampled = [], []
            for group, shift, mask, name in CATALOG['signals']:
                fields = [(group, bit) for bit in range(32) if mask & (1 << bit)]
                if fields and all(field in sampled_positions for field in fields):
                    sampled.append((name, [(sampled_positions[field], field[1] - shift) for field in fields]))
                if fields and all(field in counted_positions for field in fields):
                    counted.append((name, [(counted_positions[field], field[1] - shift) for field in fields]))
            self.counted.append(counted)
            self.sampled.append(sampled)
            for is_sampled, signals in ((False, counted), (True, sampled)):
                known = {name for name, _ in signals} | {'CONST_CORE_FREQUENCY', 'CONST_RANGE_CYCLES'}
                pending = [(ordinal, item, expression) for ordinal, item, expression in DEFINITIONS
                           if bool(item.get('sampled')) == is_sampled and (not item.get('core0') or core == 0)]
                plan = []
                while pending:
                    remaining = []
                    for ordinal, item, expression in pending:
                        required = expression.dependencies | ({item['validity']} if item.get('validity') else set())
                        if required <= known:
                            plan.append((ordinal, item, expression))
                            known.add(item['id'])
                        else:
                            remaining.append((ordinal, item, expression))
                    if len(remaining) == len(pending):
                        break
                    pending = remaining
                if metric_ids is not None:
                    required = set(metric_ids) | self.signal_ids
                    projected = []
                    for entry in reversed(plan):
                        _, item, expression = entry
                        if item['id'] in required:
                            projected.append(entry)
                            required.update(expression.dependencies)
                            if item.get('validity'):
                                required.add(item['validity'])
                    plan = list(reversed(projected))
                    signals[:] = [(name, fields) for name, fields in signals if name in required]
                self.plans[core, is_sampled] = plan

    def decode(self, packet, gpu_hz):
        """Return each core's raw named signals and valid derived metric values.

        Missing inputs remain unavailable. A zero denominator yields zero
        when the inputs are present, matching the SDK's arithmetic.
        """
        sampled = packet['kind'] == 'gpu_sampled'
        timebase_hz = self.config.get('pa_hz', round(self.config['pa_mhz'] * 1_000_000))
        period = self.config['period']
        if sampled:
            period = self.config.get('sampled_period', period)
        constants = dict(CONST_CORE_FREQUENCY=gpu_hz,
                         CONST_RANGE_CYCLES=(gpu_hz * period + timebase_hz // 2) // timebase_hz)
        result = []
        for core in range(4):
            values = dict(constants)
            if sampled:
                bits = packet['words'][2 * core] | packet['words'][2 * core + 1] << 32
                for name, fields in self.sampled[core]:
                    values[name] = sum(((bits >> position) & 1) << weight for position, weight in fields)
            else:
                raw = packet['values']
                for name, fields in self.counted[core]:
                    values[name] = sum(raw[index] << weight for index, weight in fields)
            signals = {}
            if self.metric_ids is None:
                signals = {name: value for name, value in values.items() if not name.startswith('CONST_')}
            elif self.signal_ids:
                signals = {name: values[name] for name in self.signal_ids if name in values}
            metrics, unavailable = {}, []
            for ordinal, item, expression in self.plans[core, sampled]:
                try:
                    value = expression(values)
                    # Preserve every available equation by catalog ordinal.
                    # Named dependencies bind to the first available definition,
                    # matching native first-name lookup for alternate signals.
                    values.setdefault(item['id'], value)
                    if item.get('validity') and not values[item['validity']]:
                        continue
                except KeyError:
                    unavailable.append(ordinal)
                    continue
                if self.metric_ids is None or item['id'] in self.metric_ids:
                    metrics[ordinal] = value
            result.append(dict(core=core, signals=signals, metrics=metrics, unavailable=unavailable))
        return result


def group_config(group, trace=False):
    table = GROUPS if trace else LIVE_GROUPS
    if not 0 <= group < len(table):
        raise ValueError(f'Invalid {"trace" if trace else "live"} GPU group {group}')
    return dict(table[group])
