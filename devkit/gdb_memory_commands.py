"""Source in GDB to use symbol expressions with Vita memory commands."""

import re
import shlex

import gdb


LENGTH = re.compile(r'l(?:0x[0-9a-f]+|[0-9a-f]+h|\+?[0-9]+)', re.I)
HEX_SUFFIX = re.compile(r'([0-9a-f]+)h', re.I)


def address(expression):
    literal = HEX_SUFFIX.fullmatch(expression)
    if literal:
        return hex(int(literal[1], 16))
    value = gdb.parse_and_eval(expression)
    if value.type.strip_typedefs().code == gdb.TYPE_CODE_FUNC:
        value = value.address
    return hex(int(value))


class VitaMemoryCommand(gdb.Command):
    def __init__(self, action):
        self.action = action
        super().__init__(f'vita-{action}-mem', gdb.COMMAND_DATA)

    def invoke(self, argument, from_tty):
        fields = gdb.string_to_argv(argument)
        optional = []
        if self.action == 'save' and fields[:1] == ['--replace']:
            optional = [fields.pop(0)]
        if len(fields) not in (2, 3):
            raise gdb.GdbError(f'Expected vita-{self.action}-mem FILE BEGIN [END|lSIZE]')
        fields[1] = address(fields[1])
        if len(fields) == 3 and not LENGTH.fullmatch(fields[2]):
            fields[2] = address(fields[2])
        gdb.execute(f'monitor {self.action}-mem ' + shlex.join(optional + fields), from_tty)


VitaMemoryCommand('load')
VitaMemoryCommand('save')


class VitaSearchMemory(gdb.Command):
    def __init__(self):
        super().__init__('vita-search-memory', gdb.COMMAND_DATA)

    def invoke(self, argument, from_tty):
        fields = gdb.string_to_argv(argument)
        first = 0
        while first < len(fields):
            option = fields[first]
            if option in ('-t', '/t'):
                first += 1
            elif option.startswith(('-s', '/s', '-u', '/u')):
                first += 2 if len(option) == 2 else 1
            else:
                break
        if len(fields) - first < 3:
            raise gdb.GdbError('Expected vita-search-memory [-s N] [-t] [-u b|w|d|q] BEGIN END|lSIZE PATTERN...')
        fields[first] = address(fields[first])
        if not LENGTH.fullmatch(fields[first + 1]):
            fields[first + 1] = address(fields[first + 1])
        gdb.execute('monitor search-memory ' + shlex.join(fields), from_tty)


VitaSearchMemory()


class VitaNopCommand(gdb.Command):
    def __init__(self):
        super().__init__('vita-nop-instructions', gdb.COMMAND_DATA)

    def invoke(self, argument, from_tty):
        fields = gdb.string_to_argv(argument)
        mode = fields.pop() if fields and fields[-1] in ('arm', 'thumb') else None
        if len(fields) > 2:
            raise gdb.GdbError('Expected vita-nop-instructions [ADDRESS [COUNT]] [arm|thumb]')
        expression = fields[0] if fields else '$pc'
        literal = HEX_SUFFIX.fullmatch(expression)
        function = False
        if literal:
            address = int(literal[1], 16)
        else:
            value = gdb.parse_and_eval(expression)
            kind = value.type.strip_typedefs()
            if kind.code == gdb.TYPE_CODE_FUNC:
                value = value.address
                function = True
            elif kind.code == gdb.TYPE_CODE_PTR:
                function = kind.target().strip_typedefs().code == gdb.TYPE_CODE_FUNC
            address = int(value)
        if mode is None:
            if address & 1:
                mode = 'thumb'
            elif address == int(gdb.parse_and_eval('$pc')) & ~1:
                mode = 'thumb' if int(gdb.parse_and_eval('$cpsr')) & 0x20 else 'arm'
            elif function:
                mode = 'arm'
        args = [hex(address), *fields[1:]]
        if mode:
            args.append(mode)
        gdb.execute('monitor nop-instructions ' + shlex.join(args), from_tty)


VitaNopCommand()
