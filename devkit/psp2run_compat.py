"""Translate the supported psp2run compatibility options to launch_console argv."""

import argparse
import re
import sys


NATIVE_PREFIX = ('--socket', '--control', '--registry', '--host0', '--input-socket')
VALUE_OPTIONS = dict(t='target', e='exit_on_text', i='input', f='fsroot',
                     y='timeout', z='last_event_timeout')
SWITCHES = {'c': ('keys', True), 'w': ('wait', True), 'p': ('console', 'stdonly'),
            'k': ('force_connect', True), 'd': ('disconnect', 'conditional'),
            'da': ('disconnect', 'always'), 'nd': ('disconnect', 'never'),
            'nr': ('reboot', False), '?': ('help', True), 'h': ('help', True), 'help': ('help', True)}


def timeout_value(text, switch):
    if re.fullmatch(r'[+]?[0-9]+', text.strip()):
        digits = text.strip().removeprefix('+').lstrip('0') or '0'
        if len(digits) <= 10 and 0 < int(digits) <= 0x7fffffff:
            return digits
    raise ValueError(f'{switch} requires positive signed 32-bit seconds')


def reboot_value(text):
    if not text:
        return
    if re.fullmatch(r'[+]?[0-9]+', text.strip()):
        digits = text.strip().removeprefix('+').lstrip('0') or '0'
        if len(digits) <= 10 and int(digits) <= 0xffffffff:
            return
    if re.fullmatch(r'[+]?(?:0[xX])?[a-fA-F0-9]+', text):
        digits = text.lower().removeprefix('+').removeprefix('0x').lstrip('0')
        if len(digits) <= 8:
            return
    raise ValueError('/r needs a decimal or hexadecimal unsigned 32-bit suffix')


def parse_options(arguments):
    options = {'exit_on_text': []}
    index = 0
    while index < len(arguments):
        option = arguments[index]
        if option == '--':
            index += 1
            break
        if not option.startswith(('-', '/')) or (option.startswith('/')
                and '/' in option[2:] and not option.startswith(('/f/', '/i/'))):
            break
        if option.lower() in ('/elf', '-elf', '--elf'):
            raise ValueError('The full /elf syntax is separate. Pass the compatibility executable operand')
        index += 1
        key = option[1:]
        if key in SWITCHES:
            name, value = SWITCHES[key]
            options[name] = value
        elif key[:1] in VALUE_OPTIONS:
            flag, value = key[0], key[1:]
            if not value:
                if index == len(arguments):
                    raise ValueError(f'{option} requires a value')
                value = arguments[index]
                index += 1
            name = VALUE_OPTIONS[flag]
            if flag in ('y', 'z'):
                value = timeout_value(value, option[:2])
            if name == 'exit_on_text':
                options[name].append(value)
            else:
                options[name] = value
        elif key.startswith('r'):
            reboot_value(key[1:])
            options['reboot'] = True
        elif key.startswith('a'):
            raise ValueError('Stock /a never matches console output. Use /e TEXT')
        elif key != 'q':
            raise ValueError(f'Unsupported compatibility option {option!r}. Put -- before an ambiguous executable')
    if 'input' in options and not options.get('keys'):
        raise ValueError('/i requires /c in compatibility mode')
    return options, arguments[index:]


def linux_arguments(scope, options, executable, *, interactive):
    if options.get('help'):
        return ['--sdk-help']
    if not executable:
        raise ValueError('Specify the compatibility executable followed by its arguments')
    disconnect = options.get('disconnect', 'never')
    waiting = any(key in options for key in ('wait', 'keys', 'console', 'timeout', 'last_event_timeout'))
    if 'input' in options and interactive:
        raise ValueError('Compatibility /c with /i needs redirected stdin. The Linux runner selects one input source')
    if scope.socket is not None:
        if scope.registry is not None or scope.host0 is not None:
            raise ValueError('--registry and --host0 select a scoped registered launch. Use /f to change the borrowed root')
        if 'target' in options or options.get('reboot') or options.get('force_connect'):
            raise ValueError('/t, active /r and /k require a scoped registered launch')
        arguments = [scope.socket]
    else:
        if disconnect == 'never':
            raise ValueError('Never-disconnect mode requires an existing --socket. Use /d for a scoped registered launch')
        if not waiting:
            raise ValueError('A scoped registered launch requires /w, /p, /c, or a timeout. Use --socket for no-wait')
        arguments = ['--target=' + options.get('target', ''), '--legacy-target']
        for name in ('registry', 'host0'):
            if (value := getattr(scope, name)) is not None:
                arguments.append('--' + name + '=' + value)
    arguments.extend(('--no-progress', '--host-path'))
    if disconnect == 'always':
        arguments.append('--disconnect-after')
    if not waiting:
        arguments.append('--spawn')
    if options.get('reboot'):
        arguments.append('--reboot')
    if options.get('force_connect'):
        arguments.append('--force-connect')
    if scope.input_socket is not None:
        arguments.extend(('--input-socket', scope.input_socket))
    if options.get('keys') and interactive:
        arguments.append('--keys')
    for name in ('fsroot', 'console', 'input', 'timeout', 'last_event_timeout'):
        if name in options:
            arguments.append('--' + name.replace('_', '-') + '=' + options[name])
    arguments.extend('--exit-on-text=' + text for text in options['exit_on_text'])
    return [*arguments, '--', *executable]


def compatibility_arguments(arguments, program):
    parser = argparse.ArgumentParser(prog=program + ' --psp2run-compat',
                                     usage='%(prog)s [connection options] [SDK options] [--] SELF [ARGS ...]',
                                     epilog='See launch_console.py --sdk-help compatibility for switch mappings. '
                                            'Put -- before an ambiguous local executable path.')
    parser.add_argument('--socket', '--control', dest='socket', help='existing debug host control socket')
    parser.add_argument('--registry', help='target registry for a scoped /d or /da launch')
    parser.add_argument('--host0', help='file-serving root for a scoped /d or /da launch')
    parser.add_argument('--input-socket', help='alternate TTYP0 input socket')
    if arguments[:1] == ['--help']:
        parser.parse_args(['--help'])
    index = 0
    while index < len(arguments):
        name, equals, _ = arguments[index].partition('=')
        if name not in NATIVE_PREFIX:
            break
        index += 1 if equals else 2
    scope = parser.parse_args(arguments[:index])
    if index == len(arguments):
        return ['--sdk-help']
    try:
        options, executable = parse_options(arguments[index:])
        return linux_arguments(scope, options, executable, interactive=sys.stdin.isatty())
    except ValueError as error:
        parser.error(str(error))
