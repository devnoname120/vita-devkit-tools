"""English PSP2 DebugServer exception descriptions for saved core dumps."""

STOP_MESSAGES = {
    0x00000: ('Unknown exception', 'Thread stopped with no reason at {pc} in {module}.'),
    0x10002: ('Thread suspended exception',
              "Thread stopped with 'STOP_REASON_SUSPEND_THREAD'\n"
              'This should never happen - please report to support.'),
    0x10003: ('Application is suspended', 'Application is suspended'),
    0x10004: ('Process not responding', 'The application manager detected a process hang.'),
    0x10005: ('Abnormal exit', 'abort() has been called.'),
    0x10006: ('Stack overflow.', 'Stack overflow triggered at {pc} in {module}.'),
    0x10007: ('Illegal syscall context.', 'Unhandled exception at {pc}. A syscall was made from an illegal context.'),
    0x10008: ('Illegal syscall usage.',
              'Unhandled exception at {pc}.\n\n'
              'The syscall was supplied with an invalid parameter, or called at an inappropriate time.'),
    0x10009: ('Illegal syscall ID.', 'Unhandled exception at {pc}.\n\nThe syscall was made with an illegal ID.'),
    0x20001: ('Hardware watchpoint', 'Hardware watchpoint encountered at {pc} in {module}.'),
    0x20002: ('Software watchpoint', 'Software watchpoint encountered at {pc} in {module}.'),
    0x20003: ('Hardware breakpoint', 'Hardware breakpoint encountered at {pc} in {module}.'),
    0x20004: ('Software breakpoint', 'Software breakpoint encountered at {pc} in {module}.'),
    0x20005: ('PRX startup failure', 'An error occurred during PRX startup.'),
    0x20007: ('DTrace breakpoint', 'DTrace breakpoint encountered at {pc} in {module}.'),
    0x30002: ('Undefined exception', 'Illegal instruction encountered at {pc} in {module}.'),
    0x30003: ('Prefetch abort exception', 'Unable to fetch instruction from {pc} in {module}.'),
    0x30004: ('Data abort exception.', 'Illegal data access encountered at {pc} in {module}.'),
    0x40001: ('VFP exception', 'VFP exception encountered at {pc} in {module}.'),
    0x40002: ('NEON exception', 'NEON exception encountered at {pc} in {module}.'),
    0x70000: ('GPU crash.', 'A GPU crash has been triggered at {pc} in {module}.\n\n'
              'Further details of the crash reason may be found in the console output.'),
}


def select_exception_thread(threads):
    if not threads:
        return None
    # Target Manager uses saved record order and skips ordinary process,
    # thread and application suspends while looking for an exception.
    return next((thread for thread in threads
                 if thread['stop_reason'] not in (0, 0x10001, 0x10002, 0x10003)), threads[0])


def stable_stop_title(code):
    """Return an SDK English title that can be determined from the code alone."""
    if 0x80000 <= code <= 0x800ff:
        return 'Unrecoverable exception'
    if code in STOP_MESSAGES and code not in (0, 0x30003):
        return STOP_MESSAGES[code][0]
    return None


def describe_stop(reason, pc, module, instruction=None, thumb=None):
    """Return the SDK code, display title and description for a saved stop.

    Instruction bytes and ISA mode are optional. The debugger checks four
    bytes at the fault PC to distinguish a software breakpoint from a
    prefetch abort and to identify system-reserved breakpoint immediates.
    """
    code = 0x70000 if reason == 0x50001 else reason
    immediate = None
    if code in (0x20004, 0x30003) and instruction is not None and len(instruction) == 4:
        word = int.from_bytes(instruction, 'little')
        if thumb is True and word & 0xff00 == 0xbe00:
            immediate = word & 0xff
        elif thumb is False and word & 0x0ff000f0 == 0x01200070:
            immediate = ((word >> 4) & 0xfff0) | (word & 0xf)
    display_code = 0x20004 if code == 0x30003 and immediate is not None else code
    if display_code in STOP_MESSAGES:
        title, template = STOP_MESSAGES[display_code]
    elif 0x80000 <= code <= 0x800ff:
        title = 'Unrecoverable exception'
        template = 'Unrecoverable error at {pc} in {module}: reason code {reason}.'
    else:
        title = 'Unknown exception'
        template = 'Unknown exception at {pc} in {module}: reason code {reason}.'
    signed = code if code < 0x80000000 else code - 0x100000000
    address = f'0x{pc:08X}' if pc is not None else '<unknown address>'
    description = template.format(pc=address, module=module, reason=f'{code:#010x} ({signed})')
    if immediate is not None and 0x80 <= immediate <= (0xff if thumb else 0xfff):
        architecture = 'Thumb2 (0x80-0xff)' if thumb else 'ARM (0x080-0xfff)'
        description += (f'\nThe breakpoint immediate value (0x{immediate:2x}) is within '
                        f'the system reserved range for {architecture}.')
    return dict(code=code, title=title, description=description)
