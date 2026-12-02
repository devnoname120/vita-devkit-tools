"""Presentation options shared by the Occam commands."""
import argparse
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
from contextvars import ContextVar
from functools import partial
import os
from pathlib import Path
import subprocess
import sys
from time import monotonic

try:
    import termios
    import tty
except ImportError:
    termios = None
    tty = None

try:
    import msvcrt
except ImportError:
    msvcrt = None


current_presentation = ContextVar('occam_presentation', default=None)


def width(value):
    value = int(value)
    if not 20 <= value <= 1000:
        raise argparse.ArgumentTypeError('expected a console width from 20 to 1000')
    return value


def presentation_arguments(parser):
    parser.add_argument('--version', action='store_true', help='print the project revision and exit')
    parser.add_argument('--console-width', type=width, metavar='COLUMNS', help='set the width of help text')
    parser.add_argument('--no-interactive', action='store_true', help='run without interactive prompts (default)')
    parser.add_argument('--pause', action='store_true', help='wait for a key before exiting a terminal session')
    parser.add_argument('-q', '--quiet', action='store_true', help='suppress progress and unsolicited reports')
    parser.add_argument('-v', '--verbose', action='count', default=0, help='show diagnostics; repeat for details')
    parser.add_argument('--debug', action='store_true', help='show execution diagnostics regardless of verbosity')
    parser.add_argument('--param-debug', action='store_true', help='print command-line arguments from this switch onward')
    parser.add_argument('--timing', action='store_true', help='report elapsed time for load and export phases')
    logging = parser.add_mutually_exclusive_group()
    logging.add_argument('--log', type=Path, help='save a transcript to a new file')
    logging.add_argument('--no-log', action='store_true', help='run without a transcript (default)')


def parse_presentation(argv):
    # Options after a remainder argument belong to the launched title.
    reserved = next((i for i, arg in enumerate(argv) if arg in ('--', '--args') or arg.startswith('--args=')),
                    len(argv))
    parser = argparse.ArgumentParser(prog='occam.py', add_help=False, allow_abbrev=False)
    presentation_arguments(parser)
    options, arguments = parser.parse_known_args(argv[:reserved])
    return options, arguments + argv[reserved:]


def command_parser(options, **kwargs):
    if options and options.console_width:
        kwargs['formatter_class'] = partial(argparse.HelpFormatter, width=options.console_width)
    parser = argparse.ArgumentParser(**kwargs)
    presentation_arguments(parser)
    return parser


def show_version():
    try:
        result = subprocess.run(['git', 'describe', '--always', '--dirty'],
                                cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True)
        revision = result.stdout.strip() if result.returncode == 0 else ''
    except FileNotFoundError:
        revision = ''
    print(f'vita-devkit-tools occam {revision or "source revision unavailable"}')


class Transcript:
    def __init__(self, primary, log):
        self.primary = primary
        self.log = log

    def write(self, text):
        self.log.write(text)
        return self.primary.write(text)

    def flush(self):
        self.log.flush()
        self.primary.flush()

    def __getattr__(self, name):
        return getattr(self.primary, name)


def pause_before_exit():
    if not sys.stdin.isatty():
        return
    if termios is not None and tty is not None:
        fd = sys.stdin.fileno()
        saved = termios.tcgetattr(fd)
        try:
            tty.setcbreak(fd)
            print('Hit any key to exit...', file=sys.stderr, flush=True)
            os.read(fd, 1)
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, saved)
        return
    if msvcrt is not None:
        print('Hit any key to exit...', file=sys.stderr, flush=True)
        msvcrt.getwch()
        return
    print('Hit Enter to exit...', file=sys.stderr, flush=True)
    sys.stdin.readline()


@contextmanager
def presentation(options, *, suppress_progress=False):
    with ExitStack() as stack:
        log = None
        stdout = sys.stdout
        if suppress_progress:
            stdout = stack.enter_context(open(os.devnull, 'w'))
        if options.log:
            log = stack.enter_context(options.log.open('x', encoding='utf-8'))
            stdout = Transcript(stdout, log)
            stack.enter_context(redirect_stderr(Transcript(sys.stderr, log)))
        if stdout is not sys.stdout:
            stack.enter_context(redirect_stdout(stdout))
        token = current_presentation.set(options)
        try:
            yield log
        finally:
            current_presentation.reset(token)


def diagnostic(options, message, level=1):
    if options:
        visible = options.debug or (not options.quiet and options.verbose >= level)
        output = sys.stderr if visible else getattr(options, 'log_stream', None)
        if output is not None:
            print(f'occam: {message}', file=output, flush=True)


def trace_parameters(options, argv):
    if options.param_debug:
        for token in argv[argv.index('--param-debug'):]:
            print(f'Param: {token}', file=sys.stderr, flush=True)


def phase_time(options, step, started):
    if options and options.timing:
        print(f'...{step} took {(monotonic() - started) * 1000:.0f} ms.', file=sys.stderr, flush=True)
