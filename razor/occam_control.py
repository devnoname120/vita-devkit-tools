"""Launch a VitaSDK program or save a CPU trace from a DevKit process."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path, PurePosixPath
import shlex
import shutil
import signal
import subprocess
import sys
from tempfile import mkdtemp
import time

import pamp
import occam_config
from occam_cli import command_parser, current_presentation, diagnostic
from dbgp import DBGP
from deci4p_client import Pipe, subscribe
from managed_target import managed_target
from pft import load_image
from process_snapshot import snapshot
from runtime_maps import local_elf_specs
from target import Debugger


RAZOR = Path(__file__).resolve().parent
TITLE_LIFECYCLE = RAZOR.parent / 'devkit' / 'title_lifecycle.py'
OUTPUT_FORMATS = {'.rzr': 'rzr', '.xml': 'xml', '.db': 'sqlite', '.sqlite': 'sqlite'}
NO_SUCH_PROCESS = 0x30012


def target_request(socket, *request):
    options = current_presentation.get()
    stderr_capture = dict(stderr=subprocess.PIPE) if options and (options.quiet or options.log) else {}
    result = subprocess.run([sys.executable, str(TITLE_LIFECYCLE), str(socket), *request],
                            stdout=subprocess.PIPE, text=True, **stderr_capture)
    if stderr_capture and result.stderr:
        for line in result.stderr.splitlines(keepends=True):
            if options.quiet and line.startswith('Target operation '):
                if options.log_stream is not None:
                    options.log_stream.write(line)
            else:
                sys.stderr.write(line)
        sys.stderr.flush()
    if not result.stdout:
        raise ValueError(f'Target operation {request[0]} failed with exit code {result.returncode}')
    report = json.loads(result.stdout)
    exited = request[0] == 'kill' and report.get('loadp_result') == NO_SUCH_PROCESS
    if (result.returncode or not report.get('success')) and not exited:
        raise ValueError(f'Target operation {request[0]} failed: {json.dumps(report)}')
    return report


@contextmanager
def capture_socket(args):
    if args.socket is not None:
        yield args.socket
        return
    with managed_target(args.target, args.host0, args.registry, reboot=getattr(args, 'reboot', False),
                        notify=lambda message: print(message, flush=True)) as socket:
        yield socket


def launch_option_path(value, host0, *, mapping_file=False):
    label = 'Mapping file' if mapping_file else 'Working directory'
    device, colon, target_path = value.partition(':')
    if not value:
        raise ValueError(f'{label} requires a path')
    if '\0' in value:
        raise ValueError(f'{label} contains a NUL byte')
    if colon and len(device) > 1 and device.isascii() and device.replace('_', '').isalnum():
        path = PurePosixPath(target_path.replace('\\', '/'))
        if '..' in path.parts:
            raise ValueError(f'{label} cannot contain .. in a Vita path')
        if mapping_file and (device not in ('host0', 'sd0') or not path.name):
            raise ValueError('Mapping file must name a file on host0: or sd0:')
        return value
    if host0 is None or not host0.is_dir():
        raise ValueError(f'{label} needs --host0 for a local path. Supply a Vita device path otherwise.')
    root, path = host0.resolve(), Path(value).resolve()
    if root != path and root not in path.parents:
        raise ValueError(f'{label} must be inside the directory served by --host0')
    if mapping_file and not path.is_file():
        raise ValueError(f'Mapping file is not a file at {path}')
    if not mapping_file and not path.is_dir():
        raise ValueError(f'Working directory is not a directory at {path}')
    return 'host0:/' + (path.relative_to(root).as_posix() if path != root else '')


def launch_arguments(args, *, suspended=False):
    operation = 'spawn' if args.spawn else 'launch'
    return [operation, *(['--suspended'] if suspended else []), *args.launch_options, args.program, *args.args]


def launch_only(args):
    if args.socket is not None:
        report = target_request(args.socket, *launch_arguments(args))
        args.keep_running = True
        print(f"Loaded PID {report['pid']:#x} from {args.program}", flush=True)
        return None
    # In a scoped foreground launch, keep serving host0 until the owned
    # title exits. Subscribe before submitting the launch to see short runs.
    with capture_socket(args) as socket, subscribe(socket, 'loading') as notices:
        with notices.makefile('r', encoding='utf-8') as events:
            pid = None
            try:
                # Finish the managed launch reply before honoring Ctrl+C so
                # cancellation can identify and stop only this title.
                blocked = (signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
                           if hasattr(signal, 'pthread_sigmask') else None)
                try:
                    report = target_request(socket, *launch_arguments(args))
                    launched_pid = report.get('pid')
                    if type(launched_pid) is not int or not pamp.KERNEL_PID < launched_pid <= pamp.UINT32:
                        raise ValueError('LOADP did not report a valid user process ID')
                    pid = launched_pid
                finally:
                    if blocked is not None:
                        signal.pthread_sigmask(signal.SIG_SETMASK, blocked)
                print(f'Loaded PID {pid:#x} from {args.program}', flush=True)
                for line in events:
                    event = json.loads(line)
                    kind = event.get('kind')
                    if kind == 'process_load_exec_failed' and event.get('replacement_pid') == pid:
                        raise ValueError(f'Target replacement of PID {event["pid"]:#x} failed')
                    if event.get('pid') != pid:
                        continue
                    if kind == 'process_load_exec':
                        child = event.get('replacement_pid')
                        if type(child) is int and pamp.KERNEL_PID < child <= pamp.UINT32:
                            pid = child
                    elif kind == 'process_exit':
                        code = event['exit_code']
                        pid = None
                        return code & 0xff
                    elif kind == 'process_kill':
                        pid = None
                        return 1
                raise ConnectionError('The DevKit host closed before reporting the title exit')
            finally:
                if pid is not None:
                    original = sys.exc_info()[1]
                    try:
                        target_request(socket, 'kill', f'{pid:#x}')
                    except (OSError, ValueError) as error:
                        if original is None:
                            raise
                        print(f'occam: stopping the launched process also failed ({error})', file=sys.stderr)


@contextmanager
def staged_process(args):
    report = target_request(args.socket, *launch_arguments(args, suspended=True))
    pid = report.get('pid')
    if type(pid) is not int or not pamp.KERNEL_PID < pid <= pamp.UINT32:
        raise ValueError('LOADP did not report a valid user process ID')
    completed = False
    try:
        yield report
        completed = True
    finally:
        if not (completed and args.keep_running):
            original = sys.exc_info()[1]
            try:
                target_request(args.socket, 'kill', f'{pid:#x}')
            except (OSError, ValueError) as error:
                if original is None:
                    raise
                print(f'occam: stopping the launched process also failed ({error})', file=sys.stderr)


@contextmanager
def suspended_debugger(socket, pid):
    with Pipe(socket, DBGP) as pipe:
        debugger = Debugger(pipe, pid)
        debugger.attach()
        attached = True

        def resume():
            nonlocal attached
            debugger.detach(resume=True)
            attached = False
            pipe.sock.close()

        try:
            if debugger.suspend():
                raise ValueError(f'LOADP did not leave PID {pid:#x} stopped at startup')
            yield debugger, resume
        finally:
            if attached:
                original = sys.exc_info()[1]
                try:
                    debugger.detach(resume=False)
                except (OSError, ValueError) as error:
                    if original is None:
                        raise
                    print(f'occam: detaching the startup debugger also failed ({error})', file=sys.stderr)


def loaded_elf_spec(elf, executable, entry, modules):
    if (type(entry) is not int or not 0 < entry <= pamp.UINT32
            or (entry & 1) != (elf.entry & 1)):
        raise ValueError('LOADP entry does not match the VitaSDK ELF entry mode')
    delta = (entry & ~1) - (elf.entry & ~1)
    text_base = min(segment.address for segment in executable) + delta
    matching = [name for name, regions in modules if all(
        any(flags & 1 and address == segment.address + delta and length >= segment.filesz
            for flags, address, length in regions) for segment in executable)]
    if len(matching) != 1:
        raise ValueError('Could not match the relocated ELF executable segments to the LOADP entry')
    return f'{elf.path.resolve()}={text_base:#x}'


@contextmanager
def capture_directory(output):
    scratch = Path(mkdtemp(dir=output.parent, prefix='.occam-'))
    try:
        yield scratch
    except BaseException:
        if (scratch / 'trace.raw').is_file():
            print(f'occam: saved native trace and capture inputs in {scratch}', file=sys.stderr)
        else:
            shutil.rmtree(scratch)
        raise
    else:
        shutil.rmtree(scratch)


def vitasdk_tool(name):
    command = shutil.which(name)
    if command:
        return command
    sdk = os.environ.get('VITASDK')
    if sdk:
        path = Path(sdk) / 'bin' / name
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    raise ValueError(f'Install the VitaSDK {name} tool or supply a staged host0: SELF')


@contextmanager
def local_executable(args):
    """Resolve local inputs to a SELF visible to the existing debug host."""
    if args.action != 'load':
        yield
        return
    if args.program.startswith('host0:'):
        path = PurePosixPath(args.program.removeprefix('host0:'))
        if not path.name or '..' in path.parts or '\0' in args.program:
            raise ValueError('Expected a staged SELF path such as host0:/app/eboot.bin')
        yield
        return
    if args.host0 is None or not args.host0.is_dir():
        raise ValueError('Specify the directory served by the existing debug host with --host0')
    root, source = args.host0.resolve(), Path(args.program).resolve()
    with source.open('rb') as stream:
        magic = stream.read(4)
    if magic == b'SCE\0':
        if root not in source.parents:
            raise ValueError('The local SELF must be inside --host0')
        args.program = 'host0:/' + source.relative_to(root).as_posix()
        yield
        return
    if magic != b'\x7fELF':
        raise ValueError('Expected a VitaSDK ELF or SELF')

    create_elf = vitasdk_tool('vita-elf-create')
    make_self = vitasdk_tool('vita-make-fself')
    args.elf = args.elf or source
    staging = Path(mkdtemp(dir=root, prefix='.occam-load-'))
    velf, self_file = staging / 'app.velf', staging / 'eboot.bin'
    launched = False
    try:
        options = current_presentation.get()
        pipe_stdout = dict(stdout=subprocess.DEVNULL) if options and options.quiet else {}
        subprocess.run([create_elf, str(source), str(velf)], check=True, **pipe_stdout)
        subprocess.run([make_self, str(velf), str(self_file)], check=True, **pipe_stdout)
        with self_file.open('rb') as stream:
            if stream.read(4) != b'SCE\0':
                raise ValueError('VitaSDK did not produce a SELF')
        args.program = 'host0:/' + self_file.relative_to(root).as_posix()
        # An opted-in running process can still refer to the staged file if
        # the later archive/export fails, so keep its path once load starts.
        launched = True
        yield
    finally:
        if launched and args.keep_running:
            print(f'Staged SELF available at {self_file}', flush=True)
        else:
            shutil.rmtree(staging)


def running_process(socket, pid):
    with Pipe(socket, DBGP) as pipe:
        processes = snapshot(pipe)
    if pid is None:
        candidates = [row for row in processes if row['state'] == 'running'
                      and row['attributes'] & 0x10004 == 0x10000]
        if len(candidates) != 1:
            raise ValueError('Expected one running debuggable game process. Specify --pid to select one.')
    else:
        candidates = [row for row in processes if row['pid'] == pid and row['state'] == 'running']
        if len(candidates) != 1:
            raise ValueError(f'PID {pid:#x} is absent or not running')
    return candidates[0]


def record(args, options, elf, executable):
    if args.action == 'load':
        with staged_process(args) as report:
            options.pid = report['pid']
            entry = report.get('entry')
            image = None

            def identify(debugger):
                nonlocal image
                image = loaded_elf_spec(elf, executable, entry, debugger.modules()) if elf is not None else None
                print(f'Loaded PID {options.pid:#x} with executable {image or args.program}', flush=True)

            if options.listen != 'none' or options.frames:
                pamp.capture(options, stopped_title=identify)
            else:
                with suspended_debugger(args.socket, options.pid) as (debugger, resume):
                    identify(debugger)
                    pamp.capture(options, startup=(debugger, resume))
        return image, PurePosixPath(args.program.partition(':')[2]).name, entry

    process = running_process(args.socket, args.pid)
    options.pid = process['pid']
    pamp.validate_capture(options)
    image = None
    if elf is not None:
        with Pipe(args.socket, DBGP) as pipe:
            debugger = Debugger(pipe, options.pid)
            with debugger.stopped():
                image = loaded_elf_spec(elf, executable, process['entry'], debugger.modules())
    pamp.capture(options)
    return image, process['name'], process['entry']


def capture_output(args):
    output_format = (OUTPUT_FORMATS.get(args.output.suffix.lower()) if args.format == 'auto' else args.format)
    if output_format is None:
        raise ValueError('Choose --format or a .rzr, .xml, .db or .sqlite output filename')
    if args.output.exists() or args.output.is_symlink():
        raise FileExistsError(f'Output already exists at {args.output}')
    if args.mode == 'pft' and (args.decoder is None or not args.decoder.is_file()
                              or not os.access(args.decoder, os.X_OK)):
        raise ValueError('PFT requires an executable --decoder built from ptm_decode.c')
    if args.cpu_hz is not None and (args.cpu_hz <= 0 or args.mode != 'pft'):
        raise ValueError('--cpu-hz requires a positive PFT frequency')
    elf, executable = None, ()
    if args.elf is not None:
        elf, _, executable, _ = load_image(f'{args.elf}=0')
        if not any(segment.address <= (elf.entry & ~1) < segment.address + segment.filesz
                   for segment in executable):
            raise ValueError('VitaSDK ELF entry is outside its executable load segments')

    paths = getattr(args, 'elf_paths', ())
    with capture_directory(args.output) as scratch:
        capture = argparse.Namespace(socket=args.socket, output=scratch / 'trace.raw', pid=None,
                                     mode=args.mode, seconds=args.seconds, listen=args.listen, frames=args.frames,
                                     listen_timeout=args.listen_timeout, mib=args.mib, wrap=args.wrap,
                                     event_mib=args.event_mib or 4,
                                     event_buffer=scratch / 'events.raw' if args.event_mib else None,
                                     screenshots=scratch / 'screenshots.ssht' if args.take_screenshots else None,
                                     runtime_maps=scratch / 'maps' if args.mode == 'pft' or elf is None or paths else None,
                                     capture_module_identity=bool(paths))
        pamp.validate_capture(capture, before_launch=True)
        with capture_socket(args) as socket:
            args.socket = capture.socket = socket
            elf_spec, name, entry = record(args, capture, elf, executable)

        automatic = {}
        has_entry = type(entry) is int and 0 < entry <= pamp.UINT32
        if paths and (elf_spec is not None or has_entry):
            manifest = json.loads((capture.runtime_maps / 'run.json').read_text(encoding='utf-8'))
            explicit_ranges = []
            if elf_spec is not None:
                base = int(elf_spec.rpartition('=')[2], 0)
                shift = base - min(segment.address for segment in executable)
                explicit_ranges.extend((segment.address + shift, segment.address + shift + segment.filesz)
                                       for segment in executable)
            main_path = args.program if args.action == 'load' else name
            automatic = local_elf_specs(manifest, paths, entry, main_path, explicit_ranges)
            for spec in automatic:
                print(f'Using verified local ELF {spec}', flush=True)
        symbol_specs = ([elf_spec] if elf_spec is not None else []) + list(automatic)
        verified = dict(elf_digests=automatic) if automatic else {}
        archive = args.output if output_format == 'rzr' else scratch / (args.output.stem + '.rzr')
        writer = [capture.output, archive, '--mode', args.mode, '--pid', hex(capture.pid), '--name', name]
        for spec in symbol_specs:
            writer.extend(('--elf', spec))
        if args.mode == 'pft':
            writer.extend(('--decoder', args.decoder))
        if capture.runtime_maps:
            writer.extend(('--runtime-maps', capture.runtime_maps / 'run.json'))
            if elf_spec is None and has_entry:
                writer.extend(('--runtime-entry', hex(entry)))
        if capture.event_buffer:
            writer.extend(('--event-buffer', capture.event_buffer))
        if capture.screenshots:
            writer.extend(('--screenshots', capture.screenshots))
        from rzr_write import main as write_archive
        writer = list(map(str, writer))
        (scratch / 'archive-args.json').write_text(json.dumps(writer, indent=2) + '\n', encoding='utf-8')
        print(f'Authoring {archive} from {capture.output}', flush=True)
        write_archive(writer, **verified)
        if output_format != 'rzr':
            options = [archive, '--' + output_format, args.output]
            if args.mode == 'pft':
                options.extend(('--pft-decoder', args.decoder))
                if args.cpu_hz is not None:
                    options.extend(('--pft-cpu-hz', args.cpu_hz))
            else:
                for spec in symbol_specs:
                    options.extend(('--elf', spec))
            from occam import main as export
            export(list(map(str, options)), **(verified if args.mode == 'pc-sample' else {}))


def main(action, argv, *, options=None):
    parser = command_parser(options, prog=f'occam.py {action}', description=__doc__)
    if action == 'load':
        parser.add_argument('program', help='host0: SELF, local SELF inside --host0, or local VitaSDK ELF')
        parser.add_argument('--cpu-trace', action='store_true', help='start CPU capture and require an output path')
        parser.add_argument('-R', '--reboot', action='store_true',
                            help='reboot the registered DevKit before launching the capture title')
        parser.add_argument('--spawn', action='store_true', help='create a bare process instead of using AppMgr')
        parser.add_argument('--keep-running', action='store_true', help='keep the launched process after capture')
        parser.add_argument('-d', '--working-directory', help='app0 directory as a Vita path or under --host0')
        parser.add_argument('-M', '--mapping-file', help='native .psp2path file as a Vita path or under --host0')
        parser.add_argument('--args', nargs=argparse.REMAINDER, default=[],
                            help='title arguments, placed last; --args=TEXT accepts quoted words')
    else:
        parser.add_argument('--pid', type=lambda value: int(value, 0),
                            help='running process ID; defaults to the only debuggable game, if one exists')
    parser.add_argument('output', type=Path, nargs='?' if action == 'load' else None,
                        help='new RZR, XML or SQLite file. Omit for launch only with load')
    host = parser.add_mutually_exclusive_group()
    host.add_argument('--socket', '--control', dest='socket', type=Path, help='existing debug host control socket')
    host.add_argument('--target', nargs='?', const='', metavar='NAME_OR_HWID',
                      help='registered DevKit for a scoped capture; omit the name for the default')
    parser.add_argument('--registry', type=Path, help='use this registry to resolve the DevKit')
    parser.add_argument('--host0', type=Path, help='served host0 directory for local inputs or a registered target')
    parser.add_argument('--elf', action='append', metavar='PATH',
                        help='exact main ELF, or priority VELF search files/directories (repeat or separate with semicolons)')
    parser.add_argument('--elf-path', dest='elf_path_changes', action='append', metavar='PATH',
                        help='search a local VELF file or directory; repeat or separate with semicolons')
    parser.add_argument('--clear-elf-path', dest='elf_path_changes', action='append_const', const=None,
                        help='clear the ELF search list for this capture at this point in the arguments')
    parser.add_argument('--decoder', type=Path, help='compiled PTM bridge, required for PFT')
    parser.add_argument('--mode', choices=('pft', 'pc-sample'))
    parser.add_argument('-f', '--format', choices=tuple(dict.fromkeys(OUTPUT_FORMATS.values())))
    length = parser.add_mutually_exclusive_group()
    length.add_argument('--seconds', type=float, help='capture duration (0 until a native or manual stop)')
    length.add_argument('-l', '--length', type=occam_config.seconds, dest='seconds', metavar='MS',
                        help='capture duration in milliseconds')
    buffer = parser.add_mutually_exclusive_group()
    buffer.add_argument('--mib', type=int, help='primary buffer size in MiB')
    buffer.add_argument('-b', '--buffer-size', choices=pamp.BUFFER_PRESETS, dest='mib',
                        help='SDK primary buffer preset')
    parser.add_argument('--event-mib', type=int, default=0, help='secondary event buffer size in MiB (0 disables it)')
    wrap = parser.add_mutually_exclusive_group()
    wrap.add_argument('--wrap', action=argparse.BooleanOptionalAction, help='retain the tail of a full primary ring')
    wrap.add_argument('-w', '--wrap-buffer', type=occam_config.yes_no, dest='wrap', metavar='yes|no')
    parser.add_argument('--take-screenshots', action=argparse.BooleanOptionalAction,
                        help='save both boundary screenshots in RZR')
    parser.add_argument('--frames', type=int, help='complete frame count for a running title using sceRazorCpuSync')
    parser.add_argument('--listen', choices=('none', 'start', 'stop', 'all'), help='title hooks for a running title')
    parser.add_argument('--listen-timeout', type=occam_config.seconds, metavar='MS',
                        help='milliseconds to wait for the title start (0 waits indefinitely)')
    parser.add_argument('--cpu-hz', type=int, help='known fixed CPU frequency for PFT XML or SQLite timing')
    parser.add_argument('--repeat-last', action='store_true', help='reuse capture controls from the last successful capture')
    argv = list(argv)
    for index, token in enumerate(argv):
        if action == 'load' and token.startswith('--args='):
            try:
                words = shlex.split(token.partition('=')[2])
            except ValueError as error:
                parser.error(f'Invalid title argument quoting: {error}')
            argv[index:index + 1] = ['--args', *words]
            break
        if token in ('--', '--args'):
            break
        if token.startswith('--take-screenshots='):
            try:
                enabled = occam_config.yes_no(token.partition('=')[2])
            except ValueError as error:
                parser.error(str(error))
            argv[index] = '--take-screenshots' if enabled else '--no-take-screenshots'
    args = parser.parse_args(argv)
    args.action = action
    if args.socket is not None and args.registry is not None:
        parser.error('--registry applies when Occam opens a registered target connection')
    if (args.socket is None and args.target is None and args.registry is None
            and not getattr(args, 'reboot', False) and os.environ.get('SOCK')):
        args.socket = Path(os.environ['SOCK'])
    if action == 'load':
        if args.cpu_trace and args.output is None:
            parser.error('--cpu-trace requires a capture output')
        if args.reboot and args.socket is not None:
            parser.error('--reboot requires a managed registered target')
        if args.repeat_last and args.output is None:
            parser.error('--repeat-last requires a capture output')
        if args.socket is None and args.keep_running:
            parser.error('--keep-running needs --socket or SOCK to continue serving host0:')
        path_options = (('--working-directory', args.working_directory), ('--mapping-file', args.mapping_file))
        args.launch_options = []
        for option, value in path_options:
            if value is not None:
                if args.spawn:
                    parser.error('Working directory and mapping file require an AppMgr launch')
                args.launch_options.extend((option, launch_option_path(value, args.host0,
                                                                       mapping_file=option == '--mapping-file')))
    raw_elfs = args.elf or []
    args.elf = None
    priority = occam_config.capture_elf_paths((), raw_elfs)
    if len(raw_elfs) == 1 and ';' not in raw_elfs[0] and priority and not priority[0].is_dir():
        args.elf = Path(raw_elfs[0]).expanduser()
        priority = ()
    if action == 'load' and args.output is None:
        with local_executable(args):
            return launch_only(args)
    stored = occam_config.defaults()
    fallback = occam_config.capture_elf_paths(stored['cpu-trace.elf-path'], args.elf_path_changes or ())
    args.elf_paths = tuple(dict.fromkeys((*priority, *fallback)))
    repeated = occam_config.load_last_capture() if args.repeat_last else {}
    for attribute, setting in dict(occam_config.CAPTURE_OPTIONS, format='format').items():
        if getattr(args, attribute) is None:
            setattr(args, attribute, repeated.get(attribute, stored['cpu-trace.' + setting]))
    diagnostic(options, f'{action} {args.mode} capture to {args.output}')
    diagnostic(options, f'buffer={args.mib}, wrap={args.wrap}, seconds={args.seconds}, '
                        f'frames={args.frames}, listen={args.listen}, format={args.format}', level=2)
    with local_executable(args):
        capture_output(args)
    try:
        occam_config.save_last_capture(args)
    except OSError as error:
        print(f'Occam: capture saved, unable to remember settings: {error}', file=sys.stderr)
