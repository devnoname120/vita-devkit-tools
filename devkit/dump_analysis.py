"""Dispatch detailed Vita dump analysis to the submoduled CPU/GPU crash parsers."""
from importlib.util import find_spec
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SUBMODULE_DIRS = (
    _REPO_ROOT / 'third_party' / 'psp2_core_parse',
    _REPO_ROOT / 'third_party' / 'psp2_gpucrash_parse',
)
for _sub in _SUBMODULE_DIRS:
    if _sub.is_dir() and str(_sub) not in sys.path:
        sys.path.insert(0, str(_sub))


PARSERS = {'cpu': 'psp2_core_parse', 'gpu': 'psp2_gpucrash_parse'}
GPU_DUMP_HEADER = struct.Struct('<4sII')
GPU_CORE_NAME = re.compile(r'^psp2core-(?:.+-)?gpucrash(?:-|\.)', re.I)


def is_native_gpu_dump(path):
    with path.open('rb') as stream:
        header = stream.read(GPU_DUMP_HEADER.size)
    if len(header) != GPU_DUMP_HEADER.size:
        return False
    magic, _, tag = GPU_DUMP_HEADER.unpack(header)
    return magic == b'rzr\x01' and tag == 0x01304000


def has_gpu_info_note(path):
    """Inspect a Vita core dump for a GPU_INFO note using psp2_core_parse."""
    from psp2_core_parse import CoreDump, ParseError

    try:
        core = CoreDump.read(path)
    except (ParseError, OSError, ValueError):
        return False
    note = core.note('GPU_INFO')
    return note is not None and len(note.description) >= 4


def _subprocess_env():
    extra = [str(sub) for sub in _SUBMODULE_DIRS if sub.is_dir()]
    if not extra:
        return None
    env = os.environ.copy()
    existing = env.get('PYTHONPATH')
    env['PYTHONPATH'] = os.pathsep.join((*extra, existing)) if existing else os.pathsep.join(extra)
    return env


def run_parser(parser, arguments):
    command = [sys.executable, '-c', f'from {parser}.cli import main; raise SystemExit(main())', *arguments]
    result = subprocess.run(command, check=False, capture_output=True, text=True, env=_subprocess_env())
    if result.returncode:
        raise ValueError(result.stderr.strip() or f'{parser} exited with status {result.returncode}')
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise ValueError(f'{parser} returned invalid JSON: {error}') from error


def find_gpu_sidecar(core, directory, parser):
    """Search the requested session directory using the native parser's comparisons."""
    directory = Path(directory).resolve(strict=True)
    candidates = []
    distinct = {}
    for candidate in sorted(directory.iterdir()):
        if not candidate.is_file() or not is_native_gpu_dump(candidate):
            continue
        try:
            report = run_parser(parser, ('gpu-dump', str(candidate), '--core-dump', str(core), '--json'))
            digest = report['sha256']
            verdict = report['correlation']['status']
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(f'Could not compare GPU sidecar {candidate}: {error}') from error
        if not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest) or verdict not in (
                'consistent', 'mismatch', 'inconclusive'):
            raise ValueError(f'Incomplete GPU sidecar comparison for {candidate}')
        candidates.append(dict(path=str(candidate), sha256=digest, status=verdict))
        first, known = distinct.setdefault(digest, (candidate, verdict))
        if known != verdict:
            raise ValueError(f'GPU sidecar evidence changed while comparing {first} and {candidate}')
    if not distinct:
        raise ValueError(f'No native GPU sidecars found in {directory}')
    consistent = [(digest, candidate) for digest, (candidate, verdict) in distinct.items()
                  if verdict == 'consistent']
    if len(consistent) != 1 or any(verdict == 'inconclusive' for _, verdict in distinct.values()):
        summary = ', '.join(f'{candidate.name} ({verdict})' for candidate, verdict in distinct.values())
        raise ValueError(f'No unique consistent GPU sidecar in {directory}: {summary}')
    digest, selected = consistent[0]
    return selected, dict(directory=str(directory), selected=str(selected), sha256=digest, candidates=candidates)


def analysis(path, kind='auto', images=(), gpu_dump=None, *, gpu_dump_dir=None):
    path = Path(path)
    native_gpu = kind != 'cpu' and is_native_gpu_dump(path)
    if gpu_dump_dir is not None:
        if gpu_dump is not None:
            raise ValueError('Choose a GPU sidecar or a directory to search')
        if kind == 'cpu' or native_gpu or not has_gpu_info_note(path):
            raise ValueError('GPU sidecar search needs a process dump containing GPU_INFO')
        kind = 'gpu'
    elif kind == 'auto':
        kind = 'gpu' if native_gpu or GPU_CORE_NAME.match(path.name) or gpu_dump or has_gpu_info_note(path) else 'cpu'
    parser = PARSERS[kind]
    if find_spec(parser) is None:
        raise ValueError(f'Install {parser} to enable detailed {kind.upper()} dump analysis')
    if kind == 'cpu' and gpu_dump is not None:
        raise ValueError('A GPU sidecar requires GPU crash analysis')
    if kind == 'gpu' and len(images) > 1:
        raise ValueError('The GPU crash parser accepts one image')
    if native_gpu and (images or gpu_dump is not None):
        raise ValueError('Pass the GPUCRASH process dump as the primary input to combine it with an image or sidecar')
    selection = None
    if gpu_dump_dir is not None:
        gpu_dump, selection = find_gpu_sidecar(path, gpu_dump_dir, parser)
    action = 'gpu-dump' if native_gpu else 'analyze'
    command = [action, str(path), '--json']
    for image in images:
        command.extend(('--image', str(image)))
    if gpu_dump is not None:
        command.extend(('--gpu-dump', str(gpu_dump)))
    report = run_parser(parser, command)
    if selection is not None:
        try:
            loaded = report['diagnosis']['gpu_dump']
            unchanged = loaded['sha256'] == selection['sha256'] and loaded['correlation']['status'] == 'consistent'
        except (KeyError, TypeError):
            unchanged = False
        if not unchanged:
            raise ValueError('GPU sidecar comparison changed during final analysis')
        report['gpu_sidecar_selection'] = selection
    return report
