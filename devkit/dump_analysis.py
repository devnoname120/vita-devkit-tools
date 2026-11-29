"""Dispatch detailed Vita dump analysis to the two format-specific parsers."""
from contextlib import nullcontext
import gzip
from importlib.util import find_spec
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import zlib


PARSERS = {'cpu': 'psp2_core_parse', 'gpu': 'psp2_gpucrash_parse'}
GPU_DUMP_HEADER = struct.Struct('<4sII')
GPU_CORE_NAME = re.compile(r'^psp2core-(?:.+-)?gpucrash(?:-|\.)', re.I)
ELF_PROGRAM_HEADER = struct.Struct('<8I')
ELF_NOTE_HEADER = struct.Struct('<3I')
GPU_INFO_NAME = b'GPU_INFO'


def is_native_gpu_dump(path):
    with path.open('rb') as stream:
        header = stream.read(GPU_DUMP_HEADER.size)
    if len(header) != GPU_DUMP_HEADER.size:
        return False
    magic, _, tag = GPU_DUMP_HEADER.unpack(header)
    return magic == b'rzr\x01' and tag == 0x01304000


def has_gpu_info_note(path):
    """Inspect the ELF32 core's note table without loading its memory image."""
    with path.open('rb') as raw:
        source = gzip.GzipFile(fileobj=raw) if raw.peek(2).startswith(b'\x1f\x8b') else nullcontext(raw)
        try:
            with source as stream:
                header = stream.read(52)
                if len(header) != 52 or not header.startswith(b'\x7fELF\x01\x01'):
                    return False
                if struct.unpack_from('<HH', header, 16) != (4, 40):  # ET_CORE, EM_ARM
                    return False
                table, = struct.unpack_from('<I', header, 28)
                stride, count = struct.unpack_from('<HH', header, 42)
                if stride < ELF_PROGRAM_HEADER.size:
                    return False
                notes = []
                for index in range(count):
                    stream.seek(table + index * stride)
                    record = stream.read(ELF_PROGRAM_HEADER.size)
                    if len(record) != ELF_PROGRAM_HEADER.size:
                        return False
                    kind, offset, _, _, size, _, _, _ = ELF_PROGRAM_HEADER.unpack(record)
                    if kind == 4:  # PT_NOTE
                        notes.append((offset, offset + size))
                for at, end in sorted(notes):
                    while at + ELF_NOTE_HEADER.size <= end:
                        stream.seek(at)
                        record = stream.read(ELF_NOTE_HEADER.size)
                        if len(record) != ELF_NOTE_HEADER.size:
                            return False
                        name_size, desc_size, _ = ELF_NOTE_HEADER.unpack(record)
                        desc_at = at + ELF_NOTE_HEADER.size + ((name_size + 3) & ~3)
                        if desc_at + desc_size > end:
                            break
                        length = min(name_size, len(GPU_INFO_NAME) + 1)
                        name = stream.read(length)
                        if desc_size >= 4 and len(name) == length and name.split(b'\0', 1)[0] == GPU_INFO_NAME:
                            return True
                        at = desc_at + ((desc_size + 3) & ~3)
        except (EOFError, gzip.BadGzipFile, zlib.error):
            return False
    return False


def run_parser(parser, arguments):
    command = [sys.executable, '-c', f'from {parser}.cli import main; raise SystemExit(main())', *arguments]
    result = subprocess.run(command, check=False, capture_output=True, text=True)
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
