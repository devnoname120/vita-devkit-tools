"""Save and verify executable bytes from a profiled process's loaded modules."""
from contextlib import contextmanager
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path


MEMORY_CHUNK = 0x4000


def capture_modules(debug, directory, *, include_identity=False):
    manifest = dict(pid=debug.pid)
    if include_identity:
        metadata = [dict(name=row['name'].decode('utf-8', 'replace'), fingerprint=row['fingerprint'],
                         segments=[dict(permissions=segment['attributes'], address=segment['start'], size=segment['size'])
                                   for segment in row['segments']]) for row in debug.module_records()]
        manifest['module_identity'] = metadata
        modules = [(row['name'], [(segment['permissions'], segment['address'], segment['size'])
                                  for segment in row['segments']]) for row in metadata]
    else:
        modules = [(name.decode('utf-8', 'replace'), segments) for name, segments in debug.modules()]
    saved, inaccessible, seen = [], [], set()
    for module, segments in modules:
        for flags, address, size in segments:
            if not size or not flags & 1 or (address, size) in seen:
                continue
            path = directory / f'text-{address:08x}.bin'
            digest = sha256()
            failure = None
            with path.open('xb') as output:
                for offset in range(0, size, MEMORY_CHUNK):
                    length = min(MEMORY_CHUNK, size - offset)
                    try:
                        piece = debug.read(address + offset, length)
                        if len(piece) != length:
                            raise ValueError('Incomplete DBGP executable read')
                    except (OSError, ValueError) as error:
                        failure = str(error)
                        break
                    output.write(piece)
                    digest.update(piece)
            if failure is not None:
                inaccessible.append(dict(module=module, address=address, bytes=size, error=failure))
                path.unlink()
                continue
            seen.add((address, size))
            saved.append(dict(module=module, address=address, bytes=size, file=path.name,
                              sha256=digest.hexdigest()))
    return dict(manifest, modules=modules, executable=saved, inaccessible=inaccessible)


def local_elf_specs(manifest, paths, entry, main_path='', explicit_ranges=()):
    """Find exact local symbol files for the same stopped snapshot as the runtime bytes."""
    from pft import image_functions  # Also exposes the shared profile ELF parser.
    from vita_elf_match import elf_candidates, match_loaded_velf

    captured = {(row['module'], row['address'], row['bytes']) for row in manifest['executable']}
    candidates = []
    for module in manifest.get('module_identity', ()):
        executable = [row for row in module['segments'] if row['permissions'] & 1 and row['size']]
        ranges = [(row['address'], row['address'] + row['size']) for row in executable]
        if (not ranges or any((module['name'], start, stop - start) not in captured for start, stop in ranges)
                or any(start < high and low < stop for start, stop in ranges for low, high in explicit_ranges)):
            continue
        if type(entry) is int and any(start <= (entry & ~1) < stop for start, stop in ranges):
            module = dict(module, path=main_path)
        matches = {}
        for path in elf_candidates(module, paths):
            found = match_loaded_velf(path, module)
            if found is None:
                continue
            elf, digest, mappings = found
            code = [(segment, wire) for segment, wire in mappings if segment.flags & 1 and segment.filesz]
            shifts = {wire['address'] - segment.address for segment, wire in code}
            if len(code) != len(executable) or len(shifts) != 1:
                continue
            shift, = shifts
            try:
                if not any(size for _, _, size in image_functions(elf, shift, [segment for segment, _ in code], True)):
                    continue
            except ValueError:
                continue
            base = min(wire['address'] for _, wire in code)
            matches.setdefault(digest.hex(), f'{path.resolve()}={base:#x}')
        # A 32-bit fingerprint can collide. Choose priority among copies of
        # the same bytes and leave distinct matching builds unresolved.
        if len(matches) == 1:
            digest, spec = next(iter(matches.items()))
            candidates.append((spec, digest, ranges))
    copies = Counter(digest for _, digest, _ in candidates)
    return {spec: digest for spec, digest, ranges in candidates if copies[digest] == 1 and not any(
            other != spec and any(start < high and low < stop for start, stop in ranges for low, high in spans)
            for other, _, spans in candidates)}


def bind_capture(directory, manifest, stream):
    stream.flush()
    stream.seek(0)
    digest = sha256()
    while block := stream.read(1 << 20):
        digest.update(block)
    manifest['capture_sha256'] = digest.hexdigest()
    (directory / 'run.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')


@contextmanager
def publish_maps(directory, output):
    output.mkdir(mode=0o700)
    linked = []
    try:
        for file in [*sorted(directory.glob('text-*.bin')), directory / 'run.json']:
            destination = output / file.name
            os.link(file, destination)
            linked.append(destination)
        yield
    except BaseException:
        for destination in reversed(linked):
            destination.unlink()
        output.rmdir()
        raise


def load_capture_maps(path, capture, pid):
    manifest = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(manifest, dict) or manifest.get('pid') != pid:
        raise ValueError('Runtime map PID does not match the traced process')
    if manifest.get('capture_sha256') != sha256(capture).hexdigest():
        raise ValueError('Runtime maps belong to a different PA capture')
    config = manifest.get('ptm_config', {})
    if not isinstance(config, dict):
        raise ValueError('Invalid PTM configuration in the runtime map manifest')
    regions = manifest.get('executable')
    if not isinstance(regions, list) or not regions:
        raise ValueError('Runtime map manifest contains no executable regions')
    parent = path.resolve().parent
    loaded = []
    for row in regions:
        if not isinstance(row, dict):
            raise ValueError('Invalid runtime map record')
        module, address, size, name = (row.get(key) for key in ('module', 'address', 'bytes', 'file'))
        if (not isinstance(module, str) or not isinstance(name, str) or Path(name).name != name
                or type(address) is not int or type(size) is not int
                or not 0 <= address < 1 << 32 or not 0 < size <= (1 << 32) - address):
            raise ValueError('Invalid runtime map metadata')
        candidate = (parent / name).resolve()
        if candidate.parent != parent or candidate.stat().st_size != size:
            raise ValueError(f'Runtime map {name!r} has an invalid path or extent')
        code = candidate.read_bytes()
        if len(code) != size or sha256(code).hexdigest() != row.get('sha256'):
            raise ValueError(f'Runtime map {name!r} does not match its saved bytes')
        loaded.append((module, address, code))
    loaded.sort(key=lambda region: region[1])
    if any(base + len(data) > following for (_, base, data), (_, following, _) in zip(loaded, loaded[1:])):
        raise ValueError('Captured runtime maps overlap')
    return loaded, config


def load_maps(path, capture, pid):
    return load_capture_maps(path, capture, pid)[0]
