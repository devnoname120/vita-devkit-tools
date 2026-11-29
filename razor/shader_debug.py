#!/usr/bin/env python3
"""Read XML or GZip-compressed PSP2 Cg shader debug databases."""
import argparse
from collections import defaultdict
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path, PureWindowsPath
import re
import struct
from xml.etree import ElementTree as ET


SDB_NAMESPACE = '{http://sce/sdb}'
INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*("[^"\n]+"|<[^>\n]+>)')
CACHE_SUFFIX = re.compile(r'_([0-9a-f]{8})([0-9a-f]{8})\.sdb$', re.IGNORECASE)


def describe_element(element):
    result = dict(kind=element.tag, attributes=element.attrib)
    if element.text and element.text.strip():
        result['text'] = element.text
    if len(element):
        result['children'] = [describe_element(child) for child in element]
    return result


def sdb_xml(data):
    if data.startswith(b'\x1f\x8b'):
        try:
            return gzip.decompress(data)
        except (EOFError, OSError) as error:
            raise ValueError(f'Invalid compressed Cg shader debug database: {error}') from error
    return data


def read_sdb(data):
    data = sdb_xml(data)
    try:
        root = ET.fromstring(data)
    except ET.ParseError as error:
        raise ValueError(f'Invalid Cg shader debug XML: {error}') from error
    for element in root.iter():
        element.tag = element.tag.removeprefix(SDB_NAMESPACE)
    if root.tag not in ('sdb', 'shaderDatabase'):
        raise ValueError(f'Unexpected Cg debug root element {root.tag!r}')
    raw_guid = root.find('guid')
    guids = {}
    if raw_guid is not None:
        for xml_name, name in (('bin', 'binary_guid'), ('src', 'source_guid')):
            if xml_name in raw_guid.attrib:
                value = int(raw_guid.attrib[xml_name], 16)
                if not 0 <= value < 1 << 32:
                    raise ValueError(f'Invalid SDB {name}')
                guids[name] = f'0x{value:08x}'
    output = dict(attributes=root.attrib, **guids)
    output['compile_options'] = [element.attrib for element in root.findall('compileOptions/option')]
    files = []
    for item in root.findall('allFiles/file'):
        source = item.find('fileSource')
        info = item.find('fileInfo')
        entry = dict(attributes=item.attrib,
                     include_references=[row.attrib for row in item.findall('includeReference')])
        if info is not None:
            entry['file_info'] = info.attrib
        if source is not None:
            entry['source'] = ''.join(source.itertext())
        files.append(entry)
    output['files'] = files
    for tag in ('compilerVersion', 'commandLineArgs', 'compilerDiagnostics',
                'resourceInfo', 'activeLines', 'debuglocations', 'builtintypelayouts'):
        element = root.find(tag)
        if element is not None:
            output[tag] = describe_element(element)
    return output


def disassembly_sources(database):
    files = {}
    for entry in database.get('files', ()):
        attrs = entry['attributes']
        if attrs.get('fileID', '').isdecimal() and attrs.get('userSpecifiedFileName') and 'source' in entry:
            files[int(attrs['fileID'])] = PureWindowsPath(attrs['userSpecifiedFileName']).name, entry['source'].split('\n')
    sources = {}
    for entry in database.get('debuglocations', {}).get('children', ()):
        if entry['kind'] != 'debugloc':
            continue
        attrs = entry['attributes']
        try:
            program, instruction = int(attrs['progid']), int(attrs['instrid'])
            file_id, line, _ = map(int, attrs['location'].split(':'))
            filename, text = files[file_id]
        except (KeyError, ValueError):
            continue
        if 1 <= line <= len(text):
            content = text[line - 1].strip(' ')
            sources[program, instruction] = f'{filename}:{line} ' + (content if len(content) > 1 else '')
    return sources


def annotate_disassembly(assembly, locations, sources):
    lines = assembly.split('\n')
    instructions = [index for index, line in enumerate(lines) if re.match(r'^\s*#?\s*\d+\s*:', line)]
    if len(instructions) != len(locations):
        raise ValueError('Native instruction listing length disagrees with its recorded source locations')
    for index, location in zip(instructions, locations):
        if location in sources:
            lines[index] += '// ' + sources[location]
    return '\n'.join(lines)


def extract_sources(destination, database, flatten=False):
    sources = []
    contents = defaultdict(list)
    if flatten:
        for entry in database['files']:
            if 'source' in entry and 'fileID' in entry['attributes']:
                contents[entry['attributes']['fileID']].append(entry['source'])
    for position, entry in enumerate(database['files']):
        if 'source' not in entry:
            duplicate = entry['attributes'].get('duplicateID')
            if not flatten or duplicate is None:
                continue
            options = contents.get(duplicate, ())
            if len(options) != 1:
                raise ValueError(f'Cannot resolve captured source for duplicate file {duplicate}')
            entry = dict(entry, source=options[0])
        source_name = entry['attributes'].get('userSpecifiedFileName') or entry['attributes'].get('absoluteFileName', '')
        basename = PureWindowsPath(source_name).name
        basename = re.sub(r'[^.\w -]', '_', basename, flags=re.UNICODE).strip(' .') or 'source.cg'
        filename = f'{position:03d}-{basename}'
        sources.append((filename, entry))
    adjusted = {}
    if flatten:
        adjusted = rename_includes(sources)
    destination.mkdir()
    extracted = []
    for filename, entry in sources:
        data = adjusted.get(filename, entry['source'])
        (destination / filename).write_text(data, encoding='utf-8')
        extracted.append(dict(file=filename, attributes=entry['attributes'],
                              include_references=entry['include_references']))
    (destination / 'manifest.json').write_text(json.dumps(extracted, indent=2) + '\n', encoding='utf-8')
    return extracted


def rename_includes(sources):
    by_id, lines, changes = defaultdict(list), {}, {}
    for filename, entry in sources:
        file_id = entry['attributes'].get('fileID')
        if file_id is not None:
            by_id[file_id].append(filename)
        lines[filename] = entry['source'].splitlines(keepends=True)
    for filename, entry in sources:
        for reference in entry['include_references']:
            parents = by_id.get(reference.get('refFileID'), ())
            raw_line = reference.get('refLineNumber', '')
            include_text = reference.get('includeText', '').strip()
            if (len(parents) != 1 or not raw_line.isdecimal() or not include_text
                    or not 0 < int(raw_line) <= len(lines[parents[0]])):
                raise ValueError(f'Cannot locate captured include reference for {filename}')
            line = int(raw_line) - 1
            parent = parents[0]
            include = INCLUDE.match(lines[parent][line])
            if include is None or include[1] != include_text:
                raise ValueError(f'Include reference for {filename} disagrees with {parent} line {line + 1}')
            key = parent, line
            if key in changes and changes[key] != filename:
                raise ValueError(f'Multiple captured include targets for {parent} line {line + 1}')
            changes[key] = filename
    for (parent, line), filename in changes.items():
        include = INCLUDE.match(lines[parent][line])
        start, end = include.span(1)
        lines[parent][line] = lines[parent][line][:start] + f'"{filename}"' + lines[parent][line][end:]
    return {filename: ''.join(text) for filename, text in lines.items()}


def sdb_candidate(file, expected=None):
    row = dict(file=str(file))
    try:
        xml = sdb_xml(file.read_bytes())
        database = read_sdb(xml)
        key = database.get('binary_guid'), database.get('source_guid')
        if None in key:
            raise ValueError('SDB does not contain both shader GUIDs')
        if expected is not None and key != expected:
            raise ValueError('SDB source or binary GUID differs from the requested identity')
        row['sha256'] = sha256(xml).hexdigest()
    except (OSError, ValueError) as error:
        return dict(row, error=str(error)), None, None
    return row, key, database


def cached_sdb(directory, binary_guid, source_guid):
    """Resolve the compiler's _<binary><source>.sdb cache suffix."""
    suffix = f'_{binary_guid:08x}{source_guid:08x}.sdb'
    expected = f'0x{binary_guid:08x}', f'0x{source_guid:08x}'
    matches, candidates = {}, []
    for file in sorted(directory.iterdir()):
        if not file.name.lower().endswith(suffix) or not file.is_file():
            continue
        row, _, database = sdb_candidate(file, expected)
        candidates.append(row)
        if database is not None:
            matches.setdefault(row['sha256'], (file, database))
    if len(matches) == 1:
        file, database = next(iter(matches.values()))
        return dict(file=str(file), database=database, candidates=candidates)
    return dict(file=None, candidates=candidates, ambiguous=len(matches) > 1)


def standalone_cached_sdb(program, directory, binary_guid, source_guid):
    """Search the standalone SDK's cache, input directory and working directory in order."""
    searched = []
    for path in (directory, program.parent, Path.cwd()):
        if path is None or (path := path.resolve()) in searched:
            continue
        searched.append(path)
        if path.is_dir():
            result = cached_sdb(path, binary_guid, source_guid)
            if result['candidates']:
                return dict(result, searched=[str(root) for root in searched])
    return dict(file=None, candidates=[], ambiguous=False, searched=[str(root) for root in searched])


def sdb_files(directory):
    def fail(error):
        raise error

    for folder, subdirectories, files in os.walk(directory, onerror=fail):
        subdirectories[:] = sorted(name for name in subdirectories if not name.startswith('.'))
        for name in sorted(files):
            if name.lower().endswith('.sdb') and not name.startswith('.'):
                file = Path(folder) / name
                if file.is_file():
                    yield file


def associate_sdb(identities, directories, *, local, cache_limit):
    """Find compiler databases for a set of (binary GUID, source GUID) pairs."""
    candidates = {identity: [] for identity in identities}
    unreadable = []
    roots = []
    files = {}
    for directory in directories:
        size, count = 0, 0
        for file in sdb_files(directory):
            try:
                length = file.stat().st_size
            except FileNotFoundError:
                continue
            files[file.resolve()] = length
            size += length
            count += 1
            suffix = CACHE_SUFFIX.search(file.name)
            if bool(suffix) == local:
                continue
            key = None
            if suffix is not None:
                key = tuple(f'0x{value.lower()}' for value in suffix.groups())
                if key not in candidates:
                    continue
            row, actual, _ = sdb_candidate(file, key)
            key = actual if local else key
            if key in candidates:
                candidates[key].append(row)
            elif 'error' in row:
                unreadable.append(row)
        roots.append(dict(path=str(directory), bytes=size, files=count))
    total = sum(files.values())
    cache = dict(bytes=total, files=len(files), directories=roots)
    if cache_limit is not None:
        cache.update(limit_bytes=cache_limit, exceeds_80_percent=5 * total > 4 * cache_limit)
    return candidates, unreadable, cache


def snapshot_associations(capture, directories, *, local, cache_limit=None):
    programs = []
    identities = set()
    for scene, record, blob in capture.program_blobs:
        binary, source = struct.unpack_from('<2I', blob, 12)
        key = f'0x{binary:08x}', f'0x{source:08x}'
        program = dict(scene=scene, cpu_address=record['program_cpu_address'], stage=record['gxp']['stage'],
                       binary_guid=key[0], source_guid=key[1], gxp_sha256=record['gxp']['sha256'])
        if key == (record['binary_guid'], record['source_guid']):
            identities.add(key)
        else:
            program.update(state='unavailable', error='SGX program GUIDs disagree with the GXP')
        programs.append(program)
    candidates, errors, cache = associate_sdb(identities, directories, local=local, cache_limit=cache_limit)
    for program in programs:
        if 'state' in program:
            continue
        rows = candidates[(program['binary_guid'], program['source_guid'])]
        matches = {}
        for row in rows:
            if 'sha256' in row:
                matches.setdefault(row['sha256'], row['file'])
        state = 'ambiguous' if len(matches) > 1 else ('matched' if matches else 'missing')
        program.update(state=state, file=next(iter(matches.values())) if len(matches) == 1 else None,
                       candidates=rows)
    for scene in capture.document['scenes']:
        programs.extend(dict(scene=scene['index'], cpu_address=record['program_cpu_address'],
                             state='unavailable', error=record['gxp_error'])
                        for record in scene['programs'] if 'gxp_error' in record)
    return dict(mode='local' if local else 'global', cache=cache, programs=programs, unreadable=errors)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path, help='native shader debug database')
    parser.add_argument('--extract-sources', type=Path, metavar='DIRECTORY',
                        help='write recorded source files and a path manifest to a new directory')
    parser.add_argument('--flatten-includes', action='store_true',
                        help='rewrite captured include references to the extracted file names')
    args = parser.parse_args()
    if args.flatten_includes and args.extract_sources is None:
        parser.error('--flatten-includes requires --extract-sources')
    database = read_sdb(args.input.read_bytes())
    if args.extract_sources is not None:
        database['extracted_files'] = extract_sources(args.extract_sources, database, args.flatten_includes)
    print(json.dumps(database, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(f'shader_debug: {error}') from None
