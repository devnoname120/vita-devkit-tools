#!/usr/bin/env python3
"""Run the PSP2 SDK shader cycle model on saved GXP, SGX or GPU RZR files."""
import argparse
from collections import Counter
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import struct

from rzr import Document
from sdk_pmon_sort import sort_pmon_rows
from sgx_capture import Capture, Memory, MissingMemory, inspect_gxp, matches_replay_draws, replay_draw_counts
from sgx_pds import fragment_pds_bindings, hex32, pds_binding, pds_launch
from usse import captured_shader


def analyze_gxp(model, data, program=None):
    info = program['gxp'] if program is not None else inspect_gxp(data)
    parts = (info['code'][stream] for stream in ('primary', 'secondary'))
    code = [data[part['offset']:part['offset'] + part['bytes']] for part in parts]
    report = model.gxp(data[:info['size']], *code)
    return dict(stage=info['stage'], sha256=info['sha256'], **report)


def captured_draw_programs(capture):
    from sgx_api import draw_programs, vertex_bindings

    programs = {}
    for scene in capture.document['scenes']:
        shaders = CapturedShaders(capture, scene, None)
        index = {int(row['program_cpu_address'], 16): ordinal for ordinal, row in enumerate(scene['programs'])}
        assert len(scene['vdm']) == 1
        primary = secondary = (0, 0)
        for command in scene['vdm'][0]['commands']:
            primary, secondary = vertex_bindings(command, primary, secondary)
            if command['kind'] != 'indexed_draw':
                continue
            for stage, info, _code, gxp, _ in draw_programs(shaders, command, primary, secondary, []):
                if gxp is not None and 'gxp' in gxp:
                    programs[scene['index'], command['draw_index'], stage.lower()] = dict(
                        sha256=gxp['gxp']['sha256'], scene=scene['index'],
                        program_index=index[int(gxp['program_cpu_address'], 16)],
                        gxp_cpu_address=info['gxp_cpu_address'])
    return programs


def captured_compiled_draw_programs(capture):
    """Index the captured primary/secondary code pairs in first-use order."""
    from sgx_api import vertex_bindings

    programs = {}
    indices = {'vertex': {}, 'fragment': {}}
    for scene in capture.document['scenes']:
        shaders = CapturedShaders(capture, scene, None)
        primary = secondary = (0, 0)
        for command in scene['vdm'][0]['commands']:
            primary, secondary = vertex_bindings(command, primary, secondary)
            if command['kind'] != 'indexed_draw':
                continue
            bindings = {'vertex': (primary, secondary)}
            if fragment := command['pipeline_state'].get('fragment_pds'):
                second, first = fragment_pds_bindings(int(word, 16) for word in fragment)
                bindings['fragment'] = first, second
            for stage, pair in bindings.items():
                launches = []
                try:
                    for binding in pair:
                        launch = shaders.launch(binding)
                        if launch is None:
                            break
                        info, code, _ = shaders.program(launch)
                        launches.append(dict(info, code_sha256=sha256(code).hexdigest()))
                except ValueError:
                    continue
                if len(launches) != 2:
                    continue
                identity = tuple((row['gpu_address'], row['code_sha256']) for row in launches)
                stage_indices = indices[stage]
                index = stage_indices.setdefault(identity, len(stage_indices))
                programs[scene['index'], command['draw_index'], stage] = dict(
                    program_index=index, primary=launches[0], secondary=launches[1])
    return programs


def native_shader_indices(stages, bindings):
    """Index API program pairs by the stock compiled-program version keys."""
    from sgx_memory_versions import memory_version_keys

    versions = memory_version_keys(stages)
    indices = {'vertex': {}, 'fragment': {}}
    output = {}
    for key, pair in bindings.items():
        programs = []
        for address, extent, texture_inputs, backing, (scene, request) in pair:
            programs.append((address, extent, texture_inputs, versions[scene][request], backing))
        identity = tuple(program[:-1] for program in programs)
        stage_indices = indices[key[2]]
        output[key] = stage_indices.setdefault(identity, len(stage_indices)), programs
    return output


def captured_native_draw_programs(capture):
    """Add the reconstructed native resource index and physical version keys."""
    from sgx_memory_feed import memory_feed

    stages, _, bindings = memory_feed(capture)
    native = native_shader_indices(stages, bindings)
    programs = captured_compiled_draw_programs(capture)
    if programs.keys() != native.keys():
        raise ValueError('Native shader bindings do not cover the captured draws')
    for key, (index, native_programs) in native.items():
        row = programs[key]
        for role, (gpu, extent, texture_inputs, version, available) in zip(('primary', 'secondary'), native_programs):
            program = row[role]
            if int(program['gpu_address'], 16) != gpu or version[1] != program['instructions'] * 8:
                raise ValueError('Captured code and native shader memory views disagree')
            cpu, size, values = version
            row[role] = dict(program, captured_backing_bytes=available, native_program_extent=extent,
                             native_texture_inputs=texture_inputs,
                             memory_version=dict(cpu_address=hex32(cpu), bytes=size, versions=values))
        row['program_index'] = index
    return programs


def gpu_shader_overview(draw_report, capture, order='duration', native_counts=None, identity='gxp'):
    """Aggregate draw timings for verified scene and draw layouts in a replay archive."""
    expected = replay_draw_counts(capture)
    compiled = identity in ('compiled', 'native')
    readers = {'gxp': captured_draw_programs, 'compiled': captured_compiled_draw_programs,
               'native': captured_native_draw_programs}
    programs = readers[identity](capture)
    frames, skipped = [], Counter()
    for frame in draw_report['frames']:
        draws = frame['draws']
        observed = native_counts.get((frame['epoch'], frame['pid'], frame['frame'])) if native_counts else None
        if not matches_replay_draws(draws, expected, observed):
            skipped['scene_layout_mismatch'] += 1
            continue
        if order == 'sdk-duration':
            draws = sorted(draws, key=lambda row: (row['scene'] is None, row['scene'], row['draw']))
        stage = 'vertex' if frame['stage'] == 'TA' else 'fragment'
        shaders = {}
        if compiled:
            timing = {(row['scene'], row['draw']): row for row in draws}
            draws = [timing.get((scene, draw), dict(scene=scene, draw=draw, duration_ticks=0, overlap_ticks=0))
                     for scene, count in sorted(expected.items()) for draw in range(count)]
        for draw in draws:
            scene, number = draw['scene'], draw['draw']
            program = programs.get((scene, number, stage))
            if program is None:
                skipped['program_unavailable'] += 1
                continue
            if compiled:
                key = program['program_index']
                fields = dict(program, observed_draws=0)
            else:
                key = program['gxp_cpu_address'], program['sha256']
                fields = dict(sha256=program['sha256'], bindings=[])
            row = shaders.setdefault(key, dict(fields, draws=[], duration_ticks=0, overlap_ticks=0,
                                                overlap_fraction=0.0))
            if compiled:
                row['observed_draws'] += bool(draw.get('window_indices', (scene, number) in timing))
            elif program not in row['bindings']:
                row['bindings'].append(program)
            row['draws'].append(dict(scene=scene, draw=number))
            row['duration_ticks'] += draw['duration_ticks']
            row['overlap_ticks'] += draw['overlap_ticks']
            if draw['duration_ticks']:
                row['overlap_fraction'] += draw['overlap_ticks'] / draw['duration_ticks']
        rows = list(shaders.values())
        for row in rows:
            row['duration_us'] = row['duration_ticks'] / draw_report['pa_mhz']
            row['overlap_us'] = row['overlap_ticks'] / draw_report['pa_mhz']
            row['overlap_fraction'] /= len(row['draws'])
            if not compiled:
                row['bindings'].sort(key=lambda item: (item['scene'], item['program_index']))
            row['draws'].sort(key=lambda item: (item['scene'], item['draw']))

        def index_key(row):
            if compiled:
                return row['program_index']
            return row['bindings'][0]['scene'], row['bindings'][0]['program_index']

        if order in ('index', 'sdk-duration'):
            rows.sort(key=index_key)
            if order == 'sdk-duration':
                sort_pmon_rows(rows, lambda row: -row['duration_ticks'])
        else:
            rows.sort(key=lambda row: (-row['duration_ticks'], row['program_index'] if compiled else row['sha256']))
        if rows:
            frames.append(dict({k: v for k, v in frame.items() if k != 'draws'}, shaders=rows))
    if not frames:
        raise ValueError('No sampled frame matches the captured scene layout and shader bindings')
    result = dict(pa_mhz=draw_report['pa_mhz'], sort=order, frames=frames, skipped=dict(skipped))
    if 'timing_scope' in draw_report:
        result['timing_scope'] = draw_report['timing_scope']
    if identity == 'native':
        result['identity_scope'] = 'captured program pairs with reconstructed native memory versions'
    elif compiled:
        result['identity_scope'] = 'captured primary and secondary code pairs in first-use order'
    if order == 'sdk-duration':
        result['sort_input'] = 'reported shaders in captured program index order'
    return result


class CapturedShaders:
    def __init__(self, capture, scene, model):
        self.memory = Memory(capture.data, scene)
        self.model = model
        self.metadata = {int(p['program_cpu_address'], 16): p for p in scene['programs']}
        pages = [capture.document['sections'][index]['raw_words'] for index in scene['sections']
                 if capture.document['sections'][index]['kind'] == 'usse_bases_raw']
        self.pages = [int(value, 16) for value in pages[0]] if pages and all(
            page == pages[0] for page in pages) else []
        self.program = lru_cache(maxsize=256)(self.program)
        self.launch = lru_cache(maxsize=512)(self.launch)
        self.metrics = lru_cache(maxsize=256)(self.metrics)

    def launch(self, binding):
        return pds_launch(self.memory, binding)

    def program(self, launch):
        page = launch & 15
        address, start, code, trailer = captured_shader(self.memory, self.pages, launch)
        details = dict(gpu_address=hex32(address), page=page, entry_page_offset=hex32(address - self.pages[page]),
                       range_gpu_address=hex32(start), instructions=len(code) // 8)
        if trailer is not None:
            program, link = trailer
            details['gxp_cpu_address'] = hex32(program)
            metadata = self.metadata.get(program)
            if metadata is not None:
                details.update(spill_bytes=metadata['spill_bytes'], parallel_mode=metadata['parallel_mode'])
            if link is not None:
                details['link_id'] = hex32(link)
        return details, code, trailer

    def metrics(self, stage, primary, secondary):
        info, primary_code, trailer = self.program(primary)
        output = dict(primary=info)
        if secondary is not None:
            output['secondary'], secondary_code, _ = self.program(secondary)
        else:
            output['secondary'], secondary_code = None, b''
        # Razor's API-program tooltip sums each bound program's spill words.
        output['spill_bytes'] = (info.get('spill_bytes', 0) +
                                 (output['secondary'] or {}).get('spill_bytes', 0)) & 0xffffffff
        if trailer is None or trailer[0] not in self.metadata:
            raise MissingMemory('The compiled shader has no matching captured program metadata')
        record = self.metadata[trailer[0]]
        if 'gxp' in record and record['gxp']['stage'] != stage:
            raise ValueError('Compiled shader stage disagrees with its captured GXP')
        metadata = [int(word, 16) for word in record['raw_words']]
        # SgxResourceUseProgram (1041B7F0) sets the compiled stream entry to
        # zero and forwards the DOUTU page-relative address separately.
        output.update(self.model.captured(metadata, primary_code, secondary_code, 0,
                                          int(info['entry_page_offset'], 16), stage == 'fragment'))
        return output

    def stage(self, stage, primary, secondary):
        try:
            first, second = self.launch(primary), self.launch(secondary)
            if first is None:
                return dict(available=False, reason=f'The recorded {stage} PDS does not launch USSE')
            return dict(available=True, **self.metrics(stage, first, second))
        except ValueError as error:
            return dict(available=False, reason=str(error))

    def draws(self, streams):
        for stream_index, stream in enumerate(streams):
            vertex_primary = vertex_secondary = (0, 0)
            for command in stream['commands']:
                if command['kind'] == 'pds_state' and not command['mte_emit']:
                    if command['secondary']:
                        vertex_secondary = pds_binding(command)
                    else:
                        vertex_primary = pds_binding(command)
                if command['kind'] != 'indexed_draw':
                    continue
                if 'pds_gpu_address' in command:
                    vertex_primary = pds_binding(command)
                vertex = self.stage('vertex', vertex_primary, vertex_secondary)
                fragment_pds = command['pipeline_state'].get('fragment_pds')
                if fragment_pds is None:
                    fragment = dict(available=False, reason='The draw has no captured fragment PDS state')
                else:
                    secondary, primary = fragment_pds_bindings(int(word, 16) for word in fragment_pds)
                    fragment = self.stage('fragment', primary, secondary)
                yield dict(stream=stream_index, draw=command['draw_index'], cpu_address=command['cpu_address'],
                           vertex=vertex, fragment=fragment)


def analyze_capture(model, data, with_draws=False):
    capture = Capture(data, vdm_limit=65536 if with_draws else 0)
    programs = []
    for scene, program, blob in capture.program_blobs:
        row = dict(scene=scene, cpu_address=program['program_cpu_address'],
                   spill_bytes=program['spill_bytes'])
        try:
            programs.append(dict(**row, available=True, **analyze_gxp(model, blob, program)))
        except ValueError as error:
            programs.append(dict(**row, available=False, reason=str(error)))
    for scene in capture.document['scenes']:
        programs.extend(dict(scene=scene['index'], cpu_address=program['program_cpu_address'],
                             spill_bytes=program['spill_bytes'], available=False, reason=program['gxp_error'])
                        for program in scene['programs'] if 'gxp_error' in program)
    result = dict(gxp_programs=programs)
    if with_draws:
        result['compiled_draws'] = [dict(scene=scene['index'], **draw)
                                    for scene in capture.document['scenes']
                                    for draw in CapturedShaders(capture, scene, model).draws(scene['vdm'])]
        result['vdm_errors'] = [dict(scene=scene['index'], stream=index, reason=stream['error'])
                                for scene in capture.document['scenes']
                                for index, stream in enumerate(scene['vdm']) if 'error' in stream]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('-v', '--version', '-version', action='version',
                        version='psp2shaderperf: SDK 3.5 build 13276 (Feb 27 2015)',
                        help='identify the supported standalone SDK utility')
    parser.add_argument('input', nargs='+', type=Path)
    engine = parser.add_mutually_exclusive_group(required=True)
    engine.add_argument('--sdk', type=Path, help='SDK 3.60 RazorShaderPerf.dll')
    engine.add_argument('--standalone-sdk', type=Path, help='SDK 3.570 x86 psp2shaderperf.dll for compiled GXP')
    parser.add_argument('--language', choices=('en', 'jp'), help='standalone SDK diagnostic language')
    parser.add_argument('--disasm', action='store_true', help='include standalone SDK disassembly')
    parser.add_argument('--symbols', action='store_true', help='include standalone SDK symbol and binding text')
    parser.add_argument('--stats', '-stats', action='store_true', help='include standalone SDK instruction statistics')
    parser.add_argument('--draws', action='store_true', help='also analyze compiled USSE by draw in SGX and GPU RZR')
    debug_source = parser.add_mutually_exclusive_group()
    debug_source.add_argument('--sdb', type=Path, metavar='FILE', help='attach one matching Cg debug database')
    debug_source.add_argument('--cachedir', type=Path, metavar='DIRECTORY',
                              help='find matching Cg debug databases in this compiler cache')
    parser.add_argument('--json', type=Path, help='write reports to a file instead of stdout')
    args = parser.parse_args()
    if args.sdb is not None and (len(args.input) != 1 or args.draws):
        parser.error('--sdb applies to one compiled GXP')
    if args.standalone_sdk is None and (args.language is not None or args.disasm or args.symbols or args.stats):
        parser.error('--language, --disasm, --symbols and --stats require --standalone-sdk')
    if args.standalone_sdk is not None and args.draws:
        parser.error('--draws requires --sdk')
    try:
        from shader_sdk import SDK_SHA256, ShaderModel
    except ModuleNotFoundError as error:
        if error.name != 'unicorn':
            raise
        parser.exit(1, 'Shader timing requires the optional Unicorn Python package\n')
    try:
        if args.standalone_sdk is not None:
            from shader_standalone import SDK_SHA256 as STANDALONE_SHA256, StandaloneShaderModel

            model = StandaloneShaderModel(args.standalone_sdk)
            label, fingerprint = 'PSP2 SDK 3.570 psp2shaderperf', STANDALONE_SHA256
        else:
            model = ShaderModel(args.sdk)
            label, fingerprint = 'PSP2 SDK 3.60 RazorShaderPerf', SDK_SHA256
        reports = []
        for path in args.input:
            data = path.read_bytes()
            if data.startswith(b'GXP\0'):
                if len(data) < 20:
                    raise ValueError('Truncated GXP program header')
                binary, source = struct.unpack_from('<2I', data, 12)
                debug = cache = None
                if args.sdb is not None:
                    from shader_debug import read_sdb

                    debug = read_sdb(args.sdb.read_bytes())
                    if (debug.get('binary_guid'), debug.get('source_guid')) != (hex32(binary), hex32(source)):
                        raise ValueError('SDB source or binary GUID differs from the GXP')
                elif args.cachedir is not None or args.standalone_sdk is not None:
                    from shader_debug import cached_sdb, standalone_cached_sdb

                    cache = (standalone_cached_sdb(path, args.cachedir, binary, source)
                             if args.standalone_sdk is not None else cached_sdb(args.cachedir, binary, source))
                    debug = cache.pop('database', None)
                if args.standalone_sdk is not None:
                    report = model.gxp(data, language=args.language or 'en', disasm=args.disasm, symbols=args.symbols,
                                       stats=args.stats, debug=debug)
                else:
                    report = analyze_gxp(model, data)
                if debug is not None:
                    report['shader_debug'] = debug
                if cache is not None and (cache['candidates'] or args.cachedir is not None):
                    report['shader_debug_cache'] = cache
            else:
                if args.standalone_sdk is not None:
                    raise ValueError('The standalone SDK analyzer requires compiled GXP files')
                if args.sdb is not None or args.cachedir is not None:
                    raise ValueError('The debug database options require compiled GXP files')
                report = analyze_capture(model, Document(data).sgx() if data.startswith(b'rzrA') else data, args.draws)
            reports.append(dict(file=str(path), **report))
        output = json.dumps(dict(model=label, model_sha256=fingerprint, reports=reports),
                            indent=2, allow_nan=False) + '\n'
        if args.json:
            args.json.write_text(output)
        else:
            print(output, end='')
    except (OSError, ValueError) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
