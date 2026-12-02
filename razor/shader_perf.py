#!/usr/bin/env python3
"""Analyze compiled shaders in saved GXP, SGX or GPU RZR files."""
import argparse
from collections import Counter
import errno
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
from shutil import which
import struct
import sys

from rzr import Document, cg_association_slot
from sdk_pmon_sort import sort_pmon_rows
from shader_analysis import NativeShaderModel, bindings, disassembly, fragment_inputs
from shader_debug import cached_sdb, disassembly_sources, read_sdb, standalone_cached_sdb
from shader_diagnostics import (ShaderDiagnostic, missing_repeated_usse_register_name, missing_usse_register_name,
                                unformatted_usse_listing_instruction, validate_gxp_version)
from shader_disassembly import align_captured_sources, captured_analysis_image, decode_operands, stock_source_labels
from sgx_capture import Capture, Memory, MissingMemory, inspect_gxp, matches_replay_draws, replay_draw_counts
from sgx_pds import fragment_pds_bindings, hex32, pds_binding, pds_launch
from usse import INSTRUCTION, captured_shader


STAT_LABELS = {
    'alu': ('alu', 'alu'),
    'memory': ('mem', 'mem'),
    'texture': ('tex', 'tex'),
    'float': ('floating point', '浮動小数点'),
    'integer': ('integer', '整数'),
    'pack': ('pack', 'パック'),
    'move': ('mov', 'mov'),
    'nop': ('nop', 'nop'),
}
WARNING_TEXT = {
    'register_spill': (
        'The program spills to memory. This will require {kilobytes}KB target memory and will '
        'significantly impact performance due to high memory contention.',
        'プログラムがメモリにスピルします。{kilobytes}KBのターゲットメモリが必要であり、'
        '大量のメモリ競合のせいでパフォーマンスに著しい影響が及ぼされます。 ',
    ),
    'dynamic_local_storage': (
        'The program dynamically indexes into local variables. This will have to be performed via memory '
        'transactions and require {kilobytes}KB target memory. Performance will be impacted significantly as a result.',
        'このプログラムは、ローカル変数の中で動的にインデックス化されます。この処理はメモリトランザクションを'
        '経由して実行する必要があり、{kilobytes}KBのターゲットメモリが必要です。その結果、パフォーマンスに'
        '著しい影響が及ぼされます。 ',
    ),
    'conditional_derivatives': (
        'The program calculates derivatives in a conditional path. This will require synchronisation between '
        'neighbouring threads and may impact performance negatively if flow diverges.',
        'このプログラムは、条件付きパスの中で導関数を計算します。隣接するスレッドでの同期が必要であり、'
        'フローが分岐する場合にはパフォーマンスに良くない影響を与える可能性があります。',
    ),
    'memory_operation_ratio': (
        'The program performs a large number of memory accesses compared with the amount of arithmetic. '
        'This is likely to cause heavy memory contention and may result in the shader core stalling.',
        'このプログラムは、算術演算の量と比較すると数多くのメモリアクセスを行います。'
        '大量のメモリ競合を引き起こしやすく、その結果、シェーダコアがストールする可能性があります。',
    ),
    'vertex_texcoord_alignment': (
        'One or multiple vertex outputs are misaligned due to a three coefficient TEXCOORD vertex output. '
        'This will lead to additional data movement instructions being generated. If only one three coefficient '
        'TEXCOORD output is present, assigning it the coordinate with the greatest index will allow the '
        'previous coordinates to be aligned.',
        '3個の係数を持つTEXCOORD頂点出力があるため、1つまたは複数の頂点出力がアラインされていません。'
        'このため、追加のデータ移動命令が生成されることになります。3個の係数を持つTEXCOORD出力が1つ'
        'しか存在しない場合には、最大のインデックスを持つ座標を出力に割り当てることで、'
        '先の座標をアラインさせることができます。',
    ),
    'captured_register_spill': ('The captured programs spill {bytes} bytes.',
                                'キャプチャされたプログラムのレジスタ退避領域は {bytes} バイトです。'),
}


def shader_error_text(error, language):
    return error.text(language) if isinstance(error, ShaderDiagnostic) else str(error)


def shader_warnings_text(warnings, language, *, complete):
    japanese = language == 'jp'
    lines = ['高水準分析：' if japanese else 'High level analysis:']
    if warnings:
        by_kind = {warning['kind']: warning for warning in warnings}
        for kind, text in WARNING_TEXT.items():
            if kind not in by_kind:
                continue
            warning = by_kind.pop(kind)
            kilobytes = warning.get('bytes', 0) // 1024
            message = text[japanese].format(kilobytes=kilobytes, **warning)
            lines.append(f'- {message}')
        lines.extend(f'- 警告: {kind}' if japanese else f'- Warning: {kind}' for kind in by_kind)
    elif complete:
        lines.append('警告はありません。' if japanese else 'No warnings.')
    else:
        lines.append('実施した検査では警告はありません。' if japanese else 'No warnings from the checks performed.')
    return '\n'.join(lines) + '\n'


def gxp_streams(data, info):
    parts = (info['code'][name] for name in ('primary', 'secondary'))
    return tuple(data[part['offset']:part['offset'] + part['bytes']] for part in parts)


def describe_shader(report, data, info, code, *, listing=False, symbols=False, stats=False,
                    debug=None, language='en', decoder=None, compiled=False, text=False,
                    standalone=False, legacy=False):
    if listing:
        if (standalone or legacy) and (any(
                missing_usse_register_name(low, high) or unformatted_usse_listing_instruction(low, high)
                for stream in code for low, high in INSTRUCTION.iter_unpack(stream))
                or (not compiled and any(missing_repeated_usse_register_name(stream) for stream in code))):
            raise ShaderDiagnostic('fatal_internal_error')
        image, sources = data, {}
        if compiled:
            if data is not None:
                if debug is not None:
                    sources = align_captured_sources(debug, gxp_streams(data, info), code, stock_listing=True)
                image = captured_analysis_image(data, *code) if decoder is not None else data
        elif debug is not None:
            sources = stock_source_labels(debug, code) if standalone or legacy else disassembly_sources(debug)
        sources = {key: value for key, value in sources.items()
                   if 0 <= key[0] < len(code) and 0 <= key[1] < len(code[key[0]]) // 8}
        operands, coverage = decode_operands(decoder, image, *code)
        report.update(disassembly=disassembly(*code, sources, language, operands),
                      operand_coverage=dict(coverage, source_annotations=len(sources)))
    if symbols:
        if data is None:
            report['bindings'] = dict(available=False, reason='No matching captured GXP')
        else:
            origin = 'matching captured GXP' if compiled else 'GXP program metadata'
            report['bindings'] = dict(available=True, source=origin, **bindings(data, info))
    if stats:
        statistics = report.get('stock_instruction_statistics', report['instruction_statistics'])
        if language == 'jp':
            lines = ['命令統計：', *(f'{jp}演算の数:{statistics[name]}' for name, (_, jp) in STAT_LABELS.items())]
        else:
            lines = ['Instruction statistics:',
                     *(f'Number of {en} ops: {statistics[name]}' for name, (en, _) in STAT_LABELS.items())]
        report['instruction_statistics_text'] = '\n'.join(lines) + '\n'
    if listing or stats or text:
        report['language'] = language
        report['performance_warnings_text'] = shader_warnings_text(
            report['performance_warnings'], language, complete=report['analysis_complete'])
        if 'stock_performance_warnings' in report:
            required = {'register_spill', 'dynamic_local_storage', 'memory_operation_ratio',
                        'conditional_derivatives'}
            if not compiled and info['stage'] == 'vertex':
                required.add('vertex_texcoord_alignment')
            complete = required.issubset(report['stock_warning_kinds_analyzed'])
            warnings = report['stock_performance_warnings']
            stock_text = shader_warnings_text(warnings, language, complete=complete)
            if standalone and complete and not warnings:
                stock_text += '\n'
            report['stock_performance_warnings_text'] = stock_text


def gxp_report(model, data, program=None):
    if data[:4] == b'GXP\0':
        validate_gxp_version(data)
    info = program['gxp'] if program is not None else inspect_gxp(data)
    data = data[:info['size']]
    code = gxp_streams(data, info)
    report = model.gxp(data, *code, info)
    return dict(stage=info['stage'], sha256=info['sha256'], **report), data, info, code


def analyze_gxp(model, data, program=None, **presentation):
    report, data, info, code = gxp_report(model, data, program)
    describe_shader(report, data, info, code, standalone=getattr(model, 'standalone', False), **presentation)
    return report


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


def captured_compiled_draw_programs(capture, *, first_frame_only=False):
    """Index the captured primary/secondary code pairs in first-use order."""
    from sgx_api import vertex_bindings
    from sgx_memory_feed import capture_scenes

    programs = {}
    indices = {'vertex': {}, 'fragment': {}}
    for scene in capture_scenes(capture, first_frame_only=first_frame_only):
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


def captured_native_draw_programs(capture, *, first_frame_only=False):
    """Add the reconstructed native resource index and physical version keys."""
    from sgx_memory_feed import memory_feed

    stages, _, bindings = memory_feed(capture, first_frame_only=first_frame_only)
    native = native_shader_indices(stages, bindings)
    programs = captured_compiled_draw_programs(capture, first_frame_only=first_frame_only)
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


def captured_native_program_guids(capture, programs=None):
    """Return first-frame resource GUIDs in the native compiled-program order."""
    from sgx_memory_feed import capture_scenes

    metadata = {scene['index']: {p['program_cpu_address']: p for p in scene['programs']}
                for scene in capture_scenes(capture, first_frame_only=True)}
    guids = {}
    if programs is None:
        programs = captured_native_draw_programs(capture, first_frame_only=True)
    for (scene, _, stage), program in programs.items():
        key = stage, program['program_index']
        if key in guids:
            continue
        # Try the primary metadata first, even if its GUID words are zero.
        records = metadata[scene]
        guids[key] = None
        for role in ('primary', 'secondary'):
            entry = records.get(program[role].get('gxp_cpu_address'))
            if entry is not None:
                guids[key] = entry['source_guid'], entry['binary_guid']
                break
    return guids


def embedded_draw_sources(capture, associations, selections=None):
    """Resolve original Cg associations within the first native frame."""
    versions = {row['version'] for row, _ in associations}
    if len(versions) > 1:
        raise ValueError('Cannot select a source from mixed RZR Cg association formats')
    selections = {} if selections is None else selections
    if selections and versions != {2}:
        raise ValueError('Cg association selection requires indexed RZR source records')
    legacy = versions == {1}
    selected, sources, warnings = {}, {}, []
    for index, (row, payload) in enumerate(associations):
        if legacy:
            key = row['stage'], (row.get('source_guid'), row.get('binary_guid'))
        else:
            key = row['stage'], row['program_index']
            if row['association_index'] != selections.get(key, 0):
                continue
        if key in selected:
            sources.pop(selected[key], None)
            selected[key] = None
            warnings.append(f"Ambiguous archived Cg source slot for {row['path']!r}")
            continue
        selected[key] = None
        if not payload:
            continue
        try:
            debug = read_sdb(payload)
        except ValueError as error:
            warnings.append(f"Cannot read archived Cg source {row['path']!r}: {error}")
            continue
        selected[key] = index
        sources[index] = row, debug, key in selections
    for (stage, program), ordinal in selections.items():
        if selected.get((stage, program)) is None:
            raise ValueError(f'No unique embedded Cg source for {stage} program {program} association {ordinal}')
    if not sources:
        return {}, {}, warnings

    programs = captured_native_draw_programs(capture, first_frame_only=True)
    guids = captured_native_program_guids(capture, programs) if legacy else {}
    bindings = {}
    for (scene, draw, stage), program in programs.items():
        program_index = program['program_index']
        identity = guids.get((stage, program_index)) if legacy else program_index
        if (source := selected.get((stage, identity))) is not None:
            bindings.setdefault(scene, {})[draw, stage] = source
    return bindings, sources, warnings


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
    def __init__(self, capture, scene, model, *, presentation=None, debug_programs=None,
                 archived_sources=None, archived_draw_sources=None):
        self.memory = Memory(capture.data, scene)
        self.model = model
        self.metadata = {int(p['program_cpu_address'], 16): p for p in scene['programs']}
        self.source_programs = {} if model is None else {
            int(p['program_cpu_address'], 16): blob for index, p, blob in capture.program_blobs
            if index == scene['index']
        }
        self.presentation = {} if presentation is None else presentation
        self.debug_programs = {} if debug_programs is None else debug_programs
        self.archived_sources = {} if archived_sources is None else archived_sources
        self.archived_draw_sources = {} if archived_draw_sources is None else archived_draw_sources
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

    def metrics(self, stage, primary, secondary, archived_source=None):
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
            raise ShaderDiagnostic('invalid_captured_shader_stage')
        metadata = [int(word, 16) for word in record['raw_words']]
        # A backward branch can place the beginning of the captured range
        # before the real entry of the PDS launch.
        entry = (int(info['gpu_address'], 16) - int(info['range_gpu_address'], 16)) // 4
        metrics = self.model.captured(metadata, primary_code, secondary_code, entry,
                                      int(info['entry_page_offset'], 16), stage == 'fragment')
        blob = self.source_programs.get(trailer[0])
        if stage == 'fragment' and blob is not None:
            try:
                inputs = fragment_inputs(blob)
            except ValueError as error:
                metrics['diagnostics'].append(shader_error_text(error, self.presentation.get('language', 'en')))
            else:
                metrics['texture_queries']['nondependent'] = sum(row['texture_query'] for row in inputs)
                metrics['texture_queries']['nondependent_basis'] = 'captured GXP varying descriptors'
        if 'performance_warnings' in metrics:
            metrics['warning_kinds_analyzed'].append('captured_register_spill')
            if output['spill_bytes']:
                metrics['performance_warnings'].append(dict(kind='captured_register_spill', bytes=output['spill_bytes']))
        if self.presentation:
            try:
                debug = self.debug_programs.get(trailer[0])
                if archived_source is not None and blob is not None:
                    association, embedded, chosen = self.archived_sources[archived_source]
                    if (chosen or debug is None) and guid_matches(blob, embedded):
                        debug = embedded
                        metrics['shader_debug_association'] = association
                describe_shader(metrics, blob, record.get('gxp'), (primary_code, secondary_code),
                                compiled=True, debug=debug, **self.presentation)
            except ValueError as error:
                metrics['diagnostics'].append(shader_error_text(error, self.presentation.get('language', 'en')))
        output.update(metrics)
        return output

    def stage(self, stage, primary, secondary, archived_source=None):
        try:
            first, second = self.launch(primary), self.launch(secondary)
            if first is None:
                return dict(available=False, reason=f'The recorded {stage} PDS does not launch USSE')
            return dict(available=True, **self.metrics(stage, first, second, archived_source))
        except ValueError as error:
            return dict(available=False, reason=shader_error_text(error, self.presentation.get('language', 'en')))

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
                draw = command['draw_index']
                vertex = self.stage('vertex', vertex_primary, vertex_secondary,
                                    self.archived_draw_sources.get((draw, 'vertex')))
                fragment_pds = command['pipeline_state'].get('fragment_pds')
                if fragment_pds is None:
                    fragment = dict(available=False, reason='The draw has no captured fragment PDS state')
                else:
                    secondary, primary = fragment_pds_bindings(int(word, 16) for word in fragment_pds)
                    fragment = self.stage('fragment', primary, secondary,
                                          self.archived_draw_sources.get((draw, 'fragment')))
                yield dict(stream=stream_index, draw=draw, cpu_address=command['cpu_address'],
                           vertex=vertex, fragment=fragment)


def shader_guids(data):
    if len(data) < 20:
        raise ShaderDiagnostic('truncated_gxp_header')
    return struct.unpack_from('<2I', data, 12)


def guid_matches(data, database):
    binary, source = shader_guids(data)
    return (database.get('binary_guid'), database.get('source_guid')) == (hex32(binary), hex32(source))


def analyze_capture(model, data, with_draws=False, *, presentation=None, database=None, cachedir=None,
                    cg_selections=None):
    archive = Document(data) if data[:4] == b'rzrA' else None
    presentation = {} if presentation is None else presentation
    if cg_selections and (archive is None or not with_draws or not presentation.get('listing')):
        raise ValueError('Cg association selection requires RZR input with --draws and --disasm')
    capture = Capture(archive.sgx() if archive is not None else data, vdm_limit=65536 if with_draws else 0)
    programs = []
    language = presentation.get('language', 'en')
    debug_programs = {}
    cache_by_guid = {}
    attached = False
    for scene, program, blob in capture.program_blobs:
        row = dict(scene=scene, cpu_address=program['program_cpu_address'],
                   spill_bytes=program['spill_bytes'])
        try:
            debug, cache = None, None
            if database is not None and guid_matches(blob, database):
                debug = database
                attached = True
            elif cachedir is not None:
                guids = shader_guids(blob)
                if guids not in cache_by_guid:
                    cache_by_guid[guids] = cached_sdb(cachedir, *guids)
                cache = dict(cache_by_guid[guids])
                debug = cache.pop('database', None)
            report = analyze_gxp(model, blob, program, debug=debug, **presentation)
            if debug is not None:
                report['shader_debug'] = debug
                debug_programs.setdefault(scene, {})[int(row['cpu_address'], 16)] = debug
            if cache is not None:
                report['shader_debug_cache'] = cache
            programs.append(dict(**row, available=True, **report))
        except ValueError as error:
            programs.append(dict(**row, available=False,
                                 reason=shader_error_text(error, language)))
    if database is not None and not attached:
        raise ShaderDiagnostic('capture_sdb_mismatch')
    programs.extend(dict(scene=scene, cpu_address=program['program_cpu_address'],
                         spill_bytes=program['spill_bytes'], available=False, reason=shader_error_text(error, language))
                    for scene, program, error in capture.program_errors)
    result = dict(gxp_programs=programs)
    if with_draws:
        archived_draws, archived_sources, warnings = {}, {}, []
        if archive is not None and presentation.get('listing'):
            try:
                associations = list(archive.cg_sources())
                if associations or cg_selections:
                    archived_draws, archived_sources, warnings = embedded_draw_sources(
                        capture, associations, cg_selections)
            except ValueError as error:
                if cg_selections:
                    raise
                warnings.append(str(error))
        if warnings:
            result['shader_debug_archive_warnings'] = warnings
        result['compiled_draws'] = [dict(scene=scene['index'], **draw)
                                    for scene in capture.document['scenes']
                                    for draw in CapturedShaders(capture, scene, model, presentation=presentation,
                                                                debug_programs=debug_programs.get(scene['index']),
                                                                archived_sources=archived_sources,
                                                                archived_draw_sources=archived_draws.get(scene['index'])
                                                                ).draws(scene['vdm'])]
        if cg_selections:
            used = {(stage, association['program_index'], association['association_index'])
                    for draw in result['compiled_draws'] for stage in ('vertex', 'fragment')
                    if (association := draw[stage].get('shader_debug_association')) is not None}
            for (stage, program), ordinal in cg_selections.items():
                if (stage, program, ordinal) not in used:
                    raise ValueError(f'No matching compiled draw for {stage} program {program} association {ordinal}')
        result['vdm_errors'] = [dict(scene=scene['index'], stream=index, reason=stream['error'])
                                for scene in capture.document['scenes']
                                for index, stream in enumerate(scene['vdm']) if 'error' in stream]
    return result


READ_ERRORS = {
    errno.ENOENT: ('no such file exists', '指定されたファイルは存在しません'),
    errno.ENOTDIR: ('the target path is invalid', 'ターゲットパスが無効です'),
    errno.EACCES: ('permission denied', '許可を求めるリクエストが拒否されました'),
    errno.EPERM: ('permission denied', '許可を求めるリクエストが拒否されました'),
    errno.EBUSY: ('device or resource busy', 'デバイスまたはリソースは使用中です'),
    errno.EROFS: ('read-only file system', 'ファイルシステムは読み取り専用です'),
    errno.ENAMETOOLONG: ('file name too long', 'ファイル名が長すぎます'),
    errno.EMFILE: ('too many open files', 'オープンされているファイルの数が多すぎます'),
    errno.EIO: ('error while reading file', 'ファイルの読み込み中にエラーが発生しました'),
    errno.EISDIR: ('path is a directory', 'パスはディレクトリです'),
}


def input_read_error(path, error):
    detail, japanese = READ_ERRORS.get(error.errno, (error.strerror, f'入出力エラー: {error.strerror}'))
    return ShaderDiagnostic('input_read_failed', path=path, detail=detail, detail_jp=japanese)


def read_shader_debug(path, *, standalone, language, source_schema=False):
    try:
        data = path.read_bytes()
    except OSError as error:
        if not standalone:
            raise input_read_error(path, error) from error
        kind = 'sdb_load_failed'
    else:
        try:
            return read_sdb(data, source_schema=source_schema)
        except ValueError as error:
            if not standalone:
                raise ShaderDiagnostic('sdb_invalid', path=path, detail=str(error)) from error
            kind = 'sdb_parse_failed'
    print(ShaderDiagnostic(kind, path=path).text(language), file=sys.stderr)
    return None


LEGACY_SHADER_VALUES = {'lang', 'sdb', 'cachedir'}
LEGACY_SHADER_SWITCHES = {'help', 'version', 'disasm', 'symbols', 'stats'}
LEGACY_SHADER_ALIASES = {'-h': 'help', '-v': 'version', '--standalone': 'standalone'}
VERSION_TEXT = 'shader_perf: native USSE analysis'
LEGACY_SHADER_HELP = (
    ('-h / -help', 'Show usage.', '使いかたを表示します。'),
    ('-v / -version', 'Show the analyzer version.', '解析ツールのバージョンを表示します。'),
    ('-lang {en,jp}', 'Select the report language.', 'レポートの言語を選択します。'),
    ('-disasm', 'Include USSE instructions.', 'USSE 命令の逆アセンブリを出力します。'),
    ('-symbols', 'Include shader symbols.', 'シェーダーのシンボルを出力します。'),
    ('-stats', 'Include instruction statistics.', '命令の統計を出力します。'),
    ('-sdb FILE', 'Load shader debug information.', 'シェーダーのデバッグ情報を読み込みます。'),
    ('-cachedir DIRECTORY', 'Search for shader debug information.', 'シェーダーのデバッグ情報を検索します。'),
)


def legacy_shader_option(argument):
    if argument in LEGACY_SHADER_ALIASES:
        return LEGACY_SHADER_ALIASES[argument]
    if not argument.startswith('-'):
        return None
    option = argument[2:] if argument.startswith('--') else argument[1:]
    return option if option in LEGACY_SHADER_VALUES or option in LEGACY_SHADER_SWITCHES else None


def uses_legacy_shader_arguments(arguments, native_options):
    """Select the legacy grammar unless the invocation uses a native extension."""
    has_language = False
    remaining = iter(arguments)
    for argument in remaining:
        option = legacy_shader_option(argument)
        if option in LEGACY_SHADER_VALUES:
            has_language = has_language or option == 'lang'
            next(remaining, None)
        elif option is None and argument.startswith('-'):
            name, attached, _ = argument.partition('=')
            if argument == '--' or any(flag.startswith(name) for flag in native_options):
                return False
            if attached and legacy_shader_option(name) is not None:
                return False
    return has_language


class ShaderArgumentParser(argparse.ArgumentParser):
    def legacy_help(self, language, exit_code):
        japanese = language == 'jp'
        usage = '使用方法:' if japanese else 'usage:'
        print(f'{usage} {self.prog} -lang {{en,jp}} [options] input.gxp')
        print()
        for option, english, translated in LEGACY_SHADER_HELP:
            print(f'  {option:22} {translated if japanese else english}')
        print()
        print('拡張オプションは -lang を付けずに --help で表示できます。' if japanese
              else 'Use --help without -lang to list the extended options.')
        self.exit(exit_code)

    def legacy_arguments(self, arguments):
        language = 'en'
        flags = []
        values = {}
        filename = None
        version = False
        error = None
        remaining = iter(arguments)
        for argument in remaining:
            option = legacy_shader_option(argument)
            if option in LEGACY_SHADER_VALUES:
                value = next(remaining, None)
                if value is None:
                    error = ShaderDiagnostic('missing_option_value', option=argument)
                    break
                if option == 'lang':
                    if value not in ('en', 'jp'):
                        error = ShaderDiagnostic('invalid_language', value=value)
                        break
                    language = value
                else:
                    values[option] = value
            elif option == 'help':
                self.legacy_help(language, 0)
            elif option == 'version':
                version = True
            elif option is not None:
                flags.append('--' + option)
            elif argument.startswith('-'):
                error = ShaderDiagnostic('invalid_option', option=argument)
                break
            elif filename is None:
                filename = argument
            else:
                error = ShaderDiagnostic('too_many_inputs', file=argument)
                break
        if error is not None:
            print(error.text(language), file=sys.stderr)
        if version:
            print(VERSION_TEXT)
            self.exit(0)
        if error is not None:
            self.exit(1)
        if filename is None:
            self.legacy_help(language, 1)

        # The original resolves an explicit SDB before any cache directory.
        debug_option = 'sdb' if 'sdb' in values else 'cachedir'
        empty_sdb = values.get('sdb') == ''
        if debug_option in values and not empty_sdb:
            flags.append(f'--{debug_option}={values[debug_option]}')
        return [*flags, f'--language={language}', '--', filename], empty_sdb

    def parse_args(self, args=None, namespace=None):
        arguments = sys.argv[1:] if args is None else list(args)
        legacy = uses_legacy_shader_arguments(arguments, self._option_string_actions)
        empty_sdb = False
        if legacy:
            arguments, empty_sdb = self.legacy_arguments(arguments)
        namespace = argparse.Namespace() if namespace is None else namespace
        try:
            parsed, remaining = self.parse_known_args(arguments, namespace)
        except ShaderDiagnostic as error:
            self.exit(1, error.text(namespace.language or 'en') + '\n')
        if remaining:
            if remaining[0].startswith('-'):
                error = ShaderDiagnostic('invalid_option', option=remaining[0])
                self.exit(1, error.text(parsed.language or 'en') + '\n')
            self.error(f'unrecognized arguments: {" ".join(remaining)}')
        parsed.legacy = legacy
        parsed.empty_legacy_sdb = empty_sdb
        return parsed


class SetShaderOption(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        error = None
        if value is None:
            error = ShaderDiagnostic('missing_option_value', option=option_string)
        elif self.dest == 'language' and value not in ('en', 'jp'):
            error = ShaderDiagnostic('invalid_language', value=value)
        if error is not None:
            raise error
        setattr(namespace, self.dest, value)


def main():
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, 'reconfigure'):
            try:
                stream.reconfigure(encoding='utf-8')
            except (OSError, ValueError):
                pass
    parser = ShaderArgumentParser(description=__doc__)
    parser.add_argument('-help', action='help', help=argparse.SUPPRESS)
    parser.add_argument('-v', '--version', '-version', action='version',
                        version=VERSION_TEXT,
                        help='identify the shader analyzer')
    parser.add_argument('input', nargs='+', type=Path)
    parser.add_argument('--standalone', action='store_true', help='use standalone register accounting for compiled GXP')
    parser.add_argument('--language', '-lang', nargs='?', action=SetShaderOption, metavar='{en,jp}',
                        help='language for report text (default: en)')
    parser.add_argument('--disasm', '-disasm', action='store_true',
                        help='include USSE instructions and available decoded operands')
    parser.add_argument('--disassembler', type=Path, metavar='FILE', help='Vita3K gxp_disasm executable for operand decoding')
    parser.add_argument('--symbols', '-symbols', action='store_true', help='include GXP symbol names and binding metadata')
    parser.add_argument('--stats', '-stats', action='store_true', help='include a text summary of GXP instruction counts')
    parser.add_argument('--draws', action='store_true', help='also analyze compiled USSE by draw in SGX and GPU RZR')
    parser.add_argument('--cg-association', nargs=3, action='append', default=[],
                        metavar=('STAGE', 'PROGRAM', 'ASSOCIATION'),
                        help='select an embedded RZR Cg source ordinal for a native compiled program')
    debug_source = parser.add_mutually_exclusive_group()
    debug_source.add_argument('--sdb', '-sdb', type=Path, nargs='?', action=SetShaderOption, metavar='FILE',
                              help='attach a debug database to matching GXP programs')
    debug_source.add_argument('--cachedir', '-cachedir', type=Path, nargs='?', action=SetShaderOption, metavar='DIRECTORY',
                              help='find matching Cg debug databases in this compiler cache')
    parser.add_argument('--json', type=Path, help='write reports to a file instead of stdout')
    args = parser.parse_args()
    if args.sdb is not None and len(args.input) != 1:
        parser.error('--sdb applies to one input file')
    if args.standalone and args.draws:
        parser.error('--standalone applies to compiled GXP, not captured draws')
    if args.disassembler is not None and not args.disasm:
        parser.error('--disassembler requires --disasm')
    if args.cg_association and (len(args.input) != 1 or not args.draws or not args.disasm):
        parser.error('--cg-association requires one GPU RZR input with --draws and --disasm')
    cg_selections = {}
    for item in args.cg_association:
        try:
            stage, program, ordinal = cg_association_slot(*item)
        except ValueError as error:
            parser.error(str(error))
        key = stage, program
        if key in cg_selections:
            parser.error(f'Select one Cg association for {stage} program {program}')
        cg_selections[key] = ordinal
    model = NativeShaderModel(args.standalone)
    language = args.language or 'en'
    legacy_debug = args.standalone or args.legacy
    try:
        decoder = None
        if args.disasm:
            decoder = args.disassembler.resolve() if args.disassembler is not None else which('gxp_disasm')
        text = args.language is not None or args.standalone
        presentation = dict(listing=args.disasm, symbols=args.symbols, stats=args.stats, language=language,
                            decoder=decoder, text=text) if args.disasm or args.symbols or args.stats or text else {}
        reports = []
        for path in args.input:
            try:
                data = path.read_bytes()
            except OSError as error:
                raise input_read_error(path, error) from error
            gxp = data.startswith(b'GXP\0')
            if cg_selections and data[:4] != b'rzrA':
                parser.error('--cg-association requires GPU RZR input')
            if not gxp and (legacy_debug or path.suffix.lower() == '.gxp'):
                raise ShaderDiagnostic('invalid_gxp_file', path=path)
            if gxp:
                report, data, info, code = gxp_report(model, data)
            database = (read_shader_debug(args.sdb, standalone=legacy_debug, language=language,
                                          source_schema=args.legacy)
                        if args.sdb is not None else None)
            if gxp:
                binary, source = shader_guids(data)
                debug = cache = None
                if database is not None:
                    if not guid_matches(data, database):
                        raise ShaderDiagnostic('gxp_sdb_mismatch')
                    debug = database
                elif args.sdb is None and not args.empty_legacy_sdb and (args.cachedir is not None or legacy_debug):
                    cache = (standalone_cached_sdb(path, args.cachedir, binary, source, source_schema=args.legacy)
                             if legacy_debug else cached_sdb(args.cachedir, binary, source))
                    debug = cache.pop('database', None)
                    if args.legacy and len(cache['candidates']) == 1:
                        candidate, = cache['candidates']
                        if 'diagnostic' in candidate:
                            warning = ShaderDiagnostic(candidate['diagnostic'], path=candidate['file'])
                            print(warning.text(language), file=sys.stderr)
                describe_shader(report, data, info, code, debug=debug, standalone=args.standalone,
                                legacy=args.legacy, **presentation)
                if debug is not None:
                    report['shader_debug'] = debug
                if cache is not None and (cache['candidates'] or args.cachedir is not None):
                    report['shader_debug_cache'] = cache
            else:
                report = analyze_capture(model, data, args.draws, presentation=presentation, database=database,
                                         cachedir=args.cachedir, cg_selections=cg_selections)
            reports.append(dict(file=str(path), **report))
        output = json.dumps(dict(model='native USSE', register_accounting='standalone' if args.standalone else 'capture',
                                 reports=reports),
                            indent=2, allow_nan=False) + '\n'
        if args.json:
            try:
                args.json.write_text(output, encoding='utf-8')
            except OSError as error:
                raise ShaderDiagnostic('output_write_failed', path=args.json, detail=error.strerror) from error
        else:
            print(output, end='')
    except (OSError, ValueError) as error:
        parser.exit(1, f'{shader_error_text(error, language)}\n')


if __name__ == '__main__':
    main()
