#!/usr/bin/env python3
"""Save native Razor GPU RZR documents and edit their embedded replay traces."""

import argparse
from contextlib import ExitStack
import mmap
import os
from pathlib import Path
import struct
from tempfile import NamedTemporaryFile
import time

from metrics import GROUPS
from pmon import read_pmon
from rzr import (CG_ASSOCIATIONS_V1, CG_ASSOCIATIONS_V2, CG_DEBUG_DATA, CG_DESCRIPTOR_V2, CG_FILENAME,
                 FILE, FILETIME_EPOCH, GPU, GPU_FRAGMENT_SELECTION, GPU_FRAME, GPU_PMON, GPU_REPLAY_DATA,
                 GPU_REPLAY_FIRST, GPU_REPLAY_HEADER, GPU_REPLAY_INFO, GPU_REPLAY_LIMIT,
                 GPU_REPLAY_LIST, GPU_REPLAY_METADATA, GPU_SHADER_SELECTION, GPU_TRACE, GPU_TRACE_DATA, GPU_TRACE_RAW,
                 GPU_VERTEX_SELECTION, HEAP, SGX, DataStore, Document, cg_association_slot, chunk, document_header,
                 document_metadata)
from sgx_capture import sections
from shader_debug import read_sdb, sdb_xml


def capture_source(store, tag, filetime):
    return chunk(tag, store.value(0x81206001, struct.pack('<QQ', 0, filetime)),
                 store.wide(0x81206002, ''))


def trace_data(store, pmon, config, metadata):
    # PSP2Razor 101D5C90 stores its model header, optional vectors,
    # and the complete original PMON file. Flag zero selects plain metadata.
    header = struct.pack('<5I156x', 176, 1, 0, config['mode'], metadata['buffer_limit'])
    return chunk(GPU_TRACE_DATA,
                 chunk(0x01401001, store.value(0x81401002, header)),
                 chunk(GPU_SHADER_SELECTION, store.value(GPU_FRAGMENT_SELECTION, b''),
                       store.value(GPU_VERTEX_SELECTION, b'')),
                 chunk(GPU_TRACE_RAW, store.value(GPU_PMON, pmon)))


def replay_group(selectors):
    # PSP2Razor 101CAFD0 compares core 0's selector bytes, without checking
    # other cores or the counted masks. The last case is its legacy group 45.
    groups, bits = selectors['groups'], selectors['bits']
    for group in GROUPS:
        if group['hw_groups'] == groups and group['hw_bits'] == bits:
            return group['id']
    if (groups == [0, 17, 17, 75, 77, 79, 71, 44]
            and bits == [0, 16, 24, 14, 16, 7, 4, 20]):
        return 45
    return -1


def replay_slot(store, index, replay_id, pmon, filetime):
    config, metadata, _ = read_pmon(pmon)
    group = replay_group(config['hw_selectors'][0])
    descriptor = store.value(GPU_REPLAY_METADATA, struct.pack('<2i8x', replay_id, group))
    return chunk(GPU_REPLAY_FIRST + index, chunk(GPU_REPLAY_INFO, descriptor),
                 chunk(GPU_REPLAY_HEADER, document_metadata(store, filetime)),
                 chunk(GPU_REPLAY_DATA, capture_source(store, 0x01206000, filetime),
                       trace_data(store, pmon, config, metadata)))


def replay_list(store, filetime, traces):
    if not traces:
        return b''
    slots = (replay_slot(store, index, index, pmon, filetime) for index, pmon in enumerate(traces))
    return chunk(GPU_REPLAY_LIST, *slots)


def assemble(store, *roots):
    heap = store.encode()
    return b''.join((FILE.pack(b'rzrA', sum(map(len, roots)) + len(heap)), *roots, heap))


def standalone_trace(pmon, filetime):
    config, metadata, _ = read_pmon(pmon)
    store = DataStore()
    header = document_header(store, filetime)
    trace = chunk(GPU_TRACE, capture_source(store, 0x01206000, filetime),
                  trace_data(store, pmon, config, metadata))
    return assemble(store, header, trace)


def check_snapshot(sgx):
    entries = sections(sgx)
    first = next(entries, None)
    if (first is None or first[1] & 0xff != 0 or len(first[2]) != 4
            or struct.unpack('<I', first[2])[0] != 2):
        raise ValueError('Expected a Sony Razor v2 SGX snapshot')
    footer = False
    for _, tag, payload in entries:
        if footer:
            raise ValueError('Bytes after the SGX file footer')
        if tag & 0xff == 7:
            if payload:
                raise ValueError('Invalid SGX file footer')
            footer = True
    if not footer:
        raise ValueError('Missing SGX file footer')


def cg_records(store, associations):
    records = []
    for stage, program, ordinal, name, xml in associations:
        flags = int(stage == 'fragment') | (2 if xml is None else 0)
        descriptor = struct.pack('<IIH2x', flags, program, ordinal)
        data = bytes(4) if xml is None else xml + b'\0'
        records.extend((store.value(CG_DESCRIPTOR_V2, descriptor),
                        store.value(CG_FILENAME, name.encode('utf-8') + b'\0'),
                        store.value(CG_DEBUG_DATA, data)))
    return records


def snapshot_archive(sgx, traces, filetime, associations=()):
    check_snapshot(sgx)
    if len(traces) > GPU_REPLAY_LIMIT:
        raise ValueError(f'Razor supports at most {GPU_REPLAY_LIMIT} embedded replay traces')
    store = DataStore()
    header = document_header(store, filetime)
    debug = chunk(CG_ASSOCIATIONS_V2, *cg_records(store, associations)) if associations else b''
    capture = chunk(GPU, capture_source(store, 0x01306000, filetime),
                    chunk(GPU_FRAME, store.value(SGX, sgx)), debug, replay_list(store, filetime, traces))
    return assemble(store, header, capture)


def copy_record(document, store, record, tag=None, depth=0):
    if depth > 16:
        raise ValueError('RZR document exceeds the supported index depth')
    wire_tag = record.tag if tag is None else tag
    if record.container:
        parts = tuple(copy_record(document, store, child, depth=depth + 1)
                      for child in document.children(record))
    else:
        parts = document.parts(record)
    return store.value_parts(wire_tag, parts) if record.reference else chunk(wire_tag, *parts)


def upgrade_legacy_cg(document, store, section):
    from sgx_capture import Capture
    from shader_perf import captured_native_program_guids

    sources = list(document.cg_sources())
    if not sources:
        return [], set()
    targets = {}
    for (stage, program), guid in captured_native_program_guids(Capture(document.sgx())).items():
        if guid is not None:
            targets.setdefault((stage, *guid), []).append(program)
    records = iter(document.children(section))
    upgraded, slots = [], set()
    for source, _ in sources:
        next(records)  # The legacy index is diagnostic only.
        filename, debug = next(records), next(records)
        stage = source['stage']
        matches = targets.get((stage, source.get('source_guid'), source.get('binary_guid')))
        if not matches:
            raise ValueError(f'Cannot resolve legacy Cg association {source["path"]!r} by stage and GUIDs')
        path_record = copy_record(document, store, filename)
        debug_record = copy_record(document, store, debug)
        for program in matches:
            slot = stage, program, 0
            if slot in slots:
                raise ValueError('Multiple legacy Cg associations resolve to the same native slot')
            slots.add(slot)
            descriptor = struct.pack('<IIH2x', int(stage == 'fragment'), program, 0)
            upgraded.extend((store.value(CG_DESCRIPTOR_V2, descriptor), path_record, debug_record))
    return upgraded, slots


def edit_archive(document, traces, removed, filetime, associations=(), *, clear_sources=False):
    gpu = document.find(GPU)
    if gpu is None:
        if traces or removed or associations or clear_sources or document.find(GPU_TRACE) is None:
            raise ValueError('Embedded replay traces and Cg associations require a native GPU snapshot archive')
        return document.data
    if not (traces or removed or associations or clear_sources):
        return document.data
    if (traces or associations) and not any(entry.tag == SGX for entry in document.walk([gpu])):
        raise ValueError('Embedded replay traces and Cg associations require an SGX snapshot')
    gpu_records = list(document.children(gpu))
    cg_tags = (CG_ASSOCIATIONS_V1, CG_ASSOCIATIONS_V2)
    if associations and not clear_sources and sum(entry.tag in cg_tags for entry in gpu_records) > 1:
        raise ValueError('Multiple Cg association lists')
    groups = [entry for entry in gpu_records if entry.tag == GPU_REPLAY_LIST]
    if len(groups) > 1:
        raise ValueError('Multiple GPU replay trace lists')
    slots, other = {}, []
    for entry in document.children(groups[0]) if groups else ():
        index = entry.tag - GPU_REPLAY_FIRST
        if 0 <= index < GPU_REPLAY_LIMIT:
            if index in slots:
                raise ValueError(f'Repeated GPU replay slot {index}')
            slots[index] = entry
        else:
            other.append(entry)
    if set(slots) != set(range(len(slots))):
        raise ValueError('GPU replay slots are not contiguous')
    if removed - slots.keys():
        raise ValueError(f'GPU replay slot {min(removed - slots.keys())} does not exist')
    retained = [entry for index, entry in sorted(slots.items()) if index not in removed]
    if len(retained) + len(traces) > GPU_REPLAY_LIMIT:
        raise ValueError(f'Razor supports at most {GPU_REPLAY_LIMIT} embedded replay traces')
    store = DataStore()
    updated_slots = [copy_record(document, store, entry, GPU_REPLAY_FIRST + index)
                     for index, entry in enumerate(retained)]
    if traces:
        # Stock Razor allocates one above the highest retained ID, independent
        # of the contiguous wire slot numbers used for the archive index.
        next_id = max([-1] + [document.replay_selection(entry)[0] for entry in retained]) + 1
        if next_id + len(traces) > 1 << 31:
            raise ValueError('Razor replay IDs exceed the signed 32-bit range')
        updated_slots.extend(replay_slot(store, len(retained) + index, next_id + index, data, filetime)
                             for index, data in enumerate(traces))
    updated_slots.extend(copy_record(document, store, entry) for entry in other)
    replacement = chunk(GPU_REPLAY_LIST, *updated_slots) if updated_slots else b''
    children = []
    association_added = False
    for entry in gpu_records:
        if entry.tag == GPU_REPLAY_LIST:
            children.append(replacement)
        elif clear_sources and entry.tag in cg_tags:
            continue
        elif associations and entry.tag in cg_tags:
            if entry.tag == CG_ASSOCIATIONS_V1:
                records, existing = upgrade_legacy_cg(document, store, entry)
            else:
                existing = {(row['stage'], row['program_index'], row['association_index'])
                            for row, _ in document.cg_sources()}
                records = [copy_record(document, store, row) for row in document.children(entry)]
            if any(tuple(source[:3]) in existing for source in associations):
                raise ValueError('A Cg association with the same stage, program and index already exists')
            children.append(chunk(CG_ASSOCIATIONS_V2, *records, *cg_records(store, associations)))
            association_added = True
        else:
            children.append(copy_record(document, store, entry))
    if not groups:
        children.append(replacement)
    if associations and not association_added:
        children.append(chunk(CG_ASSOCIATIONS_V2, *cg_records(store, associations)))
    roots = [chunk(GPU, *children) if entry == gpu else copy_record(document, store, entry)
             for entry in document.index if entry.tag != HEAP]
    return assemble(store, *roots)


def cg_inputs(arguments, references=()):
    associations, seen = [], set()
    entries = [(entry, False) for entry in arguments] + [(entry, True) for entry in references]
    for (stage, program, ordinal, filename), path_only in entries:
        slot = cg_association_slot(stage, program, ordinal)
        if slot in seen:
            raise ValueError('Duplicate requested Cg association')
        seen.add(slot)
        if path_only:
            if not filename or '\0' in filename:
                raise ValueError('Cg source reference requires a nonempty NUL-free path')
            associations.append((*slot, filename, None))
            continue
        file = Path(filename)
        xml = sdb_xml(file.read_bytes())
        read_sdb(xml)
        if b'\0' in xml:
            raise ValueError('The native RZR stores Cg debug XML as a NUL-terminated byte string')
        associations.append((*slot, file.name, xml))
    return associations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path, help='native PMON, SGX or GPU RZR')
    parser.add_argument('output', type=Path, help='new GPU RZR file')
    parser.add_argument('--replay-trace', type=Path, action='append', default=[], metavar='PMON',
                        help='attach a PMON recorded while replaying this snapshot')
    parser.add_argument('--drop-replay', type=int, action='append', default=[], metavar='SLOT',
                        help='omit a zero-based replay slot from the new archive')
    parser.add_argument('--cg-sdb', action='append', nargs=4, default=[],
                        metavar=('STAGE', 'PROGRAM', 'ASSOCIATION', 'SDB'),
                        help='write indexed Cg debug data for a native program and association ID')
    parser.add_argument('--cg-reference', action='append', nargs=4, default=[],
                        metavar=('STAGE', 'PROGRAM', 'ASSOCIATION', 'SOURCE_PATH'),
                        help='write an indexed Cg source path without embedding the file')
    parser.add_argument('--clear-cg-sources', action='store_true',
                        help='omit existing Cg source associations from the new archive')
    args = parser.parse_args()
    filetime = FILETIME_EPOCH + time.time_ns() // 100
    with ExitStack() as stack:
        def map_input(path):
            source = stack.enter_context(path.open('rb'))
            return stack.enter_context(mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ))

        source = map_input(args.capture)
        traces = [map_input(path) for path in args.replay_trace]
        associations = cg_inputs(args.cg_sdb, args.cg_reference)
        if source[:4] == b'PMON':
            if traces or args.drop_replay or associations or args.clear_cg_sources:
                raise ValueError('Replay slots and Cg sources require a native GPU snapshot')
            archive = standalone_trace(source, filetime)
        elif source[:4] == b'rzrA':
            archive = edit_archive(Document(source), traces, set(args.drop_replay), filetime, associations,
                                   clear_sources=args.clear_cg_sources)
        else:
            if args.drop_replay:
                raise ValueError('--drop-replay requires an existing GPU RZR')
            if args.clear_cg_sources:
                raise ValueError('--clear-cg-sources requires an existing GPU RZR')
            archive = snapshot_archive(source, traces, filetime, associations)
        with NamedTemporaryFile(dir=args.output.parent, prefix='.gpu-rzr-') as staged:
            staged.write(archive)
            staged.flush()
            os.link(staged.name, args.output)
    print(f'Wrote {args.output}')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(f'gpu_rzr: {error}') from error
