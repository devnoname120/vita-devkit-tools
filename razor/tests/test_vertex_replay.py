import shutil
import struct
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from geometry import decode_vertex_output, mesh_obj, pair_vertex_inputs, position_xyz, primitive_records, vertex_varyings
from rep import NO_HANDLE, NULL_ADDRESS, read_rep
from rep_compile import build_replay
from replay import main as start_replay
from replay import replay_draws, tracked_draw_mask
from rzr import FILE, GPU, SGX, chunk
from sgx_capture import Capture, sections as sgx_sections


class VertexVaryings(unittest.TestCase):
    def test_vertex_pairs_use_instance_and_vertex_indices_separately(self):
        records = [dict(instance_index=instance, vertex_index=index, as_float32=[0])
                   for instance in (0, 1) for index in (5, 6)]
        base = dict(stream=0, primary_register=0, available=True, format='f32', index_source='vertex',
                    first_element=5, last_element=6, stride=0, values=[[1.0]])
        instanced = dict(base, stream=1, primary_register=4, index_source='instance',
                         first_element=0, last_element=1, stride=4, values=[[0.25], [0.75]])
        paired = list(pair_vertex_inputs(records, (base, instanced)))
        self.assertEqual([row['inputs'][0]['element_index'] for row in paired], [5, 6, 5, 6])
        self.assertEqual([row['inputs'][0]['values'] for row in paired], [[1.0]] * 4)
        self.assertEqual([row['inputs'][1]['values'] for row in paired], [[0.25], [0.25], [0.75], [0.75]])

    def test_mesh_preserves_strip_winding_instances_and_native_edge_flags(self):
        strip = dict(index_buffer_count=4, count=8, primitive_code=3)
        rows = list(primitive_records(strip, [7, 8, 9, 10]))
        self.assertEqual([(row['instance_index'], row['vertex_indices']) for row in rows],
                         [(0, [7, 8, 9]), (0, [9, 8, 10]), (1, [7, 8, 9]), (1, [9, 8, 10])])
        edges = list(primitive_records(dict(strip, count=4, primitive_code=5), [7, 8, 9, 0x500]))
        coords = {7: (0, 0, 0), 8: (1, 0, 0), 9: (0, 1, 0)}
        obj = mesh_obj(edges, lambda instance, index: coords[index]).splitlines()
        self.assertEqual(obj[-2:], ['l 1 2', 'l 3 1'])
        with self.assertRaisesRegex(ValueError, 'splits'):
            list(primitive_records(dict(strip, primitive_code=0), [7, 8, 9, 10]))

    def test_mesh_omits_zero_area_faces_and_handles_w_projection(self):
        rows = list(primitive_records(dict(index_buffer_count=3, count=3, primitive_code=0), [7, 8, 9]))
        self.assertFalse(mesh_obj(rows, lambda instance, index: (index, 0, 0)))
        self.assertIn('f 1 2 3', mesh_obj(rows, lambda instance, index: (index, 0, 0),
                                           include_degenerate=True))
        self.assertEqual(position_xyz((2, 4, 6, 2), True), (1, 2, 3))
        self.assertEqual(position_xyz((2, 4, 6, 0), True, allow_zero_w=True), (2, 4, 6))
        with self.assertRaisesRegex(ValueError, 'W equal to zero'):
            position_xyz((2, 4, 6, 0), True)

    def test_native_vertex_varying_order_and_fog_padding(self):
        draw = dict(output_register_words=16, pipeline_state={
            'vertex_outputs': ['0x1b01'], 'texcoord_outputs': ['0x5'],
        })
        columns = vertex_varyings(draw)
        self.assertEqual(columns[:4], [(f'POSITION.{name}', index) for index, name in enumerate('xyzw')])
        self.assertEqual(columns[8:], [('TEXCOORD0.u', 10), ('TEXCOORD0.v', 11), ('TEXCOORD0.t', 12),
                                       ('FOG', 8), ('PSIZE', 13), ('CLIPRESULT0', 14)])
        draw['output_register_words'] = 12
        with self.assertRaisesRegex(ValueError, 'output stride'):
            vertex_varyings(draw)


def instanced_capture(*, index_32=False, indirect_uniform=False, crossing_shader=(), empty=False):
    def section(tag, *words):
        return struct.pack(f'<{len(words) + 2}I', 0x801a2b00 | tag, 4 * (len(words) + 2), *words)

    base = 0x60200000
    memory = bytearray(0x5000 if crossing_shader else 0x1000)
    # Two draws share one PDS and USSE. The last instance uses two indices.
    command = (0x81c00005, base + 0x40, int(index_32) << 24, 3, (base + 0x80) >> 4,
               0x03800303 if index_32 else 0x03800301)
    second = (command[0], base + 0x50, *command[2:]) if index_32 else command
    commands = (0xc0000000,) if empty else (*command, *second, 0xc0000000)
    resources = []
    if indirect_uniform:
        secondary = base + 0x700
        user_buffer = base + 0x3000
        commands = (0x40000000 | secondary >> 4, 0x08000100, *commands)
        struct.pack_into('<6I', memory, 0x700, base + 0x740, 0x0f01, 0, 0, 0x07000103, 0xaf000000)
        struct.pack_into('<2I', memory, 0x740, 0x3f800000, user_buffer - 4)
        resources += [section(0x11, secondary, user_buffer, user_buffer, 16, 0x103, 16, 0xfffffffc),
                      struct.pack('<4I', 0x801a2b04, 32, user_buffer, user_buffer + 16), bytes(range(16))]
    struct.pack_into(f'<{len(commands)}I', memory, 0, *commands)
    if index_32:
        struct.pack_into('<3I', memory, 0x40, 16, 18, 17)
        struct.pack_into('<3I', memory, 0x50, 48, 50, 49)
        vertex_base = base + 0x4000
        constants = (vertex_base, 1, 8, 4, base + 0x600, 0x400, 0, 0, 0, 0, 0, 0)
        # Native 32-bit vertex and instance index sequences from GXM.
        operations = (0x67800070, 0x67810030, 0xf7301030, 0x47606070, 0x2f0181a3,
                      0x67820270, 0x67830230, 0xf7301030, 0x47606070, 0x2f0581a3,
                      0x030811a5, 0xaf000000)
        struct.pack_into('<24I', memory, 0x80, *constants, *operations)
        # The snapshot contains only the two fetched ranges, without the DMA base.
        for offset in (0x80, 0x180):
            start = vertex_base + offset
            data = bytes(range(0x20))
            resources += [struct.pack('<4I', 0x801a2b04, 16 + len(data), start, start + len(data)), data]
    else:
        struct.pack_into('<3H', memory, 0x40, 7, 9, 8)
        struct.pack_into('<6I', memory, 0x80, 0, 0, 0, 0, 0x030001a5, 0xaf000000)
    gxp = base + 0x400
    shader = crossing_shader or (0, 0xfa440700, 0xa0200000, 0xfb275000)
    shader_offset = 0x3ff0 if crossing_shader else 0x100
    struct.pack_into(f'<{len(shader) + 4}I', memory, shader_offset, *shader,
                     0xdeadc0de, gxp, gxp, 0xa50c0001)
    struct.pack_into('<4s2I', memory, 0x400, b'GXP\0', 0, 0x9c)
    struct.pack_into('<H', memory, 0x430, 4)
    struct.pack_into('<2I', memory, 0x43c, 1, 0x54)
    struct.pack_into('<2I', memory, 0x494, 0xa0200000, 0xfb275000)
    allocation = struct.pack('<4I', 0x801a2b04, 16 + len(memory), base, base + len(memory))
    return b''.join((
        section(0, 2), section(1, 1, 0x101), section(2, 1, 1, base, 0, 0, 0),
        section(3, base, base, 0x5000 if index_32 or indirect_uniform else len(memory)),
        section(5, 0, base + 0x200, 0, 0, 0, 0x1001),
        section(0x0b, 0x3f800000, *([0] * 11)), section(0x0c, base + shader_offset, *([0] * 15)),
        section(0x0f, gxp, *([0] * 21), 4, *([0] * 9)),
        section(0x15, 2, 2, 0x10001, 0, 0, 0, 0, 2, 0, 0), section(0x1a, 0, 0, 1, 1, 0, 0, 0, 0),
        section(0x1b, 1, *([0] * 7)), section(0x1d, 0, 2, 2, 0x10001, 0, 0, 0, 0),
        allocation, memory, *resources, section(0x19), section(0x0e, 1), section(7)))


def capture_with_empty_scene():
    frame = instanced_capture()
    empty = instanced_capture(empty=True, indirect_uniform=True)
    return frame[:-8] + empty[12:-8] + frame[12:]


def frame_capture(frame, color):
    capture = bytearray(instanced_capture())
    for offset, tag, _ in sgx_sections(capture):
        if tag & 255 == 2:
            # Keep the scene-begin frame copy unchanged to exercise the native stream key.
            struct.pack_into('<I', capture, offset + 8, frame)
        elif tag & 255 == 4:
            color_offset = offset + 16 + 0x200
            capture[color_offset:color_offset + 16] = color * 16
    return bytes(capture)


class VertexReplayTest(unittest.TestCase):
    def test_replay_selects_stream_frame_before_merging_surface_aliases(self):
        first, second = frame_capture(17, b'A'), frame_capture(99, b'B')
        combined = first[:-8] + second[12:]
        self.assertEqual(build_replay(combined, all_frames=False).encode(), build_replay(first).encode())
        selected = build_replay(combined, frame=99)
        self.assertEqual(selected.encode(), build_replay(second).encode())
        self.assertEqual(selected.source_scenes, [dict(scene=0, capture_scene=1, frame=99)])
        self.assertEqual(selected.allocations[selected.jobs[0][5]].data, b'B' * 16)
        vertex = build_replay(combined, vertex_draw=1, frame=99)
        self.assertEqual((vertex.vertex_output['scene'], vertex.vertex_output['draw']), (0, 1))
        aggregate = build_replay(combined, all_frames=True)
        self.assertEqual(aggregate.encode(), build_replay(combined).encode())
        self.assertEqual(aggregate.jobs[0][5], aggregate.jobs[1][5])
        self.assertEqual(aggregate.allocations[aggregate.jobs[0][5]].data, b'A' * 16)
        with self.assertRaisesRegex(ValueError, r'available: 17, 99'):
            build_replay(combined, frame=77)
        with self.assertRaisesRegex(ValueError, 'Select a native frame or all frames'):
            build_replay(combined, frame=99, all_frames=True)
        repeated = combined[:-8] + first[12:]
        with self.assertRaisesRegex(ValueError, 'Native frame 17 occurs in multiple frame groups'):
            build_replay(repeated, frame=17)
        self.assertEqual(len(build_replay(repeated, all_frames=True).scenes), 3)
        self.assertEqual(build_replay(repeated, all_frames=False).encode(), build_replay(first).encode())

    def test_replay_start_compiles_the_selected_frame_from_a_gpu_rzr(self):
        first, second = frame_capture(17, b'A'), frame_capture(99, b'B')
        engine = chunk(GPU, chunk(SGX, first[:-8] + second[12:]))
        data = FILE.pack(b'rzrA', len(engine)) + engine
        expected = build_replay(second).encode()
        self.assertEqual(build_replay(data, frame=99).encode(), expected)
        with TemporaryDirectory() as folder:
            root = Path(folder)
            capture = root / 'capture.rzr'
            capture.write_bytes(data)
            (root / 'player.self').touch()
            args = ['replay.py', '--socket', 'unused.sock', 'start', 'selected.rep', '--host0', str(root),
                    '--player', 'player.self', '--title-id', 'NPRP00001', '--capture', str(capture), '--frame', '99']
            with patch.object(sys, 'argv', args), patch('replay.launch_replay', return_value={}) as launch, \
                    redirect_stdout(StringIO()):
                start_replay()
            launch.assert_called_once()
            self.assertEqual((root / 'selected.rep').read_bytes(), expected)

    def test_missing_stream_prevents_compiling_the_default_replay_frame(self):
        first, second = frame_capture(17, b'A'), frame_capture(99, b'B')
        offset, payload = next((offset, payload) for offset, tag, payload in sgx_sections(first)
                               if tag & 255 == 2)
        capture = first[:offset] + first[offset + 8 + len(payload):-8] + second[12:]
        with self.assertRaisesRegex(ValueError, 'Replay scene 0.*requires complete native VDM streams'):
            build_replay(capture, all_frames=False)
        with self.assertRaisesRegex(ValueError, 'Replay scene 0.*requires complete native VDM streams'):
            build_replay(capture, all_frames=True)
        self.assertEqual(build_replay(capture, frame=99).encode(), build_replay(second).encode())

    def test_empty_scene_preserves_surface_and_dense_draws_between_normal_scenes(self):
        capture = capture_with_empty_scene()
        scene = Capture(capture).document['scenes'][1]
        stream, = scene['vdm']
        self.assertTrue(stream['terminated'])
        self.assertEqual([command['kind'] for command in stream['commands']], ['pds_state', 'terminate'])
        self.assertEqual(stream['draws'], [])

        base = build_replay(capture)
        image = base.encode()
        records = list(read_rep(image))
        sections = [record for record, _ in records]
        jobs = [record for record in sections if record['kind'] == 'job']
        scenes = [record for record in sections if record['kind'] == 'scene']
        self.assertEqual([(job['first_draw'], job['end_draw']) for job in jobs], [(0, 2), (2, 2), (2, 4)])
        self.assertEqual([(scene['first_job'], scene['jobs'], scene['words'][3]) for scene in scenes],
                         [(0, 1, 16), (1, 1, 16), (2, 1, 16)])
        self.assertEqual(len({(job['color_handle'], job['color_offset']) for job in jobs}), 1)
        table, = [record for record in sections if record['kind'] == 'draw_table']
        self.assertEqual(table['words'][1::2], [0, 8, 16, 24])
        self.assertEqual(replay_draws(records), (4, [[(0, 2)], [(2, 2)], [(2, 4)]]))
        self.assertEqual(tracked_draw_mask(records, 2, surface_scene=2, only=False), (4, {0, 1, 2}, 3, ()))

        alternate = build_replay(capture, vertex_draw=2)
        self.assertEqual(alternate.base_allocation_count(image), len(base.allocations))
        self.assertEqual((alternate.vertex_output['draw'], alternate.vertex_output['scene'],
                          alternate.vertex_output['source_draw']), (2, 2, 0))

    @unittest.skipUnless(shutil.which('cc'), 'requires a host C compiler')
    def test_player_reads_the_allocation_first_stock_record_stream(self):
        player = Path(__file__).resolve().parents[1] / 'player'
        image = build_replay(capture_with_empty_scene()).encode()
        prologue, allocation_first = image[:8], image[8:]
        self.assertEqual(struct.unpack_from('<I', allocation_first)[0], 0x801b2b01)
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source, binary = root / 'validate.c', root / 'validate'
            source.write_text('''
#include "rep_format.h"

int main(int argc, char **argv)
{
    if (argc != 2)
        return 1;
    RepImage image = {0};
    FILE *file = fopen(argv[1], "rb");
    if (!file)
        return 1;
    bool valid = rep_read(file, &image) && rep_validate(&image);
    fclose(file);
    rep_destroy(&image);
    return valid ? 0 : 1;
}
''')
            subprocess.run(['cc', '-Wall', '-Wextra', '-Werror', '-I', str(player),
                            str(source), str(player / 'rep_format.c'), '-o', str(binary)], check=True)
            for label, data, result in (('headered', image, 0), ('stock', allocation_first, 0),
                                        ('late-prologue', image + prologue, 1)):
                with self.subTest(format=label):
                    path = root / f'{label}.rep'
                    path.write_bytes(data)
                    self.assertEqual(subprocess.run([str(binary), str(path)]).returncode, result)

    def test_usse_instruction_ranges_remain_contiguous_at_the_replay_heap_boundary(self):
        fallthrough = (0, 0xfa440700, 0xa0010000, 0x40a00000, 0xa0200000, 0xfb275000)
        branch = (0, 0xfa440700, 2, 0xf8000040, 0xa0010000, 0x40a40000, 0xa0200000, 0xfb275000)
        phase = (2, 0xfa440000, 0xa0010000, 0x40a40000, 0, 0xfa440700, 0xa0200000, 0xfb275000)
        for name, shader in (('fallthrough', fallthrough), ('relative_branch', branch), ('phase', phase)):
            with self.subTest(path=name):
                capture = instanced_capture(crossing_shader=shader)
                records = list(read_rep(build_replay(capture).encode()))
                allocations = {row['handle']: data for row, data in records if row['kind'] == 'allocation'}
                patches = next(row['patches'] for row, _ in records if row['kind'] == 'patches')
                launch, = (patch for patch in patches if patch['operation'] == 'pds_doutu')
                handle, start = launch['source_handle'], launch['source_offset']
                trailer = (0xdeadc0de, 0x60200400, 0x60200400, 0xa50c0001)
                wanted = struct.pack(f'<{len(shader) + 4}I', *shader, *trailer)
                self.assertEqual(bytes(allocations[handle][start:start + len(wanted)]), wanted)
                self.assertLessEqual(len(allocations[handle]), 0x4000)
                phases = [patch for patch in patches if patch['operation'] == 'usse_phas']
                self.assertEqual([(p['destination_handle'], p['source_handle'],
                                   p['destination_offset'], p['source_offset']) for p in phases],
                                 [(handle, handle, start, start + 16)] if name == 'phase' else [])

    def test_alternate_replay_uses_the_shared_allocation_indexes(self):
        capture = instanced_capture(index_32=True, indirect_uniform=True)
        base = build_replay(capture)
        alternate = build_replay(capture, vertex_draw=1)
        handle = alternate.allocation(bytes(4), 4, 0)
        alternate.fixup(handle, 0, 'pds_buffer', NULL_ADDRESS)
        alternate.results.append((alternate.vertex_output['handle'], 0))

        first = alternate.base_allocation_count(base.encode())
        self.assertEqual(first, len(base.allocations))
        plain = [record for record, _ in read_rep(alternate.encode())]
        rebased = [record for record, _ in read_rep(alternate.encode(first_handle=first))]
        handles = [row['handle'] for row in rebased if row['kind'] == 'allocation']
        self.assertEqual(handles, list(range(first, first + len(alternate.allocations))))

        def record(rows, kind):
            return next(row for row in rows if row['kind'] == kind)

        original_patches = record(plain, 'patches')['patches']
        expected_patches = [dict(patch, destination_handle=patch['destination_handle'] + first,
                                 source_handle=patch['source_handle'] + first
                                 if patch['source_handle'] != NULL_ADDRESS else NULL_ADDRESS)
                            for patch in original_patches]
        self.assertEqual(record(rebased, 'patches')['patches'], expected_patches)
        original_draws = record(plain, 'draw_table')['words']
        expected_draws = original_draws[:]
        expected_draws[::2] = [handle + first for handle in original_draws[::2]]
        self.assertEqual(record(rebased, 'draw_table')['words'], expected_draws)
        self.assertEqual(record(rebased, 'job')['color_handle'], record(plain, 'job')['color_handle'] + first)
        self.assertEqual(record(rebased, 'job')['words'][19:27:2], [NO_HANDLE] * 4)
        self.assertEqual(record(rebased, 'result_buffer')['handle'], alternate.vertex_output['handle'] + first)
        self.assertEqual(record(rebased, 'scene')['words'], record(plain, 'scene')['words'])
        self.assertEqual(record(rebased, 'render_target')['words'], record(plain, 'render_target')['words'])
        base.jobs[0][3] += 1
        with self.assertRaisesRegex(ValueError, 'same scene jobs and draw ranges'):
            alternate.base_allocation_count(base.encode())

    def test_relocates_indirect_uniform_pointer_inside_dma_payload(self):
        capture = instanced_capture(indirect_uniform=True)
        scene = Capture(capture).document['scenes'][0]
        binding, = (row for row in scene['resources'] if row['kind'] == 'buffer_binding')
        self.assertEqual((binding['destination_word'], binding['address_bias'], binding['unknown_u32']),
                         (16, -4, '0xfffffffc'))
        records = list(read_rep(build_replay(capture).encode()))
        allocations = {row['handle']: data for row, data in records if row['kind'] == 'allocation'}
        main_memory = {row['handle'] for row, _ in records
                       if row['kind'] == 'allocation' and row['memory_type'] == 0}
        patches = next(row['patches'] for row, _ in records if row['kind'] == 'patches')
        patch, = (patch for patch in patches
                  if patch['operation'] == 'pds_buffer' and patch['destination_handle'] in main_memory)
        self.assertEqual((patch['destination_offset'], patch['source_offset']), (0x744, 0xfffffffc))
        self.assertEqual(bytes(allocations[patch['source_handle']]), bytes(range(16)))
        raw = struct.unpack_from('<2I', allocations[patch['destination_handle']], 0x740)
        self.assertEqual(raw, (0x3f800000, 0x60202ffc))

    def test_relocates_32_bit_indexed_draws_with_sparse_vertex_data(self):
        capture = instanced_capture(index_32=True)
        draw = Capture(capture).document['scenes'][0]['vdm'][0]['draws'][1]
        self.assertEqual([(attr['index_source'], attr['index_bits']) for attr in draw['vertex_attributes']],
                         [('vertex', 32), ('instance', 32)])
        image = build_replay(capture, vertex_draw=1)
        records = list(read_rep(image.encode()))
        draw_table = next(entry['words'] for entry, _ in records if entry['kind'] == 'draw_table')
        allocations = {entry['handle']: data for entry, data in records if entry['kind'] == 'allocation'}
        patches = next(entry['patches'] for entry, _ in records if entry['kind'] == 'patches')
        vertex_allocations = []
        for command, bias in zip(draw_table[::2], (0x80, 0x180)):
            pds = next(patch for patch in patches if patch['destination_handle'] == command and
                       patch['operation'] == 'vdm_index_to_pds')
            data_size = (struct.unpack_from('<I', allocations[command], 20)[0] & 31) * 16
            ops = struct.unpack_from('<10I', allocations[pds['source_handle']], pds['source_offset'] + data_size)
            self.assertEqual((ops[1], ops[6]), (0x67810030, 0x67830230))
            dma = next(patch for patch in patches if patch['destination_handle'] == pds['source_handle'] and
                       patch['destination_offset'] == pds['source_offset'] and patch['operation'] == 'pds_doutd')
            self.assertEqual(dma['source_offset'], (-bias) & 0xffffffff)
            self.assertEqual(bytes(allocations[dma['source_handle']]), bytes(range(0x20)))
            vertex_allocations.append(dma['source_handle'])
        self.assertEqual(len(set(vertex_allocations)), 2)

    def test_selected_draw_gets_a_separate_pds_shader_and_result(self):
        capture = instanced_capture()
        image = build_replay(capture, vertex_draw=1)
        records = list(read_rep(image.encode()))
        sections = {entry['kind']: entry for entry, _ in records}
        allocations = {entry['handle']: (entry, data) for entry, data in records
                       if entry['kind'] == 'allocation'}
        result = image.vertex_output
        self.assertEqual((result['source_draw'], result['instances'], result['stride_bytes'], result['bytes']),
                         (1, 2, 16, 208))
        self.assertFalse(allocations[result['handle']][0]['has_data'])
        first_draw, _, selected_draw, _ = sections['draw_table']['words']
        patches = sections['patches']['patches']

        def patch_for(handle, op):
            return next(patch for patch in patches if patch['destination_handle'] == handle and
                        patch['operation'] == op)

        first_pds = patch_for(first_draw, 'vdm_index_to_pds')['source_handle']
        new_pds = patch_for(selected_draw, 'vdm_index_to_pds')['source_handle']
        self.assertNotEqual(first_pds, new_pds)
        pds_words = struct.unpack('<14I', allocations[new_pds][1])
        self.assertEqual(pds_words[2:4], (0x400, 0x500))
        self.assertEqual(pds_words[8:], (0x07800226, 0x07840336, 0x07840336, 0x07840336,
                                        0x030011a5, 0xaf000000))
        new_usse = patch_for(new_pds, 'pds_doutu')['source_handle']
        self.assertNotEqual(new_usse, patch_for(first_pds, 'pds_doutu')['source_handle'])
        address = patch_for(new_usse, 'usse_mov32')
        self.assertEqual((address['source_handle'], address['source_offset'], address['destination_offset']),
                         (result['handle'], (-7 * 16) & 0xffffffff, 40))
        selected = struct.unpack('<6I', allocations[selected_draw][1])
        self.assertEqual((selected[2] >> 28, selected[4] >> 28, selected[5] & 31), (1, 1, 2))
        self.assertEqual(allocations[new_usse][1][-8:].tobytes(), struct.pack('<2I', 0xa0200000, 0xfb275000))

        draw = Capture(capture).document['scenes'][0]['vdm'][0]['draws'][1]
        self.assertEqual((draw['index_buffer_count'], draw['index_bounds'], draw['instances']), (3, [7, 9], 2))
        rows = list(decode_vertex_output(draw, bytes(result['bytes']), [7, 9, 8]))
        self.assertEqual([(row['instance_index'], row['vertex_index']) for row in rows],
                         [(0, 7), (0, 8), (0, 9), (1, 7), (1, 9)])
