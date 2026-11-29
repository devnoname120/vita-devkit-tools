import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from correlation import correlate, native_metadata


def bookmark(ticks, value, epoch=0):
    return dict(ticks=ticks, value=value, epoch=epoch, fifo=1, channel=2, master=37)


def metadata(ticks, frame, pid=0x89abcdef, stage='TA', epoch=0):
    base = 0x30000000 if stage == 'TA' else 0x34000000
    return [bookmark(ticks, (0x10000000 if stage == 'TA' else 0x11000000) | frame, epoch),
            bookmark(ticks + 1, base | (pid & 0xffff), epoch),
            bookmark(ticks + 2, base | 0x02000000 | (pid >> 16), epoch),
            bookmark(ticks + 3, 0x20000002 if stage == 'TA' else 0x50002000, epoch)]


def job(index, start, end, stage='TA', epoch=0, core=0):
    return dict(index=index, start_ticks=start, end_ticks=end, stage=stage, core=core, epoch=epoch)


class CorrelationTests(unittest.TestCase):
    def test_bookmarks_expose_gpu_metadata_when_job_timing_is_unavailable(self):
        events = metadata(10, 7, stage='3D')
        events[0]['value'] = 0x12000007
        events.append(bookmark(16, 0x14000002))
        scenes, intervals = correlate([], events, [], annotate_bookmarks=True)
        self.assertEqual((scenes, intervals), ([], []))
        self.assertEqual([event['gpu_metadata'] for event in events], [
            dict(stage='3D', frame=7, partial_render=True),
            dict(stage='3D', pid=None),
            dict(stage='3D', pid=0x89abcdef),
            dict(stage='3D', scene_flags=0x2000),
            dict(stage='3D', mt_count=2),
        ])

    def test_pid_is_two_halves_and_partial_pairs_are_unknown(self):
        events = metadata(10, 7)
        events.append(bookmark(40, 0x30001234))
        values = native_metadata(events)[0, 'TA', 'pid']
        self.assertEqual([item[1] for item in values], [None, 0x89abcdef, None])
        jobs = [job(0, 15, 30), job(1, 42, 50), job(2, 60, 70, epoch=1)]
        correlate(jobs, events, [])
        self.assertEqual(jobs[0]['pid'], 0x89abcdef)
        self.assertIsNone(jobs[1]['pid'])
        self.assertIsNone(jobs[2]['pid'])

    def test_scenes_match_by_native_pid_frame_and_ordinal(self):
        events = metadata(10, 7) + metadata(10, 7, stage='3D')
        events += metadata(40, 8) + metadata(40, 8, stage='3D')
        jobs = [job(0, 15, 30), job(1, 15, 31, stage='3D'),
                job(2, 45, 60), job(3, 45, 61, stage='3D')]
        scenes, _ = correlate(jobs, events, [])
        self.assertIsNone(jobs[0]['scene'])
        self.assertIsNone(jobs[1]['scene'])
        self.assertEqual(jobs[2]['scene'], 0)
        self.assertEqual(jobs[3]['scene'], 0)
        self.assertEqual(scenes[2]['identity'], scenes[3]['identity'])
        self.assertTrue(all(scene['end_observed'] for scene in scenes))
        self.assertEqual([scene['complete'] for scene in scenes], [False, False, True, True])

    def test_draw_and_tile_follow_native_core_job(self):
        jobs = [job(0, 15, 30)]
        event = dict(epoch=0, core=0, stage='TA', kind='draw', draw=5, start_ticks=20, end_ticks=25)
        _, events = correlate(jobs, metadata(10, 7), [event])
        self.assertEqual(events[0]['pid'], 0x89abcdef)
        self.assertEqual(events[0]['frame'], 7)
        self.assertEqual(events[0]['native_scene_group'], 0)
        self.assertEqual(events[0]['job_index'], 0)

    def test_multi_target_render_closes_only_at_final_mt(self):
        events = metadata(10, 7, stage='3D')
        events[-1]['value'] = 0x50000000
        events.append(bookmark(14, 0x14000002))
        jobs = [job(0, 15, 25, stage='3D'), job(1, 30, 40, stage='3D')]
        scenes, _ = correlate(jobs, events, [])
        self.assertEqual([j['mt_ordinal'] for j in jobs], [0, 1])
        self.assertEqual(len(scenes), 1)
        self.assertTrue(scenes[0]['end_observed'])

    def test_partial_render_does_not_end_scene(self):
        events = metadata(10, 7, stage='3D')
        events[0]['value'] = 0x12000007  # SPM frame, not final 3D frame.
        jobs = [job(0, 15, 25, stage='3D')]
        scenes, _ = correlate(jobs, events, [])
        self.assertTrue(jobs[0]['partial_render'])
        self.assertFalse(scenes[0]['end_observed'])

    def test_uncovered_event_intervals_are_preserved_as_unknown(self):
        jobs = [job(0, 15, 20), job(1, 25, 30)]
        event = dict(epoch=0, core=0, stage='TA', kind='draw', draw=5, start_ticks=10, end_ticks=35)
        _, events = correlate(jobs, metadata(1, 7), [event])
        self.assertEqual([(e['start_ticks'], e['end_ticks']) for e in events],
                         [(10, 15), (15, 20), (20, 25), (25, 30), (30, 35)])
        self.assertEqual([e['pid'] for e in events], [None, 0x89abcdef, None, 0x89abcdef, None])


if __name__ == '__main__':
    unittest.main()
