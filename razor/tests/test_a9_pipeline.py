from importlib.util import find_spec
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


ANALYZER = Path(__file__).resolve().parents[2] / 'devkit' / 'a9_pipeline.py'


ARM = bytes.fromhex("""
810a30ee021a60ee453b34ee021a40eea33a81eec38bb1eec31ab0ee481bb1ee
600ab4eec00bb5ee10faf1ee111b42ec113b54ec101a00ee101a10ee033a90ed
067b82ed0a3bb3ec050a22ed080b2ded080bbdecc10af8eee12ab7ee0d0a20f4
4f4821f48f6420f42fc3a1f40d6a00f4440812f2020821f3540002f2060192f2
060092f2060892f2060d92f2446922f2546d02f24605bbf3520f26f2520f06f2
540128f25c810af3562114f3010402f252009df212098bf34a852cf2c200baf3
c201b6f34201b2f34ca0b0f30203b1f20309b1f3120a88f30202b2f30f0ca0f4
100ba0ee440cb6f3020d01f34202b0f3440f02f2540822f34205b9f3c206bbf3
810a30ee000000ea021a60ee021a60ee
""")

THUMB = bytes.fromhex("""
00bf30ee810a60ee021a34ee453b40ee021a81eea33ab1eec38bb0eec31ab1ee
481bb4ee600ab5eec00bf1ee10fa42ec111b54ec113b00ee101a10ee101a90ed
033a82ed067bb3ec0a3b22ed050a2ded080bbdec080bf8eec10ab7eee12a20f9
0d0a21f94f4820f98f64a1f92fc300f90d6a12ef440821ff020802ef540092ef
060192ef060092ef060892ef060d22ef446902ef546dbbff460526ef520f06ef
520f28ef54010aff5c8114ff562102ef01049def52008bff12092cef4a85baff
c200b6ffc201b2ff4201b0ff4ca0b1ef0203b1ff030988ff120ab2ff0202a0f9
0f0ca0ee100bb6ff440c01ff020db0ff420202ef440f22ff5408b9ff4205bbff
c20630ee810a01e060ee021a60ee021a
""")


# Original DebugServer 3.60.1.2 results for the retained mixed arithmetic,
# transfer, branch and aliasing workload. Offsets are relative to the A32
# range. Columns are offset, pipeline, ambiguous, issue, stall, predecessor
# offset (-1 if absent), and flush.
ANNOTATIONS = """
0 vfp 0 1 0 -1 0
4 vfp 0 1 2 0 0
8 vfp 0 1 0 -1 0
12 vfp 0 1 2 4 0
16 vfp 0 10 6 12 0
20 vfp 0 28 4 16 0
24 vfp 0 1 0 -1 0
28 vfp 0 1 2 20 0
32 vfp 0 1 0 -1 0
36 vfp 0 1 0 -1 0
40 vfp 0 1 0 -1 0
44 vfp 1 1 0 -1 0
48 vfp 1 1 0 -1 0
52 vfp 0 1 0 -1 0
56 vfp 0 1 0 -1 0
60 vfp 1 1 0 -1 0
64 vfp 1 1 0 -1 0
68 vfp 1 5 0 -1 0
72 vfp 1 3 0 -1 0
76 vfp 1 4 0 -1 0
80 vfp 1 4 0 -1 0
84 vfp 0 1 0 -1 0
88 vfp 0 1 0 -1 0
92 neon 0 2 7 88 1
96 neon 0 2 0 -1 0
100 neon 0 3 0 -1 0
104 neon 0 2 0 -1 0
108 neon 0 2 0 -1 0
112 neon 0 1 0 -1 0
116 neon 0 1 1 112 0
120 neon 0 1 0 -1 0
124 neon 0 1 0 -1 0
128 neon 0 1 0 -1 0
132 neon 0 1 1 128 0
136 neon 0 1 0 -1 0
140 neon 0 4 0 -1 0
144 neon 0 2 4 140 0
148 neon 0 2 7 144 0
152 neon 0 2 0 -1 0
156 neon 0 2 0 -1 0
160 neon 0 1 0 -1 0
164 neon 0 1 0 -1 0
168 neon 0 2 0 -1 0
172 neon 0 1 1 168 0
176 neon 0 1 0 -1 0
180 neon 0 1 0 -1 0
184 neon 0 2 0 -1 0
188 neon 0 1 0 -1 0
192 neon 0 3 0 -1 0
196 neon 0 3 0 -1 0
200 neon 0 1 0 -1 0
204 neon 0 1 0 -1 0
208 neon 0 2 0 -1 0
212 neon 0 1 0 -1 0
216 neon 0 1 0 -1 0
224 neon 0 1 0 -1 0
228 neon 0 1 0 -1 0
232 neon 0 1 0 -1 0
236 neon 0 1 0 -1 0
240 neon 0 2 0 -1 0
244 neon 0 1 0 -1 0
248 neon 0 2 0 -1 0
252 neon 0 2 0 -1 0
256 vfp 0 1 9 252 1
264 vfp 0 1 0 -1 0
268 vfp 0 1 0 -1 0
"""



@unittest.skipUnless(find_spec('capstone'), 'pipeline analysis uses Capstone')
class PipelineTests(unittest.TestCase):
    def test_native_cli_matches_retained_arm_and_thumb_annotations(self):
        base = 0x82023000
        for thumb, code in ((False, ARM), (True, THUMB)):
            with self.subTest(thumb=thumb), TemporaryDirectory() as folder:
                path = Path(folder) / 'code.bin'
                path.write_bytes(code)
                args = [sys.executable, '-B', str(ANALYZER), str(path), '--address', hex(base)]
                if thumb:
                    args.append('--thumb')
                rows = json.loads(subprocess.check_output(args))
                expected = []
                for line in ANNOTATIONS.splitlines():
                    if not line:
                        continue
                    offset, pipe, ambiguous, issue, stall, predecessor, flush = line.split()
                    offset, predecessor = int(offset), int(predecessor)
                    # Thumb starts with a two-byte NOP and the final branch
                    # uses two bytes. The rest of the sections use 32-bit forms.
                    address = base + offset + (2 if thumb and offset < 264 else 0)
                    dependency = None if predecessor == -1 else base + predecessor + (2 if thumb else 0)
                    expected.append((address, pipe, bool(int(ambiguous)), int(issue), int(stall),
                                     int(issue) + int(stall), dependency, bool(int(flush))))
                fields = ('address', 'pipeline', 'ambiguous_pipeline', 'issue_cycles',
                          'stall_cycles', 'cycles', 'depends_on', 'pipeline_flush')
                self.assertEqual([tuple(row.get(name) for name in fields) for row in rows], expected)
                self.assertTrue(all(row.get('modeled') and row.get('model') == 'cortex-a9' for row in rows))


if __name__ == '__main__':
    unittest.main()
