# Profiling mach-o-vita and Android .so loaders

**Check the guest address range before trusting a hotspot ranking.** The
Vita loader ELF and the game executable share a PID but have separate code
and symbols. A capture can count a guest PC even when the function report
only names the loader. Choose the guest flag by **image format**, even
when the project or directory is named `soloader`.

| Input | Start here |
|---|---|
| Raw DevKit Function Sampling capture | [Map both images](#record-and-map-pc-samples), then [verify coverage](#verify-guest-coverage) |
| Existing CPU RZR | Inspect it with `vita-analyze rzr capture.rzr --cpu-modules`. Reuse the embedded images if they cover the actual PCs. |
| DevKit instruction trace | [PFT and runtime code](#pft-and-runtime-code) |
| Whole-system `.p2pf`, DTrace samples or stacks | [psp2prof and DTrace](#psp2prof-and-dtrace) |

Live PAMP examples use a DevKit and the [current session's socket](../AGENTS.md#3-launch).
See [retail results](../RETAIL.md#status) for the separately tested workflows.
The offline commands run on the host.

## Establish the addresses

1. Record the PID from the successful LOADP launch. If the title re-executes,
   select the process doing the work. Save its log, unstripped loader ELF,
   the exact guest image, build hashes and any port-specific symbol files.
2. Use the LOADP segment report or `vita-devkit ps --socket "$SOCK" --modules "$PID"`
   to identify the loader's lowest executable segment. Check the port's
   **post-load** log or mapping record for the guest segment's execution
   address. If needed, have the loader report each segment's original
   virtual address, execution address and length after placement.
3. Check those ranges against PCs from the same launch. Record any different
   address used to read the backing bytes separately. A manually mapped
   guest can be absent from [the registered module list](../razor/runtime_maps.py).
   Neither a default allocation constant nor the loader's address proves
   where the guest ran.

Set these shell variables for the commands below. Use hex addresses with
a `0x` prefix and choose fresh output paths.

| Variable | Value |
|---|---|
| `SOCK`, `PID` | Existing host control socket and current Vita process ID |
| `LOADER`, `LOADER_TEXT` | Local loader ELF path and runtime start of its lowest file-backed executable segment |
| `GUEST`, `GUEST_TEXT` | Local ARM32 Mach-O or shared ELF path and the equivalent **guest** execution address |
| `DECODER` | [OpenCSD helper](../razor/README.md#capture-and-decode-cpu-trace) for PFT only |

### Mach-O slide

Use the ARM32 executable inside the app bundle. [The reader](../razor/macho.py)
also accepts a universal binary containing an ARM32 slice. Verify that the
slice selected matches the one the loader ran. Use the lowest executable
file-backed segment's `vmaddr`, usually `__TEXT`. The start of a `__text`
section within that segment can be later.

Inspect the ARM32 slice's `LC_SEGMENT` commands with a Mach-O reader such
as `otool -l` on macOS. The slide is `GUEST_TEXT - original_vmaddr`.
For example, if the segment starts at `0x4000` and executes at `0x2000`,
then `--macho Game=0x2000` maps a symbol at `0x4010` to `0x2010`. Omitting
the suffix keeps the original addresses. Only do that for a verified zero slide.

Some mach-o-vita runs execute at low addresses while the bytes are readable
through a high alias. Use the low execution address for the mapping.
The [Mirror's Edge DevKit recording](../razor/PARITY.md) included a PC of
`0x00044188` with guest text starting at `0x4000`. The high backing address
would have placed those hits outside the guest.

### Shared ELF load bias

For an Android ARM32 `ET_DYN` library, inspect the program headers with
`arm-vita-eabi-readelf -lW "$GUEST"`. Find the lowest executable `LOAD`
with nonzero file size. [The ELF reader](../razor/pft.py) takes the
**runtime address of that segment** after the equals sign.

| Example | Value |
|---|---|
| Load bias applied to ELF virtual addresses | `0x98000000` |
| Lowest executable `PT_LOAD` virtual address | `0x2000` |
| `GUEST_TEXT` = bias + virtual address | `0x98002000` |
| Runtime PC `0x98002010` maps back to ELF virtual address | `0x2010` |

If the port already reports the relocated segment start, use that value
directly. Adding `p_vaddr` again shifts every symbol. Check each library
separately, especially when its allocation address is selected at runtime.
The reader applies one slide per image. Independently moved segments
require separate evidence of their actual layout.

## Record and map PC samples

Start after the guest has loaded. Keep `pc.raw` together with the entire
`pc-maps` directory. The PAMP command takes a directory. The archive writer
takes the resulting **run.json file**.

```bash
vita-devkit pamp --socket "$SOCK" pc.raw --mode pc-sample --pid "$PID" --seconds 3 --runtime-maps pc-maps
```

Check `pc-maps/run.json` for the PID, `executable` regions and
`inaccessible` entries. The writer verifies the capture hash, PID and
saved region hashes. These checks do not authenticate a separately supplied
guest file. Verify its build independently. Choose **one** command below.

### mach-o-vita

```sh
vita-analyze rzr-write pc.raw pc.rzr --mode pc-sample --pid "$PID" --name game \
    --runtime-maps pc-maps/run.json --elf "$LOADER=$LOADER_TEXT" --macho "$GUEST=$GUEST_TEXT"
```

### Android .so loaders

```sh
vita-analyze rzr-write pc.raw pc.rzr --mode pc-sample --pid "$PID" --name game \
    --runtime-maps pc-maps/run.json --elf "$LOADER=$LOADER_TEXT" --elf "$GUEST=$GUEST_TEXT"
```

Repeat `--elf` for each additional library with its own base. With either
format, `--name` labels the process. It does not select a mapping. If you
have only the raw file and verified images, omit `--runtime-maps` and
report the resulting limits on coverage. Never substitute another run's map.

## Verify guest coverage

```sh
vita-analyze pc-samples pc.raw --json hits.json
vita-analyze rzr pc.rzr --cpu-modules --samples archived.json > modules.json
vita-analyze occam pc.rzr --rank-functions hits --limit 40 --sqlite pc.db > ranked.json
```

Check the exit code of each command and inspect `issues` in the raw report.
The following Python example checks a single PC sample map against the
raw capture and counts observations covered by each archived image. Run
it in the output directory.

```python
import json
from collections import Counter
from pathlib import Path

def read(name):
    return json.loads(Path(name).read_text(encoding="utf-8"))

images = read("modules.json")["cpu_modules"]["embedded_images"]
raw = read("hits.json")
archived, = read("archived.json")
ranking = read("ranked.json")["function_ranking"]
def by_pc(report):
    return {int(hit["address"], 0): hit["hits"] for hit in report["hits"]}

if raw["total_hits"] != ranking["total_sample_hits"] or by_pc(raw) != by_pc(archived):
    raise ValueError("Raw and archived PC counts differ")
counts = Counter()
for hit in raw["hits"]:
    pc = int(hit["address"], 0) & ~1
    owners = [i for i, image in enumerate(images) if any(
        r["address"] <= pc < r["address"] + r["bytes"] for r in image["regions"])]
    owner = owners[0] if len(owners) == 1 else ("ambiguous" if owners else "unmapped")
    counts[owner] += hit["hits"]
print(json.dumps({"images": [{"name": image["name"], "id": image["id"], "hits": counts[i]}
                             for i, image in enumerate(images)],
                  "unmapped": counts["unmapped"], "ambiguous": counts["ambiguous"]}))
```

- **No guest image or no guest hits.** Compare known guest PCs with
  `embedded_images[].regions`, the selected PID and the observed workload.
  Check for an incorrect slide, wrong library, or a startup-only capture.
  A loader-only archive can export successfully and retain the total hits.
- **Guest range has hits but no names.** Check the complete `Function`,
  `Module` and `HitCount` tables in `pc.db`. The top 40 can omit valid
  functions and overlapping symbols can count the same hit twice. Range
  membership alone does not establish a function boundary. Stripped images
  may have only exports or no usable names. Use a matching symbol-bearing
  build or a verified port-specific function map. Keep unresolved hits as
  image offsets. The ELF reader also requires valid section headers.
- **Counts look plausible.** Confirm a known function from each image at
  its observed address. A wrong slide can still land inside the right
  segment. Report unresolved coverage before making an optimization claim.

## PFT and runtime code

For individual calls and instruction history, take a separate PFT capture.
Preserve its own maps and any matching loaded guest text. The example
uses Mach-O. For a shared library replace `--macho` with another `--elf`.

```bash
vita-devkit pamp --socket "$SOCK" pft.raw --mode pft --pid "$PID" --seconds 1 --runtime-maps pft-maps
vita-analyze rzr-write pft.raw pft.rzr --mode pft --pid "$PID" --name game --decoder "$DECODER" \
    --runtime-maps pft-maps/run.json --elf "$LOADER=$LOADER_TEXT" --macho "$GUEST=$GUEST_TEXT"
vita-analyze pft pft.rzr --decoder "$DECODER" --elapsed-cycles --calls calls.jsonl
```

- When runtime instructions differ from the file, verify that the map
  contains the actual bytes at the execution address. If it does not,
  add `--runtime-code "guest-text.bin=$GUEST_TEXT"` to **PFT** `rzr-write`
  using a saved, same-run segment. The bytes must start at that segment's
  first byte and cover its file-backed extent. Repeat per changed segment.
  Never substitute the whole executable, a partial page or a different run.
  PC sampling rejects this option.
- `--runtime-entry ADDRESS` selects the main executable from captured
  mappings. It cannot add an absent guest. If a range was reused during
  capture, follow the [time-dependent mapping procedure](../razor/README.md#capture-and-decode-cpu-trace)
  with `--module-map`. Leave intervals with uncertain ownership unresolved.
- [PFT decoding](../razor/pft.py) uses embedded executable records by default
  for RZR. Explicit external images change that selection. Supplying only
  the loader again can drop the archive's guest coverage. Inspect the
  selected cores, unresolved addresses, gaps and incomplete calls.

For a large archive, inspect `pft_segments` in the JSON from
`vita-analyze rzr pft.rzr --cpu-modules`. Pick a zero-based array index
for the intended PID, TID and core. Add `--segment INDEX` to the final
`pft` command for a short check before decoding the entire file. Inspect
`symbols` by module and `unavailable_addresses` in its JSON summary.
A segment containing only loader calls can be legitimate. Check another
segment from the gameplay thread before concluding that guest code is absent.

## psp2prof and DTrace

Keep the original samples, matching process and module list, loader log and
guest layout. The multi-image arguments above belong to Razor. They do
not carry over to these readers.

| Path | Limitation and next step |
|---|---|
| P2PF `perf-data`, `flamegraph`, `pftrace` | These use one primary user ELF for P2PF. `--module` selects its recorded module name. Inspect [raw PCs by PID](analysis-api.md#check-sampler-coverage) and intersect with the guest ranges from this launch. Exclude the unreadable PC sentinel before clearing the Thumb bit. |
| `pmu`, `waits` | A single user ELF does not resolve both images. `--kelf` on `waits` names kernel modules. Check whether the selected port provides a guest symbol adapter. |
| DTrace `prof` and `unwind` | `--base` on `prof` describes the loader text. [Register and native stack capture](../profile/vita_prof.py) and [DTrace snapshot validation](../profile/unwind_snapshots.py) apply a `0x40000000` lower bound to user PCs. Low guest code can be missing from stack evidence. Check raw PC samples or use a verified PAMP map. |

### Check guest samples without PAMP

For a saved `sys.p2pf`, run this from the [checkout environment](../AGENTS.md#start-from-a-checkout)
in the capture directory. Export `TOOLS` (this checkout's absolute path),
`PID`, `GUEST`, `GUEST_TEXT` and `GUEST_FORMAT` (`macho` or `elf`).
The example reuses the archive writer's image parser. It checks address
coverage for one stable guest layout, even for a stripped image with no
usable names. A match is a candidate until you check the runtime map.

```python
import json
import os
import sys
from collections import Counter
from pathlib import Path

root = Path(os.environ["TOOLS"])
sys.path[:0] = [str(root / name) for name in ("razor", "profile", "devkit")]
from perf_data import read_p2pf
from rzr_write import Executable

pid = int(os.environ["PID"], 0)
spec = os.environ["GUEST"] + "=" + os.environ["GUEST_TEXT"]
image = Executable.load(spec, macho={"macho": True, "elf": False}[os.environ["GUEST_FORMAT"]])
cap = read_p2pf(Path("sys.p2pf"))
hits = Counter()
valid = 0
for _, pc, tid, owner, *_ in cap["samples"]:
    if owner != pid or pc == 0xffffffff:
        continue
    valid += 1
    pc &= ~1
    if any(start <= pc < start + len(code) for start, code in image.regions):
        hits[tid, pc] += 1
print(json.dumps({"complete": cap["complete"], "drops": cap["dropped"],
                  "valid_pid_samples": valid, "guest_range_samples": sum(hits.values()),
                  "top": [{"tid": tid, "pc": hex(pc), "hits": n}
                          for (tid, pc), n in hits.most_common(10)]}))
```

Zero valid PID samples points to process selection or capture coverage.
With valid samples but no guest matches, check the address and phase.
Keep unknown PCs separate and [check the observed sampling rate](analysis-api.md#check-sampler-coverage).

### Port-specific helpers

Some **mach-o-vita checkouts** include the following helpers outside this
repository. Verify their presence and assumptions in the port revision.

- `tools/p2pf_report.py CAPTURE.p2pf --elf LOADER --macho GUEST --timeline TIMELINE`
  uses the loader's thread-name markers. The NBA 2K16 version selects the
  busiest non-kernel PID, assumes loader link text at `0x81000000` and
  classifies low guest addresses using a `0x04000000` cutoff. Check those
  assumptions before using its labels. Its fallback bucket can contain
  unrelated unknown PCs.
- Poker Night 2's `pmu_guest.py` supplies guest symbol ranges to the PMU
  analyzer. WAW and N.O.V.A. 3's `rzr_write_ida.py` supplement Mach-O symbols
  with title-specific function boundaries. Their ranges and names apply
  only to the corresponding guest build.
