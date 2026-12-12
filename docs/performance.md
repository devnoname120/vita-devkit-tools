# Performance cheatsheet

## First pass

1. **Prove the run.** Check the LOADP reply, current PID and fresh output.
   Mark the gameplay phase in the title log. A failed launch can leave a
   perfectly readable FPS log from the previous run. Measure a repeatable
   section without profiling before taking diagnostic captures.
2. **Check thread activity.** Use [CPU samples and wait states](performance-cookbook.md#investigate-a-cpu-hotspot)
   to distinguish work, runnable delay and blocking. Check the [observed
   sampling rate](analysis-api.md#check-sampler-coverage) before interpreting
   counts. Look for polling or a frame limiter if less work leaves FPS unchanged.
3. **Narrow the window.** [Compare a slow frame with a control](performance-cookbook.md#find-a-slow-frame)
   or select the same phase in each run by timestamps. Averages across
   loading, menus and gameplay can hide the regression.
4. **Follow the evidence.** Inspect [wait sites](performance-cookbook.md#investigate-a-wait),
   [GPU work](#gpu-and-presentation) or [callers](#cpu-and-waits). Then
   [retest the change](#comparing-runs) in the original workload.

| Symptom or decision | First comparison |
|---|---|
| A mach-o-vita or soloader report shows only the loader or unknown PCs | [Map the guest and check hit coverage](guest-profiling.md) before treating the ranking as representative. |
| Steady FPS, uneven motion or sluggish controls | [Compare game time, flip intervals and input age](performance-cookbook.md#check-motion-and-input-latency) on the same camera move. |
| A rare hitch hidden by averages | [Trace one slow packet](performance-cookbook.md#catch-a-first-use-stall) from the request through first use. Compare a repeat visit and a low-logging control. |
| Network, audio or display delays after moving work | [Observe core 3](performance-cookbook.md#check-system-core-contention) and retest the affected service with the original thread layout. |
| A shader or subsystem looks expensive | [Test its potential gain](performance-cookbook.md#test-the-potential-gain) with a reversible change before rewriting it. |
| CPU time is spread across compiled functions | [Train and verify a PGO build](../pgo/README.md) across representative scenes. |

Use the [capture matrix](#choosing-a-capture) to check which questions your
existing files can answer. For a live session see [device ownership](../AGENTS.md#rules).

Commands below use the [installed host tools](../README.md#quick-install).
In a checkout with `uv sync`, prefix them with `uv run`. Use
`vita-analyze --help` for the offline catalog, `vita-analyze occam --help`
for one reader's options and `vita-devkit list` for live tools.

## CPU and waits

**Multiple images.** For a manually loaded guest, keep the loader's
`--elf` and add [`--macho FILE=TEXT_BASE`](guest-profiling.md#mach-o-vita)
or [a second `--elf FILE=TEXT_BASE`](guest-profiling.md#android-so-loaders)
to `vita-analyze rzr-write`. Use the execution address for each image.
For `.p2pf`, see [guest attribution and limits](guest-profiling.md#psp2prof-and-dtrace).

For whole-system sampling, launch `PSP2PROF0` once per boot and use the
[session's host directory](../AGENTS.md#5-profile-the-cpu). The basic request
is `vita-devkit psp2prof "$HOST0" --seconds 4 --name sys`. Use
`vita-retail psp2prof` on configured retail hardware. The output is
`$HOST0/psp2prof/sys.p2pf`. Make a separate pass for each diagnostic and
choose a fresh `--name`.

| Question | Existing command or capture option | What to inspect |
|---|---|---|
| Which process and thread should I follow? | `vita-analyze flamegraph sys.p2pf --elf APP.elf --speedscope sys.speedscope.json` | Compare per-thread samples. [Read the thread IDs and counts in Python](analysis-api.md#check-sampler-coverage). Match the PID to this launch. |
| Where do samples land in the application, other modules and kernel? | `vita-analyze perf-data sys.p2pf --elf APP.elf --out sys.perf.data` | [Group by thread, module and symbol in Linux perf](../AGENTS.md#8-analyze). Preserve the exact ELF. |
| Could the main thread be waiting? | Add `--waits PID`, then `vita-analyze waits sys.p2pf --thread NAME --top 20` | State reads and wait sites as text. [Interpret waits and wakeups](performance-cookbook.md#investigate-a-wait). |
| Is the hot phase stalling on memory? | Add `--pmu l1d-refill,l1d-access,dcache-stall-cycles --pmu-pid PID`, then `vita-analyze pmu sys.p2pf --thread NAME --elf APP.elf --top 20` | Check credited periods, exclusions and rates per 1,000 cycles. [CPU recipe](performance-cookbook.md#investigate-a-cpu-hotspot) |
| Who called a hot function? | Add `--stack 2048 --stack-hz 100`, then `vita-analyze unwind --p2pf sys.p2pf --pid PID --elf APP.elf --out cfi` | Needs the exact ELF and Linux libdw. For DTrace use [the register manifest](../AGENTS.md#8-analyze). |
| Is the missing worker on core 3? | Add `--sampler-core 0 --cores 0xE` | Excludes core 0 where the sampler now runs. [Account for the changed load](performance-cookbook.md#check-system-core-contention). |
| Is a small function called too often? | [DevKit PTM and OpenCSD](../razor/README.md#capture-and-decode-cpu-trace) with `vita-analyze pft capture.rzr --decoder PATH --elapsed-cycles --calls calls.jsonl` | Check call counts, callers, timing bounds and exact executable mappings. A flat PC sample has no invocation count. |

Use a CPU `.rzr` or an Occam `.xml` or SQLite export for `cpu.xml` below.
Check the JSON `rows` inventory for the tables the question needs.

| Question | First command | Evidence to inspect |
|---|---|---|
| Which frames ran long? | `vita-analyze occam cpu.xml --summary` | `cpu.frames[]` grouped by sync type. Compare `longest` with `nearest_to_mean` within one type. [Recipe](performance-cookbook.md#find-a-slow-frame) |
| What ran during one frame? | `vita-analyze occam cpu.xml --summary --range START:STOP` | `cpu.threads`, `cpu.cores[].coverage` and, with syscall bars, `cpu.syscalls.by_runtime` |
| When was a specific thread scheduled? | `vita-analyze occam cpu.xml --plot-thread --tid TID --thread-plot-details --plot-order time` | `thread_plot.points` gives core, priority and stop incident when recorded. Add `--range START:STOP` to clip. |
| Where did a title phase occur? | `vita-analyze occam cpu.xml --find-marker NAME --limit 10` | `marker_search.matches` requires recorded marker bars and the exact name. |
| Which calls crossed a window? | `vita-analyze occam cpu.xml --find-syscall NAME_OR_ID --range START:STOP` | `syscall_search.matches` includes selected bounds and known kernel object labels. |
| Which functions have the most PC hits? | `vita-analyze occam cpu.xml --rank-functions hits --limit 20` | `function_ranking.functions` requires hits and function metadata. [Recipe](performance-cookbook.md#investigate-a-cpu-hotspot) |
| How much of a long syscall was the thread scheduled? | `vita-analyze occam cpu.xml --sqlite cpu.db` | Intersect `SyscallBar` with `ThreadBar` on the same `ProcessThreadId`. [Python query](analysis-api.md#inspect-a-cpu-window) |
| Which events led up to a late flip? | `vita-analyze cpu-trace data.raw --events events.jsonl` | For a PAMP events capture, inspect schedule changes and syscall pairs within one loss epoch. [Trace the lead-up](performance-cookbook.md#trace-the-lead-up-to-a-late-flip) |
| What if the title stops presenting entirely? | `vita-analyze core waits DUMP` and `vita-analyze core threads DUMP` | Identify the waiter and inspect the thread it needs. Use `vita-analyze core analyze DUMP --image APP.elf` for the captured context. [Collect a dump](../AGENTS.md#crashes). |

`START:STOP` uses capture-relative Performance Analyzer (PA) ticks.
Copy `start_ticks` and `stop_ticks` from that capture. Convert durations
with `1000 * ticks / cpu.clock_hz` for milliseconds. The CPU frequency is
a different clock.

## GPU and presentation

Use `vita-analyze rzlv gpu.rzlv` first. Check `collection_state`,
`trace_complete`, `truncated_jobs` and `pa_loss_records`. A complete stream
can still lack a frame boundary or a draw ID. The same reader accepts
PMON and GPU RZR traces. Use `--gpu-trace SLOT` to choose an embedded
trace when necessary.

| Question | Option for `vita-analyze rzlv FILE` | Required evidence or limit |
|---|---|---|
| How busy was the GPU? | No extra option | Check `busyness.available` and `window_us` before using `busy_pct`. [Recipe](performance-cookbook.md#investigate-gpu-load) |
| Which GPU frames or scenes were expensive? | `--frame-overview frames.json` or `--scene-overview scenes.json` | Complete native frame brackets or identified scene groups. Check the reported frame basis. |
| Did CPU work overlap GPU work? | No extra option | `processing_overlap` needs title CPUX spans, valid batches and clock anchors. CPUX includes waits. |
| When did a flip, VSync or GXM wait occur? | `--cpu-events display.json` | Native PA bookmarks. Check superseded flips, repeated VCounts and unmatched endpoints. |
| Which draws are expensive? | `--draw-overview draws.json --draw-sort scene` | Sampled draw IDs and timing. Unsampled draws have unknown cost. |
| Which shaders did those draws use? | `--shader-overview shaders.json` | Requires a matching snapshot or replay. [Pair SGX and trace data](../razor/README.md#decode-and-export). |
| Which hardware metrics move together? | `--metric-analysis metrics.json --metric-reference 7:0` | Replace the example metric and core with a recorded series. Correlation needs aligned samples. |
| Did the same effect get cheaper? | `--event-csv events.csv` and `--counter-csv counters.csv` | Match the view, counter group and clocks. Check the [shader](../razor/README.md#inspect-gpu-snapshots-and-shaders) and retime the same route without capture. |

For draw resources, surfaces or shader programs, start with
[`vita-analyze sgx frame.sgx`](../razor/README.md#inspect-gpu-snapshots-and-shaders).
For a compiled program use `vita-analyze shader-perf shader.gxp --stats --json shader.json`.
Static instruction counts describe the program. Use dynamic draw timings
to establish how much it costs in the affected view.

## Comparing runs

- **Same launch.** [Check clocks and losses](../razor/README.md#combining-captures-in-perfetto)
  before combining tracks. Independent profiler runs cannot establish cause
  and effect across a single frame.
- **Different builds.** [Compare equivalent windows](performance-cookbook.md#evaluate-an-optimization)
  using each build's own ELF. Match input, phase, settings and frame basis.
- **Custom analysis.** [Use the Python readers](analysis-api.md) to visit all
  bars or frames when the CLI returns only the highest-ranked entries.

## Choosing a capture

| Capture | CPU hotspots and callers | Scheduling and waits | GPU and display | Target evidence |
|---|---|---|---|---|
| [psp2prof](../AGENTS.md#5-profile-the-cpu) `.p2pf` | Selected-core PCs and syscall callers. Optional stacks and PMU | Optional sampled thread states and objects | None | DevKit and retail basic sampling. Check [additional retail modes](../TODO.md). |
| [DTrace sampler](../AGENTS.md#5-profile-the-cpu) `.samples` | PCs. Register and stack files enable unwinding | Flat samples omit blocked time | None | DevKit and retail register sampling |
| [CPU Razor](../razor/README.md#capture-and-decode-cpu-trace) RZR or Occam export | PC hit counts or PTM call reconstruction, depending on capture mode and executable evidence | Scheduler, syscalls, frames, markers and logical threads where recorded | Selected sync events | DevKit |
| PAMP `--mode events` raw buffer | No instruction history | Scheduled runs, syscall pairs, PA bookmarks and gaps | Display syscalls when present | DevKit |
| [Embedded Razor](../razor/README.md#embed-the-recorder) `.rzlv` | Optional application wall spans | Selected GXM waits via bookmarks | TA/3D jobs, counters and available display events | DevKit and retail live metrics |
| [Native GPU trace](../razor/README.md#use-sonys-modules-on-a-devkit) PMON or GPU RZR | No general CPU profile | Selected GXM calls via bookmarks | Jobs, counters, draw/tile IDs depending on group | DevKit |
| [Snapshot](../razor/README.md#inspect-gpu-snapshots-and-shaders) `.sgx` | None | None | Draw state, resources and potential replay input. Capture pauses the GPU. | DevKit and retail with [capture module](../RETAIL.md#razor) |

Target evidence describes recorded tests. See [retail results](../RETAIL.md#status)
for the exact hardware and workflows. Saved-file analysis runs on the host.
