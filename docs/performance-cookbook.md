# Investigating Vita performance

Use the [cheatsheet](performance.md) to choose a capture. These examples
analyze saved files with the [installed CLI](../README.md#quick-install).
Run them in a fresh output directory with the named inputs, or substitute
your paths. Check the exit code before reading redirected output. Some
tools print a valid summary before a requested secondary report fails.

- [Find a slow frame or select a phase without frame markers](#find-a-slow-frame)
- [Check motion and input latency](#check-motion-and-input-latency)
- [Catch a first-use stall](#catch-a-first-use-stall)
- [Investigate a CPU hotspot](#investigate-a-cpu-hotspot)
- [Investigate a wait](#investigate-a-wait) or [check core 3](#check-system-core-contention)
- [Investigate GPU load](#investigate-gpu-load) and [test the potential gain](#test-the-potential-gain)
- [Evaluate an optimization](#evaluate-an-optimization)
- [Train a Vita PGO build](../pgo/README.md)

## Find a slow frame

Start with a CPU Razor archive or Occam export that includes scheduling.

```sh
vita-analyze occam cpu.xml --summary > summary.json
```

Inspect `rows`, `cpu.clock_hz` and `cpu.frames`. Pick one frame type.
`GPU Flip Request`, `GPU Flip`, `Video Sync` and a custom engine marker
measure different things. A callback rate alone cannot establish how many
distinct images reached the screen.

Within that type, take `start_ticks` and `stop_ticks` from a `longest` entry
and from `nearest_to_mean`. Check that the control covers similar gameplay.
Here the two ranges and thread ID are examples. Substitute the values from
your report, preserving ticks even on a high-frequency PA clock.

```sh
vita-analyze occam cpu.xml --summary --range 1500:6500 > slow.json
vita-analyze occam cpu.xml --summary --range 6500:9000 > control.json
vita-analyze occam cpu.xml --range 1500:6500 --plot-thread --tid 0x40010003 --thread-plot-details --plot-order time > runs.json
```

Compare `cpu.threads[].scheduled_ticks` and `cpu.syscalls.by_runtime` in
both windows. Use `1000 * ticks / cpu.clock_hz` for milliseconds. CPU time
on parallel threads can exceed wall time. Inspect `cpu.cores[].coverage`
before interpreting gaps. In `thread_plot.points`, check the selected
bounds, core and stop incident around a delay.

**No frames?** A capture can have thousands of thread and syscall bars and
only a synthetic Dummy Sync row. Occam skips it. Use `--find-marker` with
an exact recorded name, or use an independently established window within
the capture. For example, at 333,000,000 ticks/s, `--range 0:33300000`
selects the first 100 ms. Report it as a time window. A missing frame
stream prevents claims about missed display deadlines.

```sh
vita-analyze occam cpu.xml --find-marker RenderFrame --limit 10 > markers.json
```

### Trace the lead-up to a late flip

At a 30 fps target on a 60 Hz display, two refreshes per frame are expected.
Check how the title counts refreshes. In a recorded port investigation a
poll near the start of each refresh counted 15 late frames. Reconstructing
scheduled framebuffer submissions against VBlank timing yielded five.
Treat the reconstruction as an estimate, especially when the only timing
source is a thread returning from a VBlank wait.

To see the surrounding scheduler and syscall history on a DevKit, use
`vita-devkit pamp --socket "$SOCK" data.raw --mode events --seconds 4`
inside an existing session. For rare stalls size the buffer for the
workload and check the actual recorded window. Decode the saved raw file
to a **new** output path.

```sh
vita-analyze cpu-trace data.raw --events events.jsonl > event-summary.json
```

Inspect `event_counts` and `issues` before processing the JSONL. Keep
`scheduled` and `syscall` rows within the same `epoch`. Bound the window
by nearby submissions or a title marker, then work backwards across the
display, render and game threads. Compare an ordinary flip in the same
phase. A GPU wait can follow a **late submission** when the renderer was
waiting for game work. Check when the job reached the GPU before blaming
shader cost. Repeat in early and steady play if storage reads cluster
near level load.

## Check motion and input latency

Repeat a steady camera turn at the same speed and cap. Keep these measures
separate, especially when changing queue depth or frame skipping.

| Question | Evidence from the same window |
|---|---|
| How much work did the title produce? | Logic steps, game time advanced, packets published, draws skipped or superseded. Check that the game still runs at the intended speed. |
| How often did the image change? | Distinct confirmed flips, refreshes per image and longest hold. Label submission or callback rates explicitly if that is all the capture provides. |
| Did motion advance evenly? | For consecutive displayed frames, compare the difference in represented game times with the difference in flip times. Report mean and worst absolute difference in ms. |
| How old was the input? | Carry the input sample time with the packet through presentation. Subtract it from the associated flip time. Report typical and slow cases. |

For a real-time scene, **pacing error** is `abs(Δflip_ms - Δgame_ms)`.
Two images can arrive 16.7 ms apart yet represent only 10 ms of motion.
Track the simulation time represented by each image, including interpolation.
Use the previous *shown* frame even if several intermediate packets were
discarded. Split at pauses, speed changes, resets and trace loss. The
[worked calculation](analysis-api.md#compare-motion-and-input-age) uses title
timestamps. A Razor heartbeat alone supplies neither simulation nor input time.

If latency grows, record input read → packet publication → presentation
submission → display callback entry → confirmed flip on one monotonic
clock. This separates game work, render queue and replay, GPU plus earlier
queued flips, and the final display wait. Callback entry includes queueing
and scheduling delay. A callback that returns without a flip wait leaves
the flip time unconfirmed. Measuring physical input-to-photon latency
requires external observation.

[MH3's Vita queue experiment](https://github.com/Grarak/mh3-wii/blob/919c8f75182e37fe22aae83a03e537aa55f60860/docs/optimizations/threading/render-thread.md#L95-L101)
eliminated skipped draws and reduced game-thread CPU use from 81% to 55%.
Displayed FPS stayed near 56 while input-to-flip rose from 58.6 to 74.9 ms.
A shallower queue cut latency to 56.0 ms but displayed only 48.9 fps.
In a [separate camera test](https://github.com/Grarak/mh3-wii/blob/919c8f75182e37fe22aae83a03e537aa55f60860/docs/optimizations/rendering/presentation.md#L44-L73),
changing the simulation step reduced pacing error from 1.93 to 0.42 ms
per flip. Choose the acceptance measure before changing the queue.

## Catch a first-use stall

Reproduce the first encounter, then revisit the same scene with resources
warm. Keep a cold control for each build. If the spike disappears on the
second visit, capture the request and first use of the affected asset.

1. Set a diagnostic threshold just above the expected frame budget. For a
   30 fps run, 40 ms is a useful starting point for large hitches. It
   misses smaller overruns. Record the worst case and threshold count.
2. In a diagnostic build, keep compact records in memory. Use one timestamp
   domain and carry frame, packet, job and asset IDs across handoffs. Save
   the thread and caller address of the slowest task. Resolve it with the
   run's ELF and load base using the [address lookup workflow](../AGENTS.md#crashes).
3. Follow the blocked consumer back to the producer. Compare the same
   operations during the warm control.

| Long interval | Break it down into |
|---|---|
| Game frame | Logic, draw preparation, pacing, waiting for a free packet and worker joins |
| Render packet | GPU slot wait, queued tasks before and after drawing, first-time program creation, draw submission |
| Asset request | Enqueue, read start/end, bytes and underlying read count, decompression, upload, first use and eviction |
| Worker job | Queue delay, execution, completion and the time until its consumer resumes |

Check for a foreground fallback reading the same asset while a prefetch
is still in flight. Compare request sizes and read counts on the same
storage before changing the I/O strategy. [MH3's asset investigation](https://github.com/Grarak/mh3-wii/blob/919c8f75182e37fe22aae83a03e537aa55f60860/docs/optimizations/assets/load-time-asset-conversion.md#L68-L79)
found a 270 ms first-draw packet. Preparing assets during load brought
the longest fight packets down to at most 50 ms. In a separate transition,
buffered reads made prefetch miss its deadline and the renderer read the
payload again. The black interval fell from 5.95 s to about 0.25 s after
changing the read path. Retest total load time and peak residency as well.

### Check whether the diagnostics caused the hitch

Repeat the route with logging disabled, then with counters only, then with
the targeted probe. Keep the same build and settings where possible.
Count TTY bytes, writes, time and dropped records in memory. Defer output
until after the window. Logging every slow log write creates feedback.
[One DevKit run](https://github.com/Grarak/mh3-wii/blob/919c8f75182e37fe22aae83a03e537aa55f60860/runtime/vita/io_trace.c#L1-L8)
observed about 30 ms per TTY write when DECI backed up.

For high-frequency scopes, measure the cost of reading the chosen clock
on the target. Multiply it by two reads per scope and calls per frame.
If that is material, publish a small phase ID on the hot thread and
[sample it from a worker](https://github.com/Grarak/mh3-wii/blob/919c8f75182e37fe22aae83a03e537aa55f60860/runtime/src/native_frame_packet.cpp#L311-L331).
Check actual sample counts, missed short phases and sampler contention.
These observations estimate phase shares. Use paired timestamps for
individual durations. The title supplies these probes.

## Investigate a CPU hotspot

**Start with the affected scene.** Compare a busy section with a quiet
section separately. A startup sequence can dominate a whole-run ranking.
For a flat psp2prof capture, check the [observed sampling rate and thread
IDs](analysis-api.md#check-sampler-coverage) and export the sampled stacks.

```sh
vita-analyze flamegraph sys.p2pf --speedscope sys.speedscope.json > samples.json
```

Add `--elf APP.elf` for symbols and `--module NAME` if the recorded module
name differs from the file stem. A loader ELF may cover only the loader.
For [mach-o-vita and soloader](guest-profiling.md), check the actual
guest ranges before grouping PCs. An unmapped PC could also belong to a
stub, another module or generated code.

If you have an Occam PC sampling export with `HitCount` and function
metadata, rank functions directly. This is a capture-wide ranking.

```sh
vita-analyze occam samples.xml --rank-functions hits --limit 20 > hot.json
```

Inspect `function_ranking.functions` and `function_ranking.total_sample_hits`.
A high hit count can mean many cheap calls or a few
expensive ones. Use [PTM call history](../razor/README.md#capture-and-decode-cpu-trace)
or title counters to distinguish those cases. For callers from sampled
stacks, use [unwind and leaf recovery](../AGENTS.md#8-analyze).

For a new [DevKit PC sampling run](../razor/README.md#capture-and-decode-cpu-trace),
use the session socket and PID. Keep the raw file and its runtime maps
together. These commands require live hardware for the first step.

```bash
vita-devkit pamp --socket "$SOCK" samples.raw --mode pc-sample --pid "$PID" --seconds 1 --runtime-maps sample-maps
vita-analyze pc-samples samples.raw --json hits.json
vita-analyze rzr-write samples.raw samples.rzr --mode pc-sample --pid "$PID" --name game --runtime-maps sample-maps/run.json
vita-analyze occam samples.rzr --summary --sqlite samples.db > capture.json
```

If the port loads a guest, [supply both images when writing the RZR](guest-profiling.md#record-and-map-pc-samples).
Use `--macho` for Mach-O or repeat `--elf` for an Android shared library. Keep PC counts
separate from scheduler bars. An aggregate hit count cannot identify
which frame contained those hits.

For a suspected cache bottleneck, collect a separate [PMU pass](performance.md#cpu-and-waits)
on the same phase. Replace `GameMain` with the exact thread name.

```sh
vita-analyze pmu pmu.p2pf --thread GameMain --top 20 > pmu.txt
```

Read the first line before the ranking. Zero credited periods gives no
rate estimate. Large exclusions across switches or idle reads reduce
coverage. With a matching ELF and `arm-vita-eabi-nm`, add `--elf APP.elf`.
Compare stall cycles per 1,000 cycles for the same work. The report assigns
an interval to its ending PC. It cannot establish the cost of one instruction.

If allocation bookkeeping is hot, count mutations and queries separately.
In one port an index was updated on every allocation and free, yet the
workload never queried it. Deferring construction helped two scenes and
barely changed a third. Check all relevant scenes before keeping the change.

## Investigate a wait

Collect a short `--waits PID` pass with the current launch's PID. Start with
all threads, then focus on the thread that must progress for the next frame.
The thread selector below matches a substring.

```sh
vita-analyze waits waits.p2pf --top 20 > waits.txt
vita-analyze waits waits.p2pf --thread GameMain --top 20 > main-waits.txt
```

Check read counts, dropped observations and the split between running,
ready and waiting. Only threads observed executing enter the watch list.
With no WAIT records the command lists sampled PIDs and exits with an
error. Use those IDs only while that same process is still alive.

| Observation | Next check |
|---|---|
| Main thread nearly always running | Check hot callers, polling and limiter loops. A thread can burn CPU repeatedly checking a timer. |
| Worker waiting most of the time | Check whether the main thread was waiting for that worker. An idle worker may simply have finished its job. |
| Main thread ready but seldom running | Check affinity and which threads occupied that core during the delay. Collect a scheduler trace if you need individual transitions. |
| Wait on a display queue or fence | Compare nearby kicks and flips. Determine whether the deadline was already met before trying to remove pacing. |

For an Occam trace with syscall bars, follow the actual name or numeric
schema ID from the summary. Here the range clips the start of a call.

```sh
vita-analyze occam cpu.xml --find-syscall sceDisplayWaitVblankStart --range 2500:6500 > calls.json
```

Use `syscall_search.matches[].selected_start_ticks` and
`selected_stop_ticks` for overlap. `Start` and `Stop` describe the whole
call. Elapsed syscall time can include execution, blocking and preemption.
A long semaphore **signal** can include time when the signaling thread
was off-core. The wall gap between calls can also include preemption.
For repeated queries, export to a fresh SQLite file once and [intersect
the calls with scheduler data](analysis-api.md#inspect-a-cpu-window).

```sh
vita-analyze occam cpu.xml --sqlite cpu.db > export.json
```

To identify the signaler, look for matching object IDs and signal events
in that run. If several signals fit or the capture has no wake record,
leave the dependency unresolved. If there is a long period with **no
present**, [inspect a dump](../README.md#core-dumps-and-controller-captures).
Follow the wait chain to the producer. For example, a game thread can be
waiting normally while a rendering thread retries a failed allocation.

### Check system-core contention

If a thread change coincides with network timeouts, audio underruns or
late display callbacks, compare the same workload with the original
affinity. Include the affected operation, such as login or a camera turn.
Record the service latency or underruns alongside frame times.

The default sampler runs on core 3. For a separate diagnostic pass in
the [running session](../AGENTS.md#5-profile-the-cpu), use
`vita-devkit psp2prof "$HOST0" --sampler-core 0 --cores 0xE --seconds 4 --name core3`.
This observes cores 1–3 and moves sampler load to core 0. Inspect the
[per-core thread counts](analysis-api.md#check-sampler-coverage) or an
Occam scheduler trace. Verify where the threads actually ran and whether
a polling loop or continuously runnable worker displaced system work.
Repeat the service test without sampling.

[MH3's login test](https://github.com/Grarak/mh3-wii/blob/919c8f75182e37fe22aae83a03e537aa55f60860/docs/optimizations/threading/core-layout.md#L32-L44)
went from about two minutes to 13 seconds after moving a busy draw thread
off core 3. Short worker jobs still ran there. Choose placement from the
dependencies and measured load of the current title.

## Investigate GPU load

Start with an RZLV or PMON capture from the affected scene.

```sh
vita-analyze rzlv gpu.rzlv > gpu-summary.json
```

Check `collection_state`, `trace_complete`, `truncated_jobs`,
`pa_loss_records` and `busyness.available`. A numeric `busy_pct` may be
present even when coverage is insufficient. Check `busyness.scope` and
`window_us`. Use `gpu_busy_us` for elapsed busy time. Adding TA and 3D
times double-counts overlap, and `core_us` sums concurrent cores.

Request each secondary report independently so that missing events do
not discard a usable result from another command.

```sh
vita-analyze rzlv gpu.rzlv --frame-overview frames.json
vita-analyze rzlv gpu.rzlv --scene-overview scenes.json
vita-analyze rzlv gpu.rzlv --cpu-events display.json
```

- Inspect `processes[].longest` for long GPU brackets and `scenes[].phases`
  for expensive kicks. Older heartbeat-based PMON reports have a top-level
  `frames` list. A complete trace can lack the two fragment boundaries
  needed for a complete GPU frame. Use the scene or job data in that case.
- With sustained GPU activity, [rank draws and match shaders](../razor/README.md#decode-and-export).
  Check timing coverage before assigning cost to a shader. Capture snapshots
  outside your timing pass.
- For a view-dependent drop, reproduce the same camera path and check
  shader cache misses, texture restores and displayed cadence at the same
  points. Compare the slow view against a nearby control. A long display
  queue call alone cannot identify overdraw. Verify the effect of a shader
  change on frame times and image quality, beyond static instruction counts.
- For long gaps, inspect `events` in `display.json` for submissions,
  notification waits, superseded flips and VSync. The command fails without
  suitable libgxm or display bookmarks. If CPUX spans exist, check
  `processing_overlap.available` and `coverage_complete` in the summary.
  CPUX measures wall time including waits.
- If average FPS recovered but movement still looks uneven, check callback
  spacing and scheduling. In one port, a display callback shared a core
  with a new worker. Late callbacks bunched up within one refresh period.
  The average flip rate hid the problem.

### Test the potential gain

Before rewriting a hot subsystem, compare its cost with the time needed
to meet the frame budget. Repeat an unchanged control to measure noise.
Use a reversible diagnostic in one view, then restore it.

| Hypothesis | Cheap experiment | What would weaken it? |
|---|---|---|
| Blended geometry dominates 3D time | Omit that class of draws in a diagnostic build or use [replay masks](../razor/README.md#inspect-gpu-snapshots-and-shaders). | The pass barely changes across repeated runs. |
| Particle arithmetic limits the frame | Substitute a minimal compatible shader while keeping geometry, coverage and depth behavior as close as possible. | Static cycles fall but measured 3D time stays within the control spread. |
| A worker will save the main thread time | Measure the work that could overlap and the earliest consumer. Compare inline execution with a handoff using the same result. | The join, extra copies or consumer cost absorb the saving. |
| Streaming stalls presentation | Preload the same working set and retain it for the test. | The same hitch remains with no in-window reads or uploads. |

Omitting work can change visibility, blending, traffic and overlap. Treat
the difference as a sensitivity test. It does not predict an exact saving.
Keep a result only after confirming normal output on the real route.

For shaders, compare the compiled programs with
`vita-analyze shader-perf shader.gxp --stats --json shader.json`.
Run `vita-analyze rzlv capture.pmon --draw-overview draws.json --draw-metrics`
on a capture with draw IDs and the required metrics. Check the corresponding pass,
TA/3D overlap, total GPU busy time and displayed cadence separately.
[MH3's shader experiments](https://github.com/Grarak/mh3-wii/blob/919c8f75182e37fe22aae83a03e537aa55f60860/docs/optimizations/rendering/shader-specializations.md#L59-L86)
cut one estimate from 13 to 7 cycles without a clear 3D improvement.
Another change cut TA time while overlapping fragment work kept GPU
busy time unchanged. Redirect effort if the affected stage cannot move
the target metric.

## Evaluate an optimization

1. Record a baseline with the intended clocks, build, input, warm-up and
   scene. Check the launch PID, log creation and exit state each time. A
   failed launch once caused a port to measure a previous run's FPS log
   repeatedly. Use a fresh output directory for each run.
2. Change one thing. Alternate builds or use a reversible in-process switch
   when state can be restored. Verify the same camera, gameplay phase,
   image quality and game speed. Input replay alone cannot prove equivalence.
3. Run the timing pass without diagnostic stacks, snapshots, heavy logging
   or in-window trace transfers. Compare against repeat runs of the unchanged
   build. Record profiler findings separately. For capped gameplay report
   late frames per measured second, the longest hold and the target cadence
   alongside mean FPS. Reject windows that end up in a menu or transition.

```sh
vita-analyze occam baseline.xml --summary > baseline.json
vita-analyze occam candidate.xml --summary > candidate.json
```

For captures covering the same phase, compare one **named** stream using
each capture's clock. This Python example reports a single pair in ms.

```python
import json
from pathlib import Path

def frame_times(path, stream):
    cpu = json.loads(Path(path).read_text(encoding="utf-8"))["cpu"]
    matches = [row for row in cpu["frames"] if row["type"] == stream]
    if len(matches) != 1 or not matches[0]["longest"] or not cpu["clock_hz"]:
        raise ValueError(f"{path} needs a clock and multiple frames for {stream}")
    row = matches[0]
    ms = 1000 / cpu["clock_hz"]
    return {"frames": row["count"], "mean_ms": row["mean_duration_ticks"] * ms,
            "worst_ms": row["longest"][0]["duration_ticks"] * ms}

before = frame_times("baseline.json", "GPU Flip")
after = frame_times("candidate.json", "GPU Flip")
print(json.dumps({"before": before, "after": after,
                  "mean_delta_ms": after["mean_ms"] - before["mean_ms"]}))
```

A negative delta means the mean interval shrank for this pair. For whole
captures the mean uses the first-to-last frame span. Check for capture
gaps and changes of phase inside that span before comparing means. Inspect
the slow frames too. Compare the spread across independent runs before
claiming a win. If a worker finishes earlier but frames do not, check
whether a limiter consumed the recovered time. A shorter wait with slower
frames is a regression.

Record the control, one change, hardware and clocks, workload, build IDs,
number of runs, spread, visual checks and decision. State whether the gain
was CPU headroom, displayed throughput, pacing, latency or load time.
Recheck the new limiting stage. Include negative results so a later
investigation can skip the same experiment. If CPU cost is spread over
many compiled functions, consider a [PGO comparison](../pgo/README.md).

Keep the original evidence, the command line, the comparison window and
the result for each build. [Perfetto alignment](../razor/README.md#combining-captures-in-perfetto)
can place independent runs side by side for comparison. It cannot prove
a cross-run dependency.
