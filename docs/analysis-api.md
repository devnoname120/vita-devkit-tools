# Reusing the performance readers from Python

Use these checkout modules for queries the [CLI](performance.md) cannot
express directly. They are internal functions. Record the checkout revision
with the results. Run Python in the directory containing your captures with
the [checkout environment](../AGENTS.md#start-from-a-checkout) active.
Set `TOOLS` to the absolute path of the checkout and run this prelude once
before any of the examples.

```python
import json
import os
import sys
from collections import Counter
from pathlib import Path

root = Path(os.environ["TOOLS"])
sys.path[:0] = [str(root / name) for name in ("razor", "profile", "devkit")]
import cpu_summary
import occam
import perf_data
import rzlv
```

## Check sampler coverage

[`perf_data.read_p2pf(Path)`](../profile/perf_data.py) returns a dictionary.
`hz` is the requested rate. Each sampling round reads multiple cores.
Counting all rows as separate rounds overstates the rate. Dividing by
requested Hz can understate load when the sampler falls behind.

```python
cap = perf_data.read_p2pf(Path("sys.p2pf"))
samples = cap["samples"]
if not samples:
    raise ValueError("No PC samples. Check the run log and capture window.")

# The low two bits identify the core. Higher bits identify the round.
rounds = len({row[4] >> 2 for row in samples})
elapsed_us = (samples[-1][0] - samples[0][0]) % (1 << 32)
rate = (rounds - 1) * 1_000_000 / elapsed_us if elapsed_us and rounds > 1 else None
hits = Counter((cpu & 3, pid, tid) for _, pc, tid, pid, cpu, *_ in samples
               if pc != 0xffffffff)
top = [{"core": core, "pid": pid, "tid": tid, "samples": n,
        "thread": cap["threads"].get(tid, (None, None))[1]}
       for (core, pid, tid), n in hits.most_common(10)]
print(json.dumps({"requested_hz": cap["hz"], "observed_hz": rate,
                  "rounds": rounds, "complete": cap["complete"],
                  "dropped": cap["dropped"], "top": top}))
```

This estimates the rate of retained rounds across a single capture. The
sampler limits captures to 600 seconds, shorter than a 32-bit microsecond
wrap. Check `complete` (end record) and each drop count separately.
The top list counts valid PCs. Those counts alone cannot distinguish
blocking from preemption or establish exact time spent on a core.

| Field | Shape and interpretation |
|---|---|
| `samples` | Tuples `(time_us_low, pc, tid, pid, cpu_word, svc, user_pc, user_lr)`. PC is a recent branch destination. |
| `threads`, `modules` | TID → `(pid, name)` and PID → list of `(address, size, permissions, name)`. Resolve addresses within the correct process. |
| `waits` | Tuples starting with `(time_us_low, tid, state, wait_type, wait_id, svc, user_pc, user_lr)`, then eight possible kernel return addresses. Use [state and wait names](../profile/waits.py). |
| `wait_objects` | `(wait_id, wait_type)` → `(lookup_result, name)`. A failed or missing lookup leaves the name unknown. |
| `pmu` | `(cpu_word, event0, …, event5, cycles)`. Join on the entire CPU word. Follow [PMU interval checks](../profile/pmu_attr.py) before subtracting counters. |
| `snapshots` | Time and core references only. Use [the unwinder](../profile/unwind_snapshots.py) for stack bytes and CFI. |
| `wait_dropped`, `pmu_dropped`, `stack_dropped` | Loss per optional stream. Check `pmu_failed` (core mask), `pmu_refused` (thread count) and `stack_skipped` separately. |

## Inspect a CPU window

[`occam.read_xml(path)` and `occam.read_sqlite(path)`](../razor/occam.py)
return tables keyed by name, each containing row dictionaries. Pass a
`Path`. For native CPU RZR, unpack `tables, skipped = occam.read_rzr(path)`
and inspect the skipped data. Static code exports lack a CPU timeline.

The following query uses the [SQLite export](performance-cookbook.md#investigate-a-wait)
to report all intersecting syscall bars, including pairs outside the top-ten
lists. It measures how much of each call overlaps a scheduled run of the
same physical thread. The range is in capture-relative ticks with an
exclusive stop. Keep the window short when inspecting individual calls.

```python
tables = occam.read_sqlite(Path("cpu.db"))
window = (2500, 6500)
summary = cpu_summary.summarize(tables, window=window)
threads = {row["ProcessThreadId"]: row for row in tables["Thread"]}
if not tables.get("SyscallBar"):
    raise ValueError("No syscall bars in this capture")
runs = {}
for row in tables.get("ThreadBar", []):
    a, b = max(window[0], row["Start"]), min(window[1], row["Stop"])
    if a < b:
        runs.setdefault(row["ProcessThreadId"], []).append((a, b))
calls = []
for bar, thread, start, stop in cpu_summary.syscall_intervals(
        tables, threads, window, pid=None, tid=None):
    overlap = rzlv.intersection(runs.get(bar["ProcessThreadId"], []), [(start, stop)])
    calls.append({"pid": thread["ProcessId"], "tid": thread["ThreadId"],
                  "syscall": bar["SyscallId"], "bar": bar["SyscallBarId"],
                  "start": start, "stop": stop, "elapsed_ticks": stop - start,
                  "observed_scheduled_ticks": sum(b - a for a, b in overlap)})
print(json.dumps({"clock_hz": summary["clock_hz"], "window_ticks": window, "calls": calls}))
```

The remaining time can include blocking, preemption or missing scheduler
records. Check core coverage and trace gaps. Even a scheduled interval may
include interrupt work. For wall time across several overlapping calls,
use `cpu_summary.interval_ticks(ranges)`, which measures the union.

| [CPU summary function](../razor/cpu_summary.py) | Result |
|---|---|
| `summarize(tables, window=None, pid=None, tid=None)` | CLI `cpu` object with cores, processes, threads, frame groups and optional syscall summary. Scheduling bars are clipped. Frame statistics count only fully enclosed rows and skip Dummy Sync. |
| `syscall_summary(tables, window, pid, tid)` | Totals and top ten pairs by duration and count. A partially intersecting call counts once. |
| `syscall_search(tables, query, window, pid, tid)` | `matches` by exact name or numeric schema ID string, with original and clipped bounds and available object labels. |
| `marker_search(tables, query, window, pid, tid, order="time", limit=None)` | Exact marker matches. `duration_ticks` covers the full marker. Subtract the two selected endpoints for the part inside the window. |

## Inspect GPU activity

[`rzlv.read_live(path)`](../razor/rzlv.py) reads RZLV, PMON and GPU RZR.
For multiple embedded traces pass `gpu_trace=slot`. With `keep_samples=False`
the reader can omit metric sample detail. Check quality before drawing
conclusions from a busy percentage.

```python
capture = rzlv.read_live(Path("gpu.rzlv"))
report = rzlv.summarize(capture)
busy = report["busyness"]
if not report["trace_complete"] or not busy["available"]:
    raise ValueError("Check capture loss, coverage and collection state")
print(json.dumps({"scope": busy["scope"], "busy_pct": busy["busy_pct"],
                  "window_us": busy["window_us"], "truncated": report["truncated_jobs"],
                  "overlap": report.get("processing_overlap")}))
```

| Function | Inputs and limits |
|---|---|
| `rzlv.own_jobs(capture, pid=None)` | TA and 3D jobs across processes unless filtered. Job `start_us` and `end_us` use PA microseconds. An unknown PID cannot establish title ownership. |
| `rzlv.summarize(capture, pid=None)` | Quality, busy-time unions and optional CPUX overlap. Check `truncated_jobs` and `pa_loss_records` even for stopped traces. |
| [`rzlv.cpu_events(capture, pid=None)`](../razor/gpu_cpu.py) | Native GXM and display `events` plus `skipped` unmatched endpoints. Divide PA ticks by `pa_mhz` for PA microseconds. |
| `rzlv.clock_mapper(capture)` | Returns a function mapping PA microseconds to kernel microseconds from RZLV CLCK records. Raises `ValueError` for missing or invalid anchors. Stay inside recorded brackets. |
| `rzlv.intersection(first, second)` | Returns disjoint intersections of two lists of `(start, stop)` pairs. Both inputs must use the same clock and units. |
| `rzlv.processing_overlap(capture, jobs, pid=None, gpu_complete=False)` | Pass matching jobs and `gpu_complete=report["trace_complete"]`. Prefer the summary's precomputed result. Check `available`, `reason` when unavailable and `coverage_complete`. CPUX includes waits. |

For cross-source joins, check [clock origins and capture identity](../razor/README.md#aligning-cpu-and-gpu-data).
A clock conversion alone cannot establish that two events belong to the same launch.

## Compare motion and input age

Use this after [checking the display path](performance-cookbook.md#check-motion-and-input-latency).
The example expects **title-provided** `flips.jsonl`. Adapt the field names
to your port. The profiler cannot infer the game's clock or the input that
produced an image. Each line describes one confirmed presentation, in order.

| Field | Meaning |
|---|---|
| `segment` | Change this at a pause, clock reset, speed change or gap in the evidence. Analyze real-time motion only. |
| `shown` | Consecutive presentation index. Preserve gaps for missing observations. Discarded work has no presentation index. |
| `game_us` | Game time represented by this image, including interpolation. |
| `flip_us`, `input_us` | Confirmed flip and the associated input read, in microseconds on one monotonic clock. Omit `input_us` if unknown. Carry it with the packet rather than choosing the newest input at flip time. |

```python
from statistics import mean

errors, ages = [], []
previous = None
with Path("flips.jsonl").open(encoding="utf-8") as stream:
    for line in stream:
        row = json.loads(line)
        flip = row["flip_us"]
        if row.get("input_us") is not None:
            if row["input_us"] > flip:
                raise ValueError("Input follows flip. Check clocks and packet identity.")
            ages.append(flip - row["input_us"])
        if (previous is not None and previous["segment"] == row["segment"]
                and row["shown"] == previous["shown"] + 1):
            wall = flip - previous["flip_us"]
            game = row["game_us"] - previous["game_us"]
            if wall <= 0 or game < 0:
                raise ValueError("Check timestamp order and segment boundaries.")
            errors.append(abs(wall - game))
        previous = row

def describe(values):
    return {"count": len(values), "mean_us": mean(values) if values else None,
            "max_us": max(values, default=None)}

print(json.dumps({"pacing_error": describe(errors), "input_to_flip": describe(ages)}))
```

The counts can differ. The first flip in each segment can have a known input
age but no preceding interval. Missing inputs leave the latency estimate
unknown. Compare the same motion and target cadence across runs.
