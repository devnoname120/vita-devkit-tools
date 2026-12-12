# Razor capture and analysis

For an existing capture, start with the [performance cheatsheet](../docs/performance.md)
or the [slow-frame walkthrough](../docs/performance-cookbook.md#find-a-slow-frame).
For a proposed rendering change, [measure the potential gain](../docs/performance-cookbook.md#test-the-potential-gain)
and [check the resulting cadence and latency](../docs/performance-cookbook.md#check-motion-and-input-latency).

Choose the capture path by target and available modules. Run the examples
from the repository root. For installed host commands, see `vita-devkit list`
and `vita-analyze --help`.

| Goal | Capture route | Read the result |
|---|---|---|
| DevKit GPU counters and frame snapshots | [Loaded native modules](#use-sonys-modules-on-a-devkit) through the running debug host | `vita-analyze rzlv` for PMON, `vita-analyze sgx` for snapshots |
| GPU metrics in a GXM application on DevKit or configured retail | [Embed the recorder](#embed-the-recorder) and record to `.rzlv` | [Decode and export](#decode-and-export) |
| CPU scheduler, syscalls, PC samples or PTM on a DevKit | [PAMP capture](#capture-and-decode-cpu-trace) through the host socket | `vita-analyze cpu-trace`, `pft` or `occam` |
| CPU profiling on retail | [psp2prof or DTrace](../AGENTS.md#5-profile-the-cpu) | `vita-analyze perf-data`, `unwind`, `flamegraph` or `pftrace` |

Check [retail hardware results](../RETAIL.md#status) separately from the
[DevKit SDK inventory](parity/README.md). Retail live metrics use resident
pamgr without a Razor HUD. A retail snapshot requires the additional
[compatible capture module](../RETAIL.md#razor). Full DevKit PAMP/PTM,
GPU replay and all 54 trace configurations have no equivalent retail
coverage claim.

## Use Sony's modules on a DevKit

Use the socket and file-serving directory of the same running debug host.
`PID` is the debuggable application's PID from LOADP. For GPU capture the
application must load `SceRazorHud` or `SceRazorCapture` before GXM
initialization and call `sceGxmPadHeartbeat` each frame. The host can issue
requests to the loaded Sony modules without linking the recorder in this repo.

In a VitaSDK title, call `sceSysmoduleLoadModule` with
`SCE_SYSMODULE_RAZOR_CAPTURE` for frame snapshots or
`SCE_SYSMODULE_RAZOR_HUD` for performance tracing. Load the module before
`sceGxmInitialize` and keep `sceGxmPadHeartbeat` in the render loop.

```sh
python3 razor/target.py --socket "$SOCK" --pid "$PID" inspect
python3 razor/target.py --socket "$SOCK" --pid "$PID" --host0 "$HOST0" start gpu.pmon --group 39
python3 razor/target.py --socket "$SOCK" --pid "$PID" --host0 "$HOST0" stop gpu.pmon
python3 razor/target.py --socket "$SOCK" --pid "$PID" --host0 "$HOST0" capture frame.sgx
python3 razor/rzlv.py "$HOST0/gpu.pmon" --counter-csv counters.csv --event-csv events.csv --trace gpu.json
```

`stop` and `capture` can wait for the completed file. Use a fresh output
filename per trace and give the app enough time to render a frame between
`start` and `stop`. `cancel` requests that the HUD discard the active trace.
Optional startup settings for the native HUD can be staged before launch.
`capture-status` reads the native 3.65 frame-capture-in-progress flag.

Use an explicit Vita device path to select the title's native capture
destination. Its directory must already exist and be writable by the title.
Choose a fresh filename because the native writers can replace a file and
the host only checks for existing files under `host0:`.

```sh
python3 razor/target.py --socket "$SOCK" --pid "$PID" capture app0:/frame.sgx
python3 razor/target.py --socket "$SOCK" --pid "$PID" --host0 "$HOST0" start app0:/gpu.pmon --group 39
python3 razor/target.py --socket "$SOCK" --pid "$PID" stop
```

`configure` also accepts a device path. `configure` and `start` still need
`--host0` to serve their settings files. For a device destination the
trigger returns when the request is issued. The DevKit verified both formats
under the host-launched title's `app0:` directory. Other paths are subject to
native title permissions. Wait for the writer to finish before retrieving a
file with `app_data.py get` where the file service permits reads.

For the audited 3.65 HUD, `hud-info` reports the native performance
mode, enabled flag and display duration. Use `hud-display on` or
`hud-display off` to change the flag and `hud-frames N` to set the
display duration. These commands use the existing socket and PID and
verify the native layout before a write.

Use the startup configuration commands for a title that loads Sony's HUD.
They create `hud_settings.ini` in the served `host0:` directory.

```sh
python3 razor/target.py --host0 "$HOST0" configure-hud --gpu-hud 1 --cpu-hud 0 \
    --cores 4 --firmware 0 --frames 7 --scene-colors 1
python3 razor/target.py --host0 "$OTHER_HOST0" configure-live --group 3
```

`configure-hud --enable 0` disables the Razor HUD features. Use `--hud 0`
to clear both overlay flags before enabling either one separately.
`configure-live` selects one of the four native live groups.
The native HUD searches `host0:`, `app0:`, `sd0:`, and `ux0:data/` in that
order. If all four files are absent, the initialized defaults select HUD
mode with a one-frame display interval.

`trace-ring-size` reports the active native trace allocation in bytes.
Wait for the title to process the requested configuration before reading it.
The in-title getter can report the default capacity during the first
heartbeat of a mode change.

For runtime control from a VitaSDK title, include
[`recorder/native_trace.h`](recorder/native_trace.h) and link
`SceRazorHud_stub_weak` as for native live metrics. Load the HUD module before
GXM initialization. `sceRazorHudReloadSettings()` rereads the native INI
search paths after initialization. In trace mode the title can select a
different group with `sceRazorGpuTraceSetMetricsGroup()`. The change discards
the unsaved contents of the preceding group. `sceRazorGpuTraceSetFilename()`
selects the next output and the counter width. Use the two ring byte getters
to inspect capacity and use during recording, and `sceRazorGpuTraceTrigger()`
to request a save at the end of the frame. Check native integer return values
for negative errors.

`hud-buffer-history` reads the native GPU Buffers graph, including peaks
for the VDM, vertex, fragment, fragment USSE and parameter buffers. Values
are returned in the widget's recorded order. The widget can report its own
rendering context's capacities, and it keeps no context ID for each sample.
`hud-frametime-history` reads the vertex, fragment and total frame
durations shown by the native GPU Frametime graph in milliseconds.
`hud-gpu-jobs` reads the latest completed buffer feeding the native GPU
Jobs widget. It includes typed firmware and GPU job intervals, frame and
scene identities when supplied, and native parameter-buffer events. The
reported lane counts are the configured display settings. Enable the GPU
HUD and let the title render before querying it.

```sh
python3 razor/target.py --host0 "$HOST0" configure gpu.pmon --group 39 --frame 600
```

The startup command creates `hud_settings.ini` and requires a fresh file.
Add `--filename-count 3` to name saves `gpu000.pmon`, `gpu001.pmon`, and
so on. The first automatic save and later in-title
`sceRazorGpuTraceTrigger()` calls share the counter.
Runtime start uses a per-request settings file under `host0:/.razor/`. When
validating the 54 groups, repeat the same render sequence for each group listed
by `rzlv.py --list-groups`, use distinct outputs, and compare decoded selectors
and nonzero counters. Check which groups actually include draw and tile
signals before comparing their correlation. Run the frame snapshot in its own
capture window. See [PARITY.md](PARITY.md) for the DevKit capture and SDK
reader comparison results.
Allow additional `--wait` time when saving a 96 MiB PMON over host0.

Use `target.py --host0 "$HOST0" configure-report --format csv` to enable
the native console report at startup. Include a relative prefix, such
as `results/jobs`, to save the report under host0. Repeat `--format` to
enable any combination of `txt`, `csv` and `xml`.
`hud_report.py FILE` reads the three file formats as JSON. The native
file writer buffers output. The reader retains complete rows and flags an
unfinished XML document.

### Native live metrics from a DevKit title

For Sony's four live metric groups, add [`recorder/native_live.c`](recorder/native_live.c)
to the title and link `SceRazorHud_stub_weak`. Load
`SCE_SYSMODULE_RAZOR_HUD` before GXM initialization and put the following
settings in the title's `hud_settings.ini`.

```ini
ENABLE=1
HUD=0
TRACE=0
LIVE=1
```

After the first heartbeat, call `razor_native_live_start(&capture, path,
group, buffer_bytes, frame)` with a null-initialized `RazorNativeLive *`.
Call `razor_native_live_sample(capture, frame)` after each subsequent
heartbeat and `razor_native_live_stop(&capture, frame)` after the last
`sceGxmFinish`. Check each return value for a negative native or I/O
error. The title may start another capture with a different group after
a successful stop. The writer alternates two caller buffers and streams
Sony's completed entries to the existing RZLV container.

Use `rzlv.py` to read native job, frame and parameter-buffer results.
Each batch preserves its reported capacity, entry and overflow counts
and PA-microsecond bounds. A 64 KiB buffer per slot held the DevKit
fixture's per-frame batches. Choose a larger capacity when needed.

## Embed the recorder

Link `SceRazorCapture_stub_weak`, `ScePamgr_stub`, `ScePower_stub`, `SceGxm_stub`,
`SceSysmodule_stub` and the `SceGpuEs4User_stub` generated from
`recorder/SceGpuEs4User.yml`. Keep the generated `gpu_groups.h` beside
`razor.cpp`. Call `initialize()` before `sceGxmInitialize()` and
`frame()` after each `sceGxmPadHeartbeat()`, as in `examples/razor.sh`.

To schedule a snapshot by its native GXM heartbeat index, pass
`capture=host0:/frame.sgx,capture-native-frame=120` to `initialize()`.
`capture-frame` schedules the next native frame after the requested number
of recorder heartbeats. Choose one trigger for a capture.
The recorder can load the DevKit's native RazorCapture sysmodule when no
compatible module is installed at `ur0:data/librazorcapture_es4.suprx`.
Pass `salvage=host0:/salvage.sgx` to the same before-GXM initializer to arm
Sony's native salvage capture. The worker retains information about recent
GXM jobs. A normal run produces no salvage file. When the firmware produces a
salvage SGX, use `sgx_capture.py` to inspect it. Its memory can reflect writes
after the recorded job.
Salvage may omit a scene footer. If a job ends with a memory-end marker
followed by another scene or the file footer, the inspector keeps the job
and marks the missing footer in its report. Replay uses the captured scene
boundaries and still requires complete VDM and the referenced resources.
If a later retained job has no mapped command stream, the inspector lists
its saved surface and memory records under `unattributed_jobs` in the JSON
report. Replay continues with the surviving scenes and reports the missing
scene header.

The four existing `group=0..3` live configurations remain available. Use
`trace-group=0..53` to select one of the full trace configurations:

```cpp
razor::initialize("live=host0:/gpu.rzlv,trace-group=39,sample-us=10,start=600,frames=10,trace-mib=8");
```

`group=` and `trace-group=` are mutually exclusive. Each capture selects one
hardware configuration; the 54 configurations cannot run simultaneously.
List their names with:

```sh
python3 razor/rzlv.py --list-groups
```

`sample-us=` sets the PA sampling period in microseconds (default 40 for live
groups, 3 for trace groups). The corresponding hardware period must fit
32..65535 PA ticks. Use 10, 3 or 1 microsecond for the low, medium or high trace
rates. Every trace group enables both counted and sampled GPU records. A
counted record contains every selected bit counter; a sampled record contains
the instantaneous 64 selected signal bits for each of the four GPU cores.

The buffer still bounds the window: all 256 counted channels plus sampled
values consume considerably more space than a live group. At high rates an
8 MiB buffer may cover less than one frame. A full buffer stops collection;
`frames=` is an upper bound, not a guarantee that many frames were captured.
The maximum buffer remains 64 MiB; allocation can fail when the device lacks
enough contiguous memory. Keep GPU clocks fixed during comparisons.

PERF is loaded when available, following the native HUD setup. An already
loaded PERF module is left owned by its caller. With retail-cp's resident
pamgr, recording can also proceed when the user PERF module is unavailable.
The PA registration/start results determine whether the capture succeeded.

With the recorder's `cpu` option, bracket the game or render thread's work
with `begin_cpu_work()` and `end_cpu_work()` on one thread. CPUX intervals
measure wall time, including waits and preemption. The `scenes` option records
application scene and draw metadata through the scene hooks in
[razor.h](recorder/razor.h). Use `--scene-csv` for those SCNE records.
Application ordinals can differ from native PA scene IDs.

The recorder saves the main PA buffer after the window. Optional CPUX and
SCNE records can write to the output file every heartbeat. Check for I/O
overhead when saving to `host0:`, and take GPU snapshots in a separate run.
On retail the trace buffer shares [PhyCont](../RETAIL.md#memory) with the
application and other profilers.

## Decode and export

```sh
python3 razor/rzlv.py gpu.rzlv --json gpu.json --csv jobs.csv \
    --counter-csv counters.csv --event-csv events.csv --trace timeline.json
```

To rank the metric series by their similarity score and compare them with
a selected metric, use its ordinal and core from the counter CSV. Supply
the `ticks` column values for a selected range, or omit the range to use
the full retained trace.
The same `--metric-range START:STOP` selects samples for
`--counter-csv`. Counted and sampled clocks are selected independently.
Use `--timeline-csv FILE` for one metric row per GPU core and samples as
columns. Each retained PA epoch has separate counted and sampled axes.
The counted axis includes job, draw and tile rows when available.
Add `--timeline-seconds` for SDK-style relative-time headers, measured
from the full capture origin even when a selected range is exported.

```sh
python3 razor/rzlv.py gpu.pmon --metric-analysis metric-analysis.json \
    --metric-reference 7:0 --metric-range "$START_TICK:$STOP_TICK"
```

The report includes the actual first and last sample ticks. Correlation
uses aligned retained samples. A `null` coefficient indicates different
sample positions.

`--metric-envelope 7:0 --metric-bins 120` adds a histogram envelope to
that report with the average, maximum and sample bounds for each column.
Each selected series has a minimum, maximum, unsigned sum and
`range_utilization_pct`. Razor computes utilization relative to 100 for
percentage series and to the full series' highest value for count series.
Use `--frame-overview frame-overview.json` for frame duration and TA, 3D
and overlapping work over complete native frame brackets.
Use `--timeline-event-mode overview` with `--timeline-csv` for all-core
vertex, fragment and firmware activity rows. A cell is active when any
core is active. Draw, tile and counter rows retain their core identities.
Repeat `--timeline-event-core CORE` to select the visible per-core event
lanes. In Overview, combined jobs still include all four cores. In
Detail, the filter applies to the individual job, draw and tile lanes.
Counter rows retain their separate metric scope.
`--timeline-metric-layout sdk-default` uses the SDK's visible metrics and
default order for the capture's hardware selectors.
Add `--timeline-event-stats` with `--metric-range START:STOP` for the SDK's
event-lane utilization, total event time and idle time. All-core job rows
count the union of activity across the selected interval. Use
`--metric-analysis` for the metric sidebar's utilization, min, max and sum.
`--scene-overview scenes.json` groups the native kicks by process, frame
and scene. It reports the master draw count when captured, observed draw
counts by metric, phase durations, and each kick's early-flush and
macrotile details.
`--draw-overview draws.json` ranks observed draw intervals by frame and
hardware metric. It reports the four core durations, their average,
and time overlapping the opposite GPU phase on each core.
`--draw-sort scene` orders by the recorded GPU phase duration of each
scene, then by draw cost.
`--draw-sort submission` follows the recorded scene and draw indices.
`--draw-sort sdk-frame` starts from that submission order and applies the
SDK's descending-duration sort to the available report rows, including
its handling of tied durations. `--draw-sort sdk-scene` uses the SDK's
four-core scene mean and scene comparator. It compares individual draw
durations only within the same scene. Both options take the retained Linux
draw correlations as their input.
Draw durations and overlap use the SDK's integer average across four cores.
`overlap_fraction` reports the portion of the averaged draw time that
overlaps activity in the opposite GPU phase.
`--draw-metrics` adds cycle-weighted USSE processing averages for M37,
M38 and M41. Each value uses complete counted windows on the draw's
GPU cores and reports the number of contributing cycles.
Use `--sdk-draw-windows windows.json` on a native PMON or GPU RZR for
stock Razor's per-core draw windows and unweighted averages. The SDK
pairs counted and sampled packets by index. The report gives both
inclusive counted indices and their PA ticks within each loss epoch.
For numbered scenes with a recorded master draw count, `scene_associations`
lists every master draw slot, each slot's indices into the epoch's
`windows` array, and its four-core mean duration and overlap. Slots without
any attached sample have empty indices and zero measured ticks. The
association uses the full sample windows and the native attachment routine's
scene bounds from the decoded trace kicks.
`--sdk-kick-overview kicks.json` reconstructs stock kicks from the counted
Job Active brackets and B2 bookmark streams. It reports unavailability for
each epoch with missing lanes or markers or an unsupported continuation.
Add `--sdk-kicks` to use those reconstructed scenes in the draw overview,
SDK draw-window or shader-timing report. It groups split vertex kicks and
uses native SPM, macrotile and fragment continuation flags. Split vertex
scenes were checked on a saved M36 trace. Fragment continuation cases
were checked with controlled records passed to the stock reader.
`--draw-numbering frame` adds frame-wide draw indices where the embedded
replay trace can be aligned with its archived SGX.

```sh
python3 razor/rzlv.py capture.pmon --draw-overview draws.json --draw-sort scene --draw-metrics
python3 razor/rzlv.py frame.rzr --gpu-trace 0 --draw-overview draws.json --draw-sort sdk-scene --sdk-kicks
python3 razor/rzlv.py frame.rzr --gpu-trace 0 --shader-overview shaders.json
```

For a separate SGX and PMON, select the trace's native epoch, PID and frame.
`--scene-overview` lists those IDs. Razor verifies every scene's native
master draw count before adding frame-wide indices or shader bindings.

```sh
python3 razor/rzlv.py trace.pmon --snapshot frame.sgx --snapshot-frame 0:0x52f59:8 \
    --draw-overview draws.json --draw-numbering frame --shader-overview shaders.json
```

Add `--link-draw SCENE:DRAW` to include that draw's captured API and VDM
records, matching vertex or fragment timing rows, and native timeline
intervals in the draw report. An unsampled draw still has its SGX records.

For the shader report, select an embedded replay trace. Each accepted
frame has corresponding scene ordinals and matching native master draw
counts or observed terminal indices. Complete master counts also allow
matching when short draws were missed by sampling. The report groups timings
by captured GXP address and content, lists the contributing draws and
averages their overlap fractions. Use `--shader-sort index` to order by
captured program index. `--shader-sort sdk-duration` starts in that index
order and applies the stock duration sort to the reported shaders. The
stock frame model can have extra shader rows and a different starting
order, both of which affect ties.
Use `--shader-identity compiled` to group by captured primary and secondary
USSE addresses and code bytes. This also includes driver shaders without
GXP metadata. The report shows each shader's compiled code hashes and the
number of draws with retained timings, alongside all matching SGX draws.
With this option, `--shader-sort index` orders the compiled pairs by first
use in the SGX. Use `--shader-identity native` to distinguish compiled
programs by the stock memory-version keys and launch operands. The native
mode requires a complete single-frame SGX and rejects unresolved memory
requests instead of assigning partial resource IDs. Add
`--shader-timing sdk-windows` to aggregate the stock
draw windows on retained, numbered kick groups. It requires native master
draw counts and a trace with sampled draw IDs. The default uses the
correlated draw intervals.

```sh
python3 razor/rzlv.py frame.rzr --gpu-trace 0 --shader-overview shaders.json \
    --shader-identity native --shader-timing sdk-windows --sdk-kicks --shader-sort sdk-duration
```

`--cpu-events cpu-events.json` exports libgxm scene construction and
kicks, notification waits, synchronization calls, display queue calls,
framebuffer submissions and vertical synchronization on the PA clock.
`--trace` places these events on separate Perfetto tracks alongside the
GPU jobs. Scene spans link to native GPU groups where the captured PID,
frame and scene match. Ambiguous endpoints and capture gaps stay
unpaired. Display submissions distinguish immediate and scheduled flips.

Use `--metric-name TEXT`, repeatable `--metric-core N`, and
`--metric-hide-phase vertex` or `--metric-hide-phase fragment` to filter
the report. Hiding either phase also suppresses metrics associated with
both phases. `--metric-verified-only` follows the stock catalog's Verified
attribute. Use `--metric-sort name` for caption then core, or
`--metric-sort ordinal` for catalog order.
Use `--metric-sort sdk-default` for the visible graphs and order from the
shipped SDK metric-group layouts. `--metric-sort sdk-similarity` ranks
by the SDK's cached full-capture scores. Range statistics still follow
`--metric-range`.

The same flags accept native `.pmon` input. A native capture begins with PA
ticks and may have no kernel clock anchors. In that case the trace timeline
uses a relative origin. Process, scene, draw and tile IDs appear when the
corresponding native records are present.
Native PA bookmarks include decoded stage, PID, frame and scene fields
under `gpu_metadata`. They appear in JSON and Perfetto even for groups
whose selectors leave timed GPU jobs unavailable.
When the native PMON footer records a capture owner, `pmon.target_info`
reports the PID, process name, SDK version, libgxm build and parameter
buffer allocation. A native RZR also exposes its common archive host and
user fields in `rzr_gpu_trace.archive` when recorded.

- PMON summaries include the stock metric-group, trace-size and trace-rate
  captions, plus the QMON system software version. A captured process-name
  table labels observed GPU PIDs. The capture-owner row includes its SDK
  version, libgxm build, parameter buffer and GPU clock mode. Native archive
  host/user fields and the PMON target timestamp are reported when available.
- JSON includes raw counted samples, sampled words, all available named SGX
  signals, derived metrics, native bookmarks, jobs, scene groups, draw/tile
  intervals and explicit loss records.
- Counter CSV contains the named signals and available derived metrics for
  every sample/core. `sampled` distinguishes instantaneous sampled values from
  accumulated counted values. Catalog ordinals distinguish alternate metric
  equations that share an identifier or caption.
- Event CSV contains native draw/tile intervals with process, frame, scene and
  parent-job correlation. Draw numbers are local to their native scene.
  `tile_packed` retains the native 16-bit tile identifier; `tile_yx` preserves
  the catalog's coordinate-format flag. It is not converted to framebuffer
  pixel coordinates or assigned a guessed MSAA/tile size.
- The Chrome/Perfetto timeline includes jobs, derived metric counter tracks,
  native bookmark instants, draw/tile intervals and optional CPUX wall spans.
  Native PA tick timestamps are retained; fractional microsecond intervals are
  preserved in the timeline and CSV exports.
- `--tile-heatmap DIR` writes PNG grids and timing JSON from the sampled PDS
  tile intervals associated with native jobs. Group 53 supplies this signal.
  The values sum GPU core occupancy per tile and report dropped associations
  or truncated intervals. The occupancy PNG scale is relative to the peak.
  With USSE lane counters, the exporter also writes an efficiency grid on a
  0–100% scale. Each tile reports the fraction of its occupancy covered by
  complete counter windows assigned to it.
- For group 53 with consecutive counted and sampled columns at the same rate,
  the export also includes `razor_maps`. These use Razor's sample index pairing,
  fragment-job ranges and per-core trimming. Each tile reports the PDS sample
  count and time, the mean USSE processing percentage across its samples, per-pipe
  percentages and ISP flush counts. `isp_flushes` lists the triangle-count limit,
  discard or translucent overlap, and tile or pass-type change counts in that
  order. When the capture supplies Fragment Processing PDS Draw samples, each
  tile also lists its draws by decreasing PDS time. `--heatmap-draw N` limits the
  inverse coverage report to one native draw index and reports the average over
  the four GPU cores. The numeric grid uses capture coordinates before clipping.
- The exporter writes a combined red PDS and green USSE map. Use
  `--heatmap-ceiling US` for a fixed absolute PDS color scale and
  `--heatmap-labels pds-time` or `--heatmap-labels draw-count` for labeled SVGs.
  Overlay a matching captured surface by selecting the native map and the SGX
  scene explicitly. The sampled scene IDs can repeat across replay frames.
- Use `--gpu-trace SLOT --heatmap-original-shaders` with `--tile-heatmap`
  to require a group-53 RZR trace recorded with the original shaders.
  The RZR summary lists the recorded fragment and vertex selections or
  leaves them unknown when the archive omits their records.

```sh
python3 razor/rzlv.py replay.pmon --tile-heatmap tiles --heatmap-draw 0 \
    --heatmap-ceiling 120 --heatmap-labels pds-time --heatmap-overlay frame.sgx \
    --heatmap-map 1 --heatmap-scene 0 --heatmap-visibility 128
```

`--frame-overview frames.json` reports complete fragment brackets per process.
For the final bracket in each trace epoch, the first complete fragment kick
tagged with the same PID and the next native frame number can provide the
end tick even when its scene number is unknown. The report labels that end
`next_frame_fragment_kick`. It includes absolute frame numbers, idle and
active ticks, TA/3D overlap, four-core phase averages and shortest, longest
and mean utilization.
Time values use the recorded `pa_mhz` clock. Use `--pid` to select a process.
For native PMON recorded before SDK 1.500, the same option reports complete
intervals between `sceGxmPadHeartbeat` records. These intervals leave the
native GPU frame number unset and include measured activity within each interval.

`--pid 0x...` filters correlated jobs and draw/tile events. Hardware counter
streams measure system GPU-core activity and remain explicitly labeled with
that scope. They are not charged to the recorder's PID.

The recorder's optional `scenes` records are application annotations. They
remain separate from the native scene groups under `gpu_instrumentation`.
Application heartbeat numbers and SCNE ordinals are never substituted for
native GPU frame or scene identities.

## Combining captures in Perfetto

```sh
vita-analyze rzlv gpu.rzlv --trace gpu.json
vita-analyze pftrace gpu.rzlv -o gpu.pftrace
vita-analyze pftrace sys.p2pf --elf APP.elf -o sys.pftrace
```

Use `rzlv --trace` for title CPUX spans and the native display event details.
If the capture contains native libgxm or display bookmarks, run
`vita-analyze rzlv gpu.rzlv --cpu-events display.json` for a separate event
report. The command returns an error if those bookmarks are absent. A GPU
job trace can still be usable in that case.

The binary exporter preserves CPUX wall intervals, SCNE submissions, PA
display annotations and GPU counters. WAIT records appear as timestamped
thread-state observations. Two matching samples cannot establish what
happened between them.

### Aligning CPU and GPU data

For a P2PF and an RZLV recorded during the same launch, export the files
together. Save the JSON summary for automated analysis.

```sh
vita-analyze pftrace gpu.rzlv sys.p2pf --elf APP.elf -o run.pftrace > run.json
```

The default `auto` mode maps PA ticks through RZLV CLCK anchors and
preserves offsets between sources on the Vita kernel clock. The exporter
subtracts one common origin. CPUX and SCNE already use kernel time.
Occam/CPU RZR, PMON, battery and Event Viewer sources have independent
time origins. A warning marks these inputs in a combined trace.

- To label a run, give the recorder `boot-id=12,run-id=42` and psp2prof
  `--boot-id 12 --run-id 42`. Use the same positive 32-bit values on both
  sides, changing the boot label on restart and the run label on each
  launch. These are caller-supplied labels. Conflicting values block a
  shared timeline. Missing labels leave the match unverified.
- Rebuild the recorder and sampler for labels. The sampler adds a PCLK
  record containing a wide kernel time reference, sampler core and wait
  sampling stride. Older P2PF files contain only low 32-bit microseconds.
  Auto mode infers a legacy epoch assuming capture starts less than half
  a wrap apart (about 35.8 minutes). It warns on inference and rejects
  ambiguous epochs. Samples, waits and PMU reads use the same epoch.
- Use `--align-starts` for a relative comparison of different runs.
  `--raw-timestamps` retains native clock values without inferring previous
  wraps. Per-format offsets such as `--p2pf-offset-ms` still apply. If an
  offset produces negative times the entire trace shifts together to
  preserve relative timing.
- Inspect `alignment.warnings`, `kernel_identity` and `common_window_ns`
  under `alignment`. The common window uses the intersection of sampler
  observation bounds and GPU clock brackets before manual offsets. It
  cannot rule out holes inside the interval. The maximum clock bracket
  reports the width of the kernel reads around a PA timestamp.
- Inspect each entry in `sources` for completeness, drops, truncated jobs
  and jobs outside the clock anchors. Perfetto also shows capture quality
  events and warnings. A file with missing end records can be useful for
  inspection even when it cannot support a timing comparison.

## Completeness and boundaries

Missing PID halves, frame metadata or scene-start context remain unknown.
Scenes are numbered per PID and GPU frame once a native frame transition is
observed. Initial partial-frame groups have a capture-local group ID but an
unknown native ordinal. Scene `end_observed` and `complete` are separate.
TA/fragment scene groups with established ordinals share an `identity`.

Native partial renders and multi-target fragment sequences are tracked using
SPM/3D frame markers, render flags and MT-count bookmarks. Draw/tile intervals
are split at parent-job boundaries; uncovered portions retain unknown parents.

A block sequence discontinuity, packet overflow, malformed continuation or
incomplete packet ends the current correlation epoch. Jobs and sampled events
are closed as truncated; metadata never crosses the loss boundary. Inspect
`trace_complete`, `pa_loss_records` and the individual loss records before
comparing results. A stopped capture can still contain boundary-truncated jobs.
Missing inputs leave a metric unavailable. With all its inputs present,
the equation uses Razor's unsigned integer arithmetic. Subtraction saturates
at zero, and division by zero returns zero. Cycle-range constants round to
the nearest GPU cycle.
When selector windows repeat a bit, the decoder uses the last recorded column.
It also reconstructs sampled fields spanning multiple 16-bit columns.

Older `.rzlv` files with `PACF` and HUD `BATS`/`DATA` records remain readable.
`PACF` uses the fixed historical live-group selectors; its missing native
identities are not replaced with the recorder PID or heartbeat frame number.

## Save native GPU RZR archives

Wrap a native PMON as a standalone GPU trace, or save an SGX snapshot
with the PMON files recorded while replaying that snapshot.

```sh
python3 razor/gpu_rzr.py trace.pmon trace.rzr
python3 razor/gpu_rzr.py frame.sgx frame.rzr --replay-trace replay.pmon
python3 razor/rzlv.py frame.rzr --gpu-trace 0 --counter-csv counters.csv
python3 razor/rzr.py frame.rzr --gpu-trace 0 --pmon original-replay.pmon
```

`rzr.py frame.rzr` lists replay slots, their replay IDs and their stock
trace-group indices. A single trace can be read without a slot argument.
The archive retains the original SGX and PMON bytes. New attachments
take the next replay ID and resolve the group from the PMON selectors.
Unrecognized selector combinations give a group index of `-1`. The
PMON's native timing and correlation records are available through `rzlv.py`.

Use an existing GPU RZR as input to append another replay trace or omit
a slot from the new file. Retained slots are renumbered in order and
keep their replay IDs. The writer copies the retained chunk payloads,
including existing shader associations, into the repacked archive.

```sh
python3 razor/gpu_rzr.py frame.rzr updated.rzr --drop-replay 0 --replay-trace new.pmon
```

## Inspect GPU snapshots and shaders

```sh
python3 razor/sgx_capture.py frame.rzr --json scene.json \
    --extract-programs programs --extract-resources resources --texture-png
python3 razor/rzr.py frame.rzr --sgx frame.sgx
python3 razor/rzr.py frame.rzr --cg-sources shader-debug
```

Inspect a local Cg debug database with `razor/shader_debug.py FILE`.
It reads compiler options, sources, include references and diagnostic
metadata from either plain XML or a compressed SDB. Use
`--extract-sources DIR` for the recorded source text and a path manifest.
Add `--flatten-includes` to rewrite recorded include locations to the
exported file names and recover duplicate source files from their recorded
originals. An include reference that disagrees with the source is rejected
before extraction.
Pass `--sdb FILE` to `shader_perf.py` to attach that metadata to a
single GXP analysis. The source and binary GUIDs must both match. With
`--disasm`, captured SDB source locations
are shown beside the corresponding native instructions.

Use the native GXP analyzer for opcode listings, symbol bindings and
instruction statistics.

```sh
python3 razor/shader_perf.py shader.gxp --standalone \
    --language jp --disasm --symbols --stats
```

Choose `en` or `jp` for report headings, statistics labels, performance
warning text and unsupported-version diagnostics. The structured warning
and statistics fields keep their language-independent names.
Plain `-lang` and `--lang` use the legacy one-input grammar and its
argument precedence. Use `--language` for the extended command line,
including multiple input files.
`--standalone` selects the standalone register-accounting convention
for GXP. `--version` reports the local analyzer version.
For operand-level output, use `--disasm --disassembler FILE` with the
Vita3K helper below. The report retains raw instructions when it cannot
associate operand output with a unique position. For compiled draws,
source annotations require a unique matching instruction span.

For a whole SGX or GPU RZR, use `sgx_capture.py CAPTURE --cg-cache DIR
--cg-associations FILE` to find compiler-cache names, or use `--cg-local DIR`
to search explicitly named SDBs. Repeat the directory option to set the
search order. Relative directories are resolved beside the capture.
The report retains scene and program addresses, lists conflicting candidates,
and selects a file only when the matching databases contain identical XML.
It also lists the SDB count and bytes for each search directory. Pass
`--cg-cache-limit BYTES` for an 80-percent capacity warning.
Use `--cachedir DIR` to look for the compiler's cache filenames.
The standalone analyzer searches that directory first, then the GXP's
directory, then the current directory.
Distinct matching databases are reported as candidates. Select one
with `--sdb FILE`.
In legacy `-lang` mode the source label uses the native SDB's first
CDATA source node. The listing includes one label for each matching
stored instruction. The extended command line also accepts plain XML
source text.

Use `shader_perf.py CAPTURE.rzr --draws --disasm` to annotate compiled
draws from embedded Cg sources. Indexed associations use the native
stage, compiled program index, and default source slot in the first
frame. Legacy associations use both shader GUIDs. Matching `--sdb` or
cache entries take precedence when using the default slot. Path-only
references require an explicit local source. Use `rzr.py --cg-sources`
to inspect the records and extract sources. Select an embedded ordinal
with `--cg-association STAGE PROGRAM ASSOCIATION`. Repeat the option to
select sources for different compiled programs. An explicit selection
applies to the named program ahead of local SDB matches.

```sh
python3 razor/shader_perf.py frame.rzr --draws --disasm --cg-association fragment 0 1
```

To embed a debug database in a GPU RZR, pass the native stage, program
index and association index.

```sh
python3 razor/gpu_rzr.py frame.sgx frame-source.rzr --cg-sdb vertex 1 0 shader.sdb
```

Use `--cg-reference STAGE PROGRAM ASSOCIATION SOURCE_PATH` to store the
native path-only form. The supplied path is written to the archive as text.
For example, this adds a reference for the same program's next slot.

```sh
python3 razor/gpu_rzr.py frame-source.rzr frame-references.rzr \
    --cg-reference vertex 1 1 shader.sdb
```

Appending to a legacy GPU RZR upgrades its Cg entries to indexed
associations. The embedded source and binary GUIDs and shader stage
identify the matching programs in the first captured frame. Each match
receives the original filename and SDB at association index zero. Appending
requires a complete frame and stops if an old entry has no match or two
entries need the same slot.

For an existing GPU RZR, `--clear-cg-sources` omits its Cg associations from
the new archive. Combine it with `--cg-sdb` or `--cg-reference` to write a
fresh set of associations.

Use `--texture-format bmp`, `gif` or `jpeg` with `--extract-resources` for
alternate texture images. `--texture-flip-x` mirrors columns and
`--texture-flip-y` mirrors rows. `--texture-range 0.15:0.67` applies the
Razor display range to decoded RGB and preserves alpha. These encoders and
transforms require Pillow. The resource manifest continues to index the
original texture bytes alongside the rendered previews.

For captured depth and stencil surfaces, use `--depth-range LOW:HIGH` and
`--stencil-range LOW:HIGH` with `--extract-resources DIR --texture-png`.
Either range accepts `auto` to use the stock initial range from the captured
samples. The previews use blue for depth, red for stencil and preserve the
stored sample-grid dimensions. The manifest lists the selected range and
preview dimensions next to the raw memory export.

For a GPU RZR with Cg associations, `rzr.py` reports shader stages,
stock program indices or legacy indices, UTF-8 paths, and any embedded
debug GUIDs. `--cg-sources` saves the embedded SDB bytes and a manifest
that identifies associations with an external filename only.

The inspector accepts either an SGX stream or an RZR with an embedded SGX
stream. Resource files contain the exact captured bytes and a manifest with
their SHA-256 hashes. It recovers indexed draws, color surfaces, uniform and
buffer bindings, PDS texture references, vertex DMA attributes and GXM MTE
pipeline updates. Texture extraction writes captured storage for each mapped
face and mip level, plus any captured palette. The optional PNG exporter
decodes integer, floating point, paletted and BC textures. Color-surface
previews cover all named GXM color formats and swizzles in linear, tiled
and swizzled layouts. The manifest records `storage_channels` from the
least significant field to the most significant. Signed normalized color
values map from `[-1, 1]` to `[0, 255]`, and floating-point values clamp
to `[0, 1]`.
YUV previews use the scene's captured color-conversion registers. Depth
and stencil extraction records the scene's load and store
bindings and preserves packed S8D24 in a single binary. The manifest's
`pngs` field lists the separate depth, stencil and DF32M mask previews.
Depth uses a fixed 0–1 grayscale scale, stencil retains its 8-bit values
and mask images show the stored bit as black or white. An MSAA preview
shows the captured sample grid. The draw report retains raw state words
alongside stencil, depth, culling and region state. Extracted GXP metadata
includes instruction-family counts and encoded phase waits and transitions.

`--resource` queries the captured resource ranges. Pass a GPU address or use
`cpu:ADDRESS` for a CPU address, such as one from a uniform binding. The report
shows overlapping texture levels, palettes, surfaces, and buffer ranges,
plus the draws each resource was bound to. Where an SGX mapping identifies
shared backing storage, overlaps are reported in the CPU address space.
Each scene has its own mappings and draw indices.

The resource rows include `state_updates` and `inherited_state` for
bindings with a witnessed VDM, PDS or MTE state record. Both arrays
reference draws. Attachments and index lists continue to appear under
`draws`. The original API setters can only be reconstructed where the
capture preserves their effects.

```sh
python3 razor/sgx_capture.py frame.rzr --resource 0x626a6000 --scene 0
python3 razor/sgx_capture.py frame.rzr --scene 2 --draw-resources 0 159
```

`--draw-resources STREAM DRAW` lists captured attachments, textures,
vertex fetches, the index buffer, uniform bindings and shader programs
referenced by that draw.
Use `--scene N --draw-state STREAM DRAW` to inspect the selected draw's
primitive, effective MTE state and what changed from the preceding draw.
Each field reports whether it is defined and the VDM locations of its
writes since the preceding draw.
The texcoord entries include Razor's `halfN` or `floatN` display type.
The auxiliary vertex output word reports its ten texcoord precision bits
as `texcoord_half_mask` and retains the other bits as raw values. Replay
vertex offsets come from the output-register layout.

Use `--api-json FILE` for the SDK-style GXM API view. It reconstructs supported
GXM state setters, resource bindings, programs and draws from the SGX
scene, VDM, PDS and MTE records and retains their source addresses.
It reports decode issues per stream. Draw rows include `shader_variables`
for the active vertex and fragment programs. These contain the named
values in default and explicit uniform buffers, with array dimensions and
the SGX binding offsets. The API call list also includes reconstructed
`sceGxmReserve*DefaultUniformBuffer` and `sceGxmSet*UniformBuffer` rows when
a draw starts using a captured secondary-PDS binding. It gives the base
address and captured byte ranges, with typed `sceGxmSetUniformDataF`
children for readable shader parameters. The values come from the capture
at that draw. Scene boundaries show the captured render targets, effective
region, color attachments and depth/stencil load and store attachments.
Different load and store addresses for the same attachment identify
`sceGxmBeginSceneEx`. The end row lists the captured VDM terminators.
Each stream has `isp_pass_groups` with the first
and last draw ordinal of each consecutive front-ISP pass type. Draw rows
carry the zero-based group index, and an unavailable pass type is `null`.
Precomputed vertex and fragment processing-state commands name the stage
and PDS address before the draw. Instanced draw rows report the captured
total index count and wrap size, plus the derived instance count.
Add `--vertex-elements` to read the typed elements
in each draw's captured vertex and instance ranges. The decoder uses the
compiled USSE unpack phase, including normalized integer conversions.
Use `--vertex-stream-csv FILE` for typed values grouped by scene, draw,
stream and attribute. A zero-stride attribute lists one value with the
full range of element IDs that reuse it.
Use `--vertex-mode standard` for unnormalized integer values or
`--vertex-mode hex` for the original component bits. Hex mode also exposes
captured fetch bytes for attributes with an unrecognized unpack format.

For a multi-frame SGX or GPU RZR, use `sgx_capture.py CAPTURE --frame ID`
to select one native stream frame for inspection and export. Scene and
resource IDs are local to that frame. The report's `frame_selection`
maps those scene indices back to the source capture, and byte offsets
refer to the original SGX stream. The SDK-compatible resource views
use the selected frame. Their default scope is the first stream frame.

Add `--api-sdk-texture-usage` for Set At Draw and Used At Draw
references. The report resolves dependent samples in secondary vertex programs
when their PDS state is captured. Later draws can inherit that binding until a
new state update replaces it. An ungrouped vertex-processing texture reference
applies to its draw or scene-closing position only.

Add `--api-sdk-pds-resources` to include first-frame stock PDS and compiled
USSE resource IDs for state updates, vertex and fragment processing, and
vertex fences. The resource catalog includes captured memory versions, and
the reference maps list explicit sets and effective uses by scene and draw.
`terminal_positions` identifies scene-closing records whose zero-based
position follows the last indexed draw. The report follows the stock browser's
first stream frame and requires complete supported scenes in that frame.
For a disabled fragment stage or a mask-update draw, the report omits
fragment uses while preserving explicit sets and bindings. Standalone
vertex processing with zero or one compiled-program launch supplies a
set and a use at its own draw or the scene-closing position. An original
standalone capture is still needed for end-to-end comparison with stock.

Use `--api-csv`, `--vdm-csv`, `--texture-csv` or `--surface-csv` to export
the corresponding snapshot table. The CSV keeps scene and stream IDs in
their own columns. Nested arguments and details are JSON within a cell.
Use `--texture-csv FILE --texture-csv-sdk-browser en` for the stock Texture
Browser CSV in resource ID order. It writes `Name`, `Width`, `Height`,
`Stride`, `Mips` and `Byte Size`, with CRLF and a final comma on each row.
Use `ja` for the Japanese labels and Windows Shift-JIS encoding. The `en`
variant uses UTF-8 without a byte order mark. Both select the first native
frame and require at least one texture. `--texture-csv-sdk-resources` exposes
the resource IDs, memory versions and native view extents in the project CSV.
Both SDK texture exports and the `--api-sdk-*` resource reports can export a
standalone SGX that ends after one complete supported scene without a file
footer. They warn on stderr, and API JSON sets `missing_file_footer`. Raw
exports, including API CSV with only the PDS JSON option, require a file footer.
Add `--vdm-csv-sdk-text` for a `vdm_text` column with the stock VDM command
captions and captured scalar fields, including index format, counts,
vertex widths and deferred-context links. The original words and structured
fields stay available in the same CSV.
Add `--vdm-csv-sdk-fields` for ordered stock field rows, alignment comments,
state-block children and native index-buffer, vertex-stream and program
references. A complete model is required for resource IDs. The CSV keeps
the raw command words and an explicit reason when a reference is unresolved.
The stock scene heading's render-target and surface references have separate
surface CSV exports.
Add `--surface-csv-sdk-targets` for the stock `MSAA`, `Scenes In Frame`
and `Macrotile Sync` render-target detail columns. Macrotile Sync is blank
when the required native tile or flag record is absent. The same CSV
retains the scene, surface and capture-record offsets.

The API view includes GXM push, pop and set markers and the execute/end
boundaries of deferred command lists. `before_draw` is the number of
draws preceding the event in its stream. Draw rows list active push scopes
in `marker_stack`. A set marker labels a position in the stream. Immediate
labels come from the scene's captured string range and deferred labels
come from the VDM stream. An unavailable immediate label is `null`. A
captured empty label is `""`. Labels use Razor's signed-byte widening.

Dependent fragment textures include the GXP sampler slot and the captured
GPU addresses of the four descriptor words. Other fragment texture rows
identify their PDS state position. Region-clip rows include the recorded
tile bounds and the pixel-aligned bounds and mode shown by stock Razor.
Rows with `deferred_context_id` belong to the numbered deferred context.
The decoder uses the immediate context until a link selects a deferred ID.

```sh
python3 razor/sgx_capture.py frame.sgx --api-json draws.json --vertex-elements
```

The optional PowerVR helper adds PVRTC I, PVRTC II and ETC previews. Build it
with Vita3K's PowerVR decoder source and pass it to the resource extractor.
The helper supports PVRTC mip levels stored as a single block, row or column.

```sh
c++ -std=c++17 -O2 -I "$VITA3K_SRC/vita3k/renderer/include" \
    razor/texture_decode.cpp "$VITA3K_SRC/vita3k/renderer/src/texture/pvrt-dec.cpp" \
    -o texture_decode
python3 razor/sgx_capture.py frame.sgx --extract-resources resources --texture-png \
    --texture-decoder ./texture_decode
```

Build the optional USSE disassembler against a configured Vita3K checkout.
It runs as a standalone executable and writes the shader translator's USSE
listing on stdout. Use the normal build prerequisites for that Vita3K checkout.

```sh
cmake -S "$VITA3K_SRC" -B "$VITA3K_BUILD" \
    -DCMAKE_PROJECT_TOP_LEVEL_INCLUDES="$PWD/razor/gxp_disasm.cmake"
cmake --build "$VITA3K_BUILD" --target gxp_disasm
"$VITA3K_BUILD/gxp_disasm" programs/SHADER.gxp
```

Use the native GXP and USSE model to estimate shader cost on the host.

```sh
python3 razor/shader_perf.py programs/SHADER.gxp
python3 razor/shader_perf.py frame.rzr --draws --json shader-timing.json
```

Reports include available cycle estimates, register usage, loop entries
and costs, texture query classes and instruction statistics. The model
reports its coverage limits for unsupported instruction forms. `--draws`
follows the recorded PDS state to analyze the actual compiled vertex and
fragment programs selected by each draw. Each program's entry and code range
are included. A draw stage with missing capture data or no recorded USSE
launch reports the reason. The shader estimates are static. Replay and PMON
provide measured GPU timings.

`stock_texture_queries` carries the original SDK's static texture counts.
It follows the stored instruction order past absolute BA and PHAS targets.
`texture_queries` uses the known program addresses and reports unknown
dependent counts when a target is unresolved. A captured stage can use a
matching GXP to supply its address-aware nondependent count.
`stock_path_estimates` uses the SDK's static graph for cycle totals, loop
counts, loop starts and alternate costs. The address-aware timing fields
remain available in the same report.
`stock_performance_warnings` applies the original static graph and the
metadata supplied by the source GXP or raw captured stage. Localized reports
include its warning text alongside the address-aware warning text.

For replay, prepare a native REP image from a supported SGX stream or GPU RZR.
Recompile the source capture to apply the shader allocation fix to an
existing REP. The compiler keeps each complete USSE program and its
phase targets together across 16 KiB splits introduced during replay allocation.
The compiler preserves explicit render-target macrotile grids and verifies
the inferred grid for legacy snapshots without a target flag record. The
saved MSAA sample locations stay in their own render-target field.
Absolute branch targets use the same native relocation field. The destination
can be in the saved shader or in another recorded launch on the same USSE
page. When linked code starts in separate capture blocks, the compiler packs
its instruction and trailer ranges into one replay allocation. The linked
group must fit the native 16 KiB heap block, and each target must resolve to
captured shader code.
The compiler follows captured VDM, PDS and USSE references and writes the
native relocation and draw tables. It requires complete VDM streams and
captured data for the referenced resources. Multiple jobs can share scene
metadata, and color and depth/stencil bindings retain shared allocations.
The compiler keeps the original vertex and instance indices when the
capture contains only the fetched vertex pages. It also relocates
indirect buffer pointers stored in PDS DMA data. For replay snapshots,
it relocates GXP pointers in the captured USSE trailers. Recompile older
REP images from the source capture before triggering a replay snapshot.

Indirect user-uniform bindings can declare more bytes than the GPU mapping
contains. Replay uses the captured mapped portion while preserving the
relocation bias. A zero-byte binding still needs backing data to relocate
its address.

```sh
python3 razor/rep.py frame.sgx --compile "$HOST0/frame.rep"
```

When a bitmap or palette spans adjacent SGX memory sections, the compiler
reads the full capture range before writing the REP allocation. The source
mapping must cover the range and all of its bytes must be available.

Build this project's replay SELF with CMake and a hard-float (hardfp) VitaSDK
toolchain (`-mfloat-abi=hard`). Set `VITASDK` to the hardfp installation
before configuring. The replay player requires the hardfp ABI. Softfp
VitaSDK builds are unsupported.

The player loads the native REP, relocates captured memory and shader
addresses, and submits the recorded commands through the DevKit's
`sceGxmRazorReplayReserveVdm` export.

```sh
cmake -S razor/player -B build/replay-player -DCMAKE_BUILD_TYPE=Release
cmake --build build/replay-player
cp build/replay-player/psp2_replay_player.self "$HOST0/replay.self"
python3 devkit/psp2_input.py "$SOCK" launch host0:/replay.self -titleid NPRP00001
```

The CLI connects to the project-built player when it announces protocol
`0x2d000`. It loads native `.rep` files from `host0:`,
switches slots, selects draws, and downloads allocations or rendered surfaces.
Inspect a `.rep` with `rep.py` to find the allocation handle and byte extent.
Replay paths are relative to `--host0` and support spaces and UTF-8 filenames.
Quote paths with spaces in the shell. The native load limit is 259 bytes
including the terminating NUL, the `host0:/` prefix, and the extension.

Use `start` to launch a staged player and load its first slot in one
command. Add `--capture` to compile a native SGX or GPU RZR first. The
command creates any needed staging directories under `--host0`.
The command reports the PID and waits for the native load completion.
An existing replay service must be closed before starting another.
Use `disconnect PID --player host0:/replay.self` with the PID and player
path returned by `start`. It verifies the active process's executable path
and then terminates that player, matching the official disconnect action.

```sh
python3 razor/replay.py --socket "$SOCK" start frame.rep --host0 "$HOST0" \
    --player replay.self --title-id NPRP00001 --capture frame.sgx --progress
```

For multi-frame input, `rep.py --compile` and `replay.py start --capture`
now default to the first native SGX stream frame, matching Razor. This
also applies to the SGX inside a GPU RZR. Use `--frame ID` to compile a
specific native frame, or `--all-frames` for the former aggregate output.
Each selected scene needs a complete, terminated VDM stream. If an ID
occurs in multiple separate frame groups, select a capture that
identifies the frame unambiguously. The compiler's JSON `source_scenes`
maps local replay scene indices to capture scene indices and native frame
IDs.

Replay compilation relocates standalone vertex-processing state before an
indexed draw, including captured USSE launches and texture bindings whose
PDS programs use split or swapped constant pairs.
Closing VDM records follow the exclusive draw range in stock replay files.
The compiler omits them from the compact replay command table.

If a saved SGX ends at a complete memory-end or scene-end record, the
compiler can export the captured scenes and reports `source_warning` in
its JSON output. The stock writer follows the same boundary rule. A
missing memory-end record or an unterminated VDM stream still prevents
replay compilation.

```sh
python3 razor/replay.py --socket "$SOCK" info
python3 razor/rep.py "$HOST0/frame.rep"
python3 razor/replay.py --socket "$SOCK" load --host0 "$HOST0" --progress frame.rep
python3 razor/replay.py --socket "$SOCK" draw 17 --clear-surfaces
python3 razor/replay.py --socket "$SOCK" set-draws "$HOST0/frame.rep" --enable 3 --enable 17
python3 razor/replay.py --socket "$SOCK" set-clear "$HOST0/frame.rep" --enable 1
```

The project-built player requests maximum clocks when it initializes GXM,
in interactive and single-render modes. It requests 444 MHz CPU, 222 MHz
bus, 166 MHz GPU crossbar and 222 MHz GPU. If the firmware rejects the
222 MHz GPU request for the process, it requests 166 MHz. The console logs
the process's resulting clock requests. Use `set-power-mode 0`, `1` or
`2` in an interactive session to apply SDK power mode A, B or C.
`load --progress` reports percentages for 2 MiB file windows to stderr,
including the stock final 100% notification at EOF. The separate load
completion confirms when the replay is available.
`set-clear` replaces the slot's scene clear mask. The option `--none` clears
the mask. During repeated rendering, `set-job-overlap off` waits for each
scene to finish. Ordinary overlapping frames can submit their final scene
and continue to the next frame. The player waits for outstanding work
before CPU surface clears, result-buffer resets, and slot replacement.

A complete frame with zero draws still compiles to REP with its scene,
render target and captured surfaces. It has no draw index to step through.
`set-draws --all` and `--none` send the SDK's empty bitmap for these frames.
The stock player reads these files, and its render binding returns
`0x1006` for the empty draw mask.

Use `track-surface HANDLE OFFSET SIZE OUTPUT --image IMAGE.rep --draw DRAW
--scene SCENE` to step at a global draw index while reading a surface in
the same, earlier or later scene. It keeps all draws enabled in the other
scenes. `--only-selected` clears the selected draw's scene and enables only
that draw within it. These commands replace the draw and clear masks in
the selected replay slot. Reading an earlier scene signals a heartbeat
without queuing a display swap.
`set-draws IMAGE.rep --scene N --all` enables a whole scene and `--none`
disables it. Supply the previous bitmap in LSB-first hex with
`--base-mask` to retain existing draw settings in the other scenes.

Use `trigger-capture --host0 "$HOST0" replay.sgx` to arm a native SGX snapshot
while the player is ready. Render the selected draw to advance the frame.
The retained captures completed on the second frame boundary. A full
frame uses its last display-compatible surface for the normal queue.
The VitaSDK player can also queue an explicitly triggered offscreen
capture until it observes the native capture finish.

For a single render without interactive control, pass the input REP path,
output path, allocation handle, allocation offset, byte count, scene index,
and last draw index after the launch options. The player writes the requested
bytes after the GPU finishes.

For profiling, `prepare-trace` enables all draws and renders the replay
repeatedly. `--finish-each-scene` serializes scene completion and
`--clear-each-frame` clears the output surfaces for each iteration.
Use `target.py start` to arm the DevKit's Razor HUD trace for the replay
process, then let several replay frames finish before calling
`target.py stop`. The HUD applies the start on a frame boundary and can
discard an early stop request while arming. Wait for the PMON write before
`stop-trace`, which waits for outstanding replay work and restores the
preceding draw and clear settings.

To prepare a shader comparison, use the `pds_doutu` relocation entries in
the REP inspection to find a shader's allocation handle and byte offset.
Replace instructions with a binary authored for the same shader interface.
`rep.py` checks the entry, phase instructions and relocation fields.

```sh
python3 razor/rep.py baseline.rep --replace-usse 81:0x100 shader.usse --output edited.rep
```

Compile a vertex-output experiment by passing a zero-based replay draw
number to `--vertex-output`. The compiler gives the selected draw its own
PDS and USSE programs and an output allocation. The JSON report's
`vertex_output` object contains the allocation `handle`, its size in
`bytes`, and the `scene`, `job` and `source_draw` identifiers.
The selected draw requires captured GXP metadata for the input registers.
Direct absolute branches within the copied shader are relocated with the
shader. Branches to its original terminal instruction enter the output
stores before reaching that instruction. Branch targets must stay within
the copied instruction range. When PDS launches at an interior instruction,
the copy retains the preceding instructions reached by relative branches and
keeps the original entry offset.

To keep the original and the experiment loaded together in the project
player, compile the experiment with `--base-replay "$HOST0/frame.rep"`.
Both slots share one allocation table and use the base capture's scene and
draw ranges. Load `frame.rep` into slot 0 and the experiment into
slot 1 with `load --slot`. Run `select-slot --slot 1` before rendering and
use the experiment's reported allocation handles for readback.

Loading an alternate keeps the base selected when it is already active.
Selecting a slot renders it with its saved draw mask before acknowledging
the request. Slot selection requires ready mode. Selecting an empty
alternate clears the playback binding and returns `0x40015`. A successful
base replacement retires the alternate. The VitaSDK player stages each
replay before replacing a slot, so a load error preserves the previous
replays. After loading the base, you can use the base REP to set slot 1's
draw and clear masks before loading a compatible alternate. The alternate
inherits those masks when its layout matches. Replacing the base resets
both masks to the new layout's defaults.
Use `select-slot` before `draw --slot` to render that slot. The draw
command changes the requested slot's mask and renders the active slot.
A successful load keeps repeated trace rendering active. Use
`stop-trace` before stepping or reading surfaces.
When a file load fails, the CLI reports the native loader code and
active slot. It distinguishes an incomplete read from limits on
scenes, jobs, render targets, VDM commands, result buffers and
relocations.

After loading the image into the selected replay slot, render through that
draw and retrieve the output allocation. `geometry.py` uses the original
draw's index wrap, instance count and output stride to report the referenced
vertices as raw register words and float32 values.
Pass `--csv FILE` to name the output columns from the captured MTE
selectors. Unused output-register slots are skipped in the CSV.

```sh
python3 razor/rep.py frame.sgx --compile "$HOST0/vertex.rep" \
    --vertex-output 17 > vertex-replay.json
python3 razor/replay.py --socket "$SOCK" load --host0 "$HOST0" vertex.rep
python3 razor/replay.py --socket "$SOCK" draw 17 --clear-surfaces
python3 razor/replay.py --socket "$SOCK" read-memory HANDLE 0 BYTE_COUNT vertices.bin
python3 razor/geometry.py frame.sgx vertices.bin --scene SCENE --job JOB --draw SOURCE_DRAW \
    --csv varyings.csv
```

Use `read-memory HANDLE OFFSET SIZE OUTPUT --range HANDLE OFFSET SIZE`
to download several allocation ranges in one request. Repeat `--range`
to append more ranges. The output concatenates the bytes in request order
and is published after every range succeeds. Select ready mode with
`stop-trace` if replay profiling is running.
Use `--keep-valid` to publish the successful ranges after a partial
batch. The JSON report gives each requested extent, its native
`result` and its `output_offset`. A refused range has a null output
offset. A partial batch exits with status 1.

Use `--primitives` to list the original index offsets and referenced
vertices by instance. With a replay output buffer, `--pair-inputs` also
links each output row to its captured vertex or instance attributes.
To export a selected input stream with the stock vertex table's wide
columns, use `sgx_capture.py FRAME.sgx --scene SCENE --vertex-stream-csv
FILE --vertex-csv-stream VDM DRAW STREAM`. The first column is the native
row index and subsequent columns contain the named attribute components.
`--vertex-mode hex` shows the normalized values' hexadecimal word form
in this selected-stream view. The full capture vertex CSV retains the
original element bytes in hex mode.
`--mesh FILE` exports Wavefront OBJ geometry for
one draw. Input meshes work directly from the capture. Set `--position`
to select an attribute by name, `--project-w` to divide input XYZ by
nonzero W, or `--include-degenerate` to include degenerate faces.

```sh
python3 razor/geometry.py frame.sgx --scene 2 --draw 159 --mesh input.obj
python3 razor/geometry.py frame.sgx vertices.bin --scene SCENE --job JOB --draw SOURCE_DRAW \
    --mesh screen.obj --mesh-space screen --primitives
```

Post-transform meshes default to normalized device coordinates. Select
`--mesh-space clip` for raw XYZ, or `screen` to apply the captured
viewport. The screen mesh contains projected positions before rasterization.
`--mesh-space world` exports geometry after undoing Razor's free-camera
projection. It uses the stock 55-degree field of view, adjustable with
`--field-of-view DEGREES`. These coordinates belong to Razor's inspection
camera. The title's original world transform is unavailable in the clip
coordinates alone.
To export several post-transform draws from one scene, supply their raw
replay outputs using repeated `--draw-buffer JOB DRAW FILE` arguments.
The OBJ contains one named object per draw with shared vertex numbering.

```sh
python3 razor/geometry.py frame.sgx --scene 2 --mesh scene.obj --mesh-space world \
    --draw-buffer 0 12 draw-12.bin --draw-buffer 0 17 draw-17.bin
```

## Capture and decode CPU trace

The Occam commands share `--version`, `--console-width COLUMNS`,
`--quiet` (`-q`), repeatable `--verbose` (`-v`), and `--log PATH`.
Quiet mode preserves explicit reports and errors. The log is a new file
containing command output and diagnostics. Use `--debug` for operation
diagnostics, `--param-debug` to print the remaining arguments, and
`--timing` to see export load and write times. Those diagnostics use stderr.
Use `--pause` to wait for one
key at the end of a terminal session. The capture commands accept `-l`
for a duration in milliseconds, `-b` for the buffer preset, `-w yes|no`
for the primary ring, and `-f` for the output format.

`occam.py schema [PATH]` lists the supported export columns, XML encodings
and SQLite views. Add `--ddl` to a SQLite export to save a reloadable
`OUTPUT.db.sql` beside the database. `occam.py save-as INPUT.rzr OUTPUT.rzr`
validates the native archive envelope and preserves the existing capture bytes.

Use an existing debug-host socket to launch a staged SELF without tracing.
For a local VitaSDK ELF, supply the served directory so `load` can package
and stage it. The command prints the path to the generated SELF and keeps
it available for the launched title. Add an output path for a capture.
The stock `--cpu-trace` spelling is accepted with the output path.

With `--host0` and a registered target, a launch without a capture
serves files in the foreground until the title exits. Ctrl-C stops the
owned title and releases the scoped connection. Choose `--target NAME`
or use the default registration. `--reboot` (`-R`) reboots that
target and waits for LOADP before starting a launch or capture.

```sh
python3 razor/occam.py load host0:/app/eboot.bin --socket "$SOCK" --args -titleid ABCD00001
python3 razor/occam.py load app.elf --host0 "$HOST0" --socket "$SOCK" --args -titleid ABCD00001
python3 razor/occam.py load host0:/app/eboot.bin --host0 "$HOST0" --target devkit
```

To capture an already-running title, run `occam.py cpu-trace` against the
debug-host socket. It selects the sole eligible debuggable process or takes
an explicit `--pid`. PFT and Function Sampling can capture with loaded
executable mappings alone. An optional matching `--elf` supplies symbol
names.

Both `cpu-trace` and `load` can search local paths for matching unstripped,
packaged VitaSDK VELFs. `--elf-path` accepts files or directories and can be
repeated or given a semicolon-separated list. `occam.py config
cpu-trace.elf-path PATH` sets the default list. `--clear-elf-path` clears the
current invocation's list, including entries supplied earlier in the command.
Automatic matches require the native module fingerprint, name, and full
segment layout from the stopped process. One explicit `--elf` file selects
the main ELF. A directory, repeated `--elf` options, or a semicolon-separated
list gives priority to matching VELFs ahead of `--elf-path`. The archive uses
the captured runtime bytes. Function Sampling
exports can use the embedded symbol names from a saved RZR.

```sh
python3 razor/occam.py cpu-trace run.rzr --socket "$SOCK" --mode pft --seconds 1
python3 razor/occam.py cpu-trace samples.rzr --socket "$SOCK" --mode pc-sample --seconds 1
```

After a successful `cpu-trace` or `load` capture, Occam remembers the mode,
primary buffer size and wrap setting, duration and frame limit, title trigger
settings, and screenshot selection. To reuse those controls, name a new output
and pass `--repeat-last`. Options on the new command override remembered
values. Choose the target, title, output format, ELF and PTM decoder as for a
new capture. A command without `--repeat-last` uses the ordinary defaults.
For a `load` capture, `--listen` and `--frames` use the ScePerf v5 hooks if
they are available at the initial stopped process. A module loaded after
that scan does not arm new hooks. When ScePerf is absent, a requested start
trigger waits to the listen timeout or process exit. A requested stop
trigger or frame limit leaves the capture running until an ordinary PAMP
stop condition. Use `cpu-trace` to attach after the title initializes ScePerf.

```sh
python3 razor/occam.py cpu-trace next.rzr --socket "$SOCK" --repeat-last --seconds 2
```

```sh
python3 razor/pamp.py --socket "$SOCK" run.raw --mode pft --pid "$PID" --seconds 1
python3 razor/cpu_trace.py run.raw --events cpu.jsonl --ptm ptm
python3 razor/pamp.py --socket "$SOCK" samples.raw --mode pc-sample --pid "$PID" --seconds 1 \
    --runtime-maps sample-maps
python3 razor/pc_samples.py samples.raw --json pc-hits.json
python3 razor/rzr_write.py samples.raw samples.rzr --mode pc-sample --pid "$PID" --name game \
    --runtime-maps sample-maps/run.json
```

`pamp.py` uses the DevKit's PAMP service. It writes native PA blocks from the
primary buffer. Use `--bytes N` for an exact native allocation, or
`--event-buffer FILE --event-bytes N` for an exact secondary allocation.
Both extents use whole 128-byte blocks. For a custom raw PFT or Function
Sampling session, `--arm-config CONTROL:TIMESTAMP_PERIOD:COUNTER_PERIOD`
overrides the mode's stock trace settings. The `--runtime-maps` manifest
records the settings alongside the raw capture hash. `rzr_write.py`
preserves the periods from that manifest or a 2WAR footer with the
supported ETMCR for each mode. For an older raw capture, pass the known
settings to `rzr_write.py` with the same `--arm-config` option. The writer
rejects conflicting settings. The default `--mode events` captures scheduling
and syscalls without selecting a PTM process. `cpu_trace.py` also reads the official
`2WAR` raw format. It preserves entries and exits as well as complete spans,
decodes libperf marker boundaries and their captured PMU readings, and splits
PTM streams at transport loss and formatter realignment. Use `--metadata`
to show the original PTM settings and captured code or module-info regions.
`python3 razor/rzr.py CAPTURE.rzr --cpu-modules` lists recorded module
mappings, loaded-image references, embedded executable regions, and address
overlaps. The EXEM4 images include the recorded modification time in Unix
seconds and PRX version. Native `occam.py` XML and SQLite exports preserve
`ModuleTime`, `PrxName` and `PrxVersion` for these modules, including images
with no saved function symbols. Default exports also include the embedded
function labels and available source-file and line records. The generated
`SourceFileName` is empty for functions without saved source. Module headers
remain available when their symbol catalog is unreadable. These records
carry no PA load or unload timestamps. By default, PFT decoding uses one
executable map for the requested stream.

Use the debug host's saved `events.jsonl` for the module notices recorded
during one target connection. The report pairs load and unload notices on
PID and module ID in kernel microseconds. A PID and executable address can
select the observed module instances, optionally at a given kernel time.

```sh
python3 razor/module_lifetimes.py events.jsonl --pid 0x52f7b \
    --address 0x8106f000 --at-us 31000000
```

Queries flag overlapping or incomplete candidates and exact notice ticks.
An address with no match was unobserved in the supplied notices. Modules
already present when the log began may have no load notice.

A title can emit PA/kernel clock witnesses with
[`razor-pa-clock-anchor.h`](../examples/razor-pa-clock-anchor.h) during a CPU
capture. Use a fresh 32-hex-character token and load the witness module as
`host0:/pa-clock-TOKEN.suprx` through LOADP during the same capture. Emit
witnesses before and after the notices. Enable the title's native PA marker
writer during capture. Each witness encodes the token and all three clock
readings in a 58-character label. Decode the raw CPU events with
`cpu_trace.py --events`, then supply that JSONL and the PID as
`module_lifetimes.py events.jsonl --pid PID --pa-events pa-events.jsonl`.
The report gives inclusive PA-tick bounds for notices that have witnesses
strictly before and after them. The bounds cover notice timing. A LOADP
load notice follows executable mapping, and an unload notice precedes
library release and the final module close on DevKit firmware 3.65.

For an archived PFT capture with address reuse, `pft.py --module-map MAP.JSON`
selects executable bytes and symbols for each scheduler slice. The manifest
binds stable PA intervals to exact native `EXEM` images. Record each window
with in-band PA markers after confirming the loaded map and before changing
it. Save executable bytes while each map is present and use exact matching
ELFs for symbols. Use `rzr.py ARCHIVE.rzr --cpu-modules` to find image IDs.
An image can come from the trace archive or a SHA-256-checked companion RZR.
List all executable regions needed for that window, including any shared
stub code. Use the absolute 48-bit PA ticks from the same target capture.

Build the manifest from named thread markers and their executable snapshots
with `pft_maps.py`. Use the raw PA marker events from `cpu_trace.py --events`.
Each marker needs a matching begin and end, and each companion RZR needs the
same PTM recording and scheduler intervals as the trace archive.

```sh
python3 razor/pft_maps.py capture.rzr map.json --pa-events pa-events.jsonl \
    --window phase-a capture.rzr --window phase-b phase-b.rzr
```

When both module notices have matching PA clock witnesses, let `pft_maps.py`
derive their stable interval. Pair each LOADP module ID with its exact
runtime snapshot. The snapshot must carry the same PTM and scheduler
records and contain one EXEM image matching the notified executable
extents and name. This mode includes only that module's code. Use marker
windows when the decoder needs additional images during the same interval.

```sh
python3 razor/pft_maps.py capture.rzr map.json --pa-events pa-events.jsonl \
    --loader-events events.jsonl --module-window 0x400200b5 module.rzr
```

The interval starts at the latest possible load tick and ends at the
earliest possible unload tick. A scheduler slice must lie strictly inside
the interval. A slice touching an uncertain boundary stays unassigned.
The manifest reports unproved lifetimes under `skipped_module_windows`
and keeps any independently verified windows.

A hand-authored manifest uses the same format.

```json
{
  "version": 1,
  "capture_sha256": "SHA256_OF_TRACE_RZR",
  "pid": 339791,
  "windows": [
    {"start_pa_tick": 1000000, "stop_pa_tick": 1100000,
     "images": [{"id": 101}]},
    {"start_pa_tick": 1200000, "stop_pa_tick": 1300000,
     "images": [{"id": 102, "archive": "phase-b.rzr",
                 "archive_sha256": "SHA256_OF_PHASE_B_RZR"}]}
  ]
}
```

```sh
python3 razor/pft.py capture.rzr --decoder /path/to/ptm_decode \
    --module-map map.json --calls mapped-calls.jsonl
```

Each decoded slice needs one matching scheduler interval with both endpoints
strictly inside one stable window. The report identifies ambiguous, unmatched
and boundary slices, and open calls end at a map change or skipped slice.
The JSON report and version 2 event/call JSONL preserve image identity by
window. Occam XML and SQLite use one function identity per address. Export
version 2 call history using one zero-based map window per output file.

```sh
python3 razor/occam.py export capture.rzr phase-a.db --format sqlite \
    --pft-calls mapped-calls.jsonl --module-map map.json --pft-map-window 0
python3 razor/occam.py export capture.rzr phase-b.xml --format xml \
    --pft-calls mapped-calls.jsonl --module-map map.json --pft-map-window 1
```

Give the exporter `--pft-decoder /path/to/ptm_decode` in place of
`--pft-calls` to decode the selected map directly. Hierarchy queries
can also apply `--range START:STOP` inside a selected map window.

Use the same trace archive and manifest passed to `pft.py`. The exporter
verifies the capture hash, EXEM hashes, and archived slice ownership. It
keeps the original 32-bit addresses and selects function and module metadata
and call records from the chosen window. Native scheduling, markers, and
other archive-wide timeline tables retain their original capture context.
The command's JSON summary reports the selected window and its native PA
bounds. Version 1 call reports still use `--pft-calls` alone.

Pass `--seconds 0` to run without an elapsed limit. Press Ctrl-C during
the capture to stop PAMP and save the captured prefix. Native buffer,
frame and title stop conditions also apply when configured.

Add `--notices pamp.jsonl` to follow native PAMP notifications while a
capture runs. Each row includes the opcode, wire sequence and host
monotonic receipt time. Start and stop notices include the firmware
reason word. The tested firmware sends reason 0 for a host-requested
stop and reason 3 when the trace buffer fills.

An independent observer can use `devkit/psp2_input.py SOCKET events
performance-analysis` from the same debug host. It follows start, stop
and data notices as JSON Lines while the capture client owns the PAMP
pipe. Closing an observer ends its subscription. Trace downloads use
the capture pipe. Firmware 3.65 sends start and stop notices in the
verified captures, and the data notice parser has a wire fixture.

Use `pamp.py --event-buffer events.raw` to route scheduling, syscall and
libperf bookmark records into the DevKit's separate circular event buffer.
Its capacity is set by `--event-mib`, which defaults to 4 MiB. Decode that
file directly with `cpu_trace.py`, or supply it as `--event-buffer events.raw`
to `rzr_write.py` alongside the primary file from the same capture. The
writer matches retained PTM to the thread runs using native timestamps and
preserves the loss boundaries of both buffers. PAMP makes both buffers
available for download after tracing stops.

Add `--screenshots frames.ssht` to capture the Vita's displayed frame just
before PAMP starts and again after it stops. These VCP reads happen outside
the trace interval. A failed read leaves its slot empty and the trace is
still saved. Pass the resulting file to `rzr_write.py --screenshots` to
embed the pair in the native Occam capture. The writer also imports
screenshots already present in a Sony 2WAR footer.

The raw CPU JSONL includes an `ult_wait` interval when a ULT wait is
followed by a resume in the same PA epoch. An observed wakeup marker
adds `wake_ticks`, its emitting thread and core, `blocked_ticks` from
wait to wakeup, and `wake_to_resume_ticks`. The durations use the PA
timebase and come from the native state markers.

Use `--mode pft --pid 0x10005` to trace the kernel address space, including
kernel threads on core 3. Supply the runtime addresses and executable bytes
for the kernel code you want to decode. The same kernel PID is accepted by
`rzr_write.py --mode pft` to archive the trace with its matching code.

Use `--listen start`, `--listen stop` or `--listen all` to use the title's
`sceRazorCpuStartCapture()` and `sceRazorCpuStopCapture()` calls. The target must
be running the title with Sony's ScePerf module. `--listen-timeout` bounds the
wait for a start call. `--frames N` stops after N complete intervals between
`sceRazorCpuSync()` calls. The title must load `SCE_SYSMODULE_PERF` for these
sync calls to work. The capture reports which condition stopped it. For
example, this waits for the title to start and then captures four frames.

```sh
python3 razor/pamp.py --socket "$SOCK" frames.raw --mode pc-sample --pid "$PID" \
    --listen start --listen-timeout 30 --frames 4 --seconds 10
```

The optional instruction decoder uses OpenCSD with the executable bytes
from the profiled build. Use the runtime text address for relocatable images
or supply the matching `2WAR` capture with `--recorded-code` to resolve the
address from captured module info. Repeat `--elf` or `--macho` for additional
executables. Use `--runtime-code FILE=ADDRESS` to override a file mapping
with the actual loaded bytes. RZR authoring uses the runtime bytes to
classify recognized Vita import stubs that the ELF originally labels as data.
For a raw PTM stream the matching `2WAR` file
also provides scheduling intervals. For native RZR, the decoder uses
embedded EXEM code by default and reads every saved core unless `--core`
selects one. Adjacent saved scheduling spans can retain their thread's open
calls across cores. Per-call cycles require cycle counts throughout the
interval and can be absent across a resume. Timestamp cycle counts after a
call or return belong to the function that was executing at the timestamp.
The `--events` export reports absolute PA ticks only when the saved RZR
anchor or preceding PTM packets establish the full clock. After loss, a
partial timestamp has `"ticks": null` until a full timestamp restores it.

For user-process PFT or Function Sampling, use `pamp.py --runtime-maps DIRECTORY` to read the
loaded executable sections before tracing. With title-triggered capture
the read happens at the start breakpoint. The directory contains the
code and a `run.json` manifest that identifies the PID, runtime addresses,
read failures and SHA-256 digests.

For manually loaded Mach-O and Android shared libraries, follow the
[guest profiling runbook](../docs/guest-profiling.md). Check whether the
guest actually appears in the manifest and whether the instruction trace
uses a different execution address from the readable backing mapping.

```sh
python3 razor/pamp.py --socket "$SOCK" --mode pft --pid "$PID" \
    --runtime-maps pft-maps run.raw
python3 razor/rzr_write.py run.raw run.rzr --mode pft --pid "$PID" --name game \
    --elf "game.elf=$TEXT_BASE" --runtime-maps pft-maps/run.json --decoder ./ptm_decode
```

The writer checks the manifest against the PA capture and embeds the
runtime code in the native RZR. Rebuild the OpenCSD helper for
`--instruction-ranges`, which indexes observed ARM and Thumb ranges
for modules without an ELF. Those modules retain their loaded bytes.
The RZR treats their remaining ISA ranges as opaque data.
When capture ends during a scheduled run, the writer follows the SDK's
Unknown stop incident convention. It keeps the thread's PTM up to the last
timestamp at or before the last paired scheduler stop, or an earlier
partially recorded switch on that core.
When PA drops a block, the writer associates each PTM slice with schedule
records from the same contiguous part of the capture and assigns that
part a native RZR PFT stream index. OS-thread, fiber and ULT stacks resume
within a single stream. The native reset flag closes unfinished calls at
a gap in the current thread's trace. PTM overflow-recovery packets can
stay inside a slice when verified timestamps on both sides place them
within one scheduled run. The decoder resets at each overflow and
measures complete calls within the surviving trace.

Add `--elapsed-cycles` to recover elapsed core cycles across unmapped
instructions, a fiber restore, or a recorded exception. A waypoint update
adds no cycle count. The exception branch supplies its own cycle delta.
An explicit branch to a unique ancestor's saved return address can preserve
that frame's pairing.
Calls skipped by that return are marked incomplete. Timing requires a
continuous cycle-accurate packet sequence, a branch to the expected return
address, and hardware timestamps bracketing one recorded OS-thread run.
Raw PTM input requires the matching full deframed epoch from
`--recorded-code`. Recovered returns carry `elapsed_cycles` and the return
branch's `elapsed_end_offset`.
Elapsed cycles include exception-handler time and any fiber or ULT work
executed in the same OS-thread run. If the PTM proves both the exception
entry and its resume branch, the decoder can also measure active function
cycles by excluding the handler interval. The return carries both totals
and `exception_handler_cycles`. Deriving exclusive time from an inclusive
cycle count requires known child timing and mapped active instructions
outside the accounted children. The XML and SQLite call graphs export
active time and observed syscall and interrupt counts.

An interrupted call can have a measured prefix even when its return is
unknown. With `--elapsed-cycles`, a complete mapped path to a witnessed
IRQ adds `observed_active_prefix_cycles` and `observed_active_prefix_stop_offset`
to the incomplete call record. These fields describe the prefix through
IRQ entry. Whole-call timing remains unknown.

For blocking syscalls, `--elapsed-cycles` can join active intervals across
recorded scheduler slices, including a migration to another core. The
capture needs a syscall record for that thread spanning the switch, a
recorded exception entry, and a branch to the proven user continuation.
The decoder keeps the call open through intervening slices that contain
only handler execution. Active time comes from the counted user intervals.
For an IRQ or FIQ between adjacent recorded runs of the same thread, the
decoder uses the counted interrupt entry and the explicit branch back to
the interrupted PC. It can preserve a call first observed in a partial
scheduler slice. When the interrupt follows a counted branch directly,
the last decoded instruction range establishes the resume PC.
When the first PTM timestamp in a slice contains only changed bits, the
decoder uses the archive's full clock if those bits agree.

A captured syscall veneer can preserve ancestry across an interrupted
resume when the owner has adjacent recorded runs, the syscall bar spans
those runs, and both explicit return packets lead back to a unique saved
caller continuation. The decoder validates the captured ARM and Thumb
instructions and retains unknown active time for the unmapped interval.
When the named caller's own spans are complete before and after this resume,
`--elapsed-cycles` reports its independently counted `exclusive_cycles`.
Each span requires mapped code and continuous packets within one owned
run. Declared clock markers also supply `exclusive_pa_quarter_ticks` for
export to XML or SQLite. The caller's inclusive active cycles and the
unmapped child's active times remain unknown.

With the updated OpenCSD bridge, a wholly unmapped ARM syscall stub can keep
its captured ancestry across scheduler slices. The decoder requires a full
ARM waypoint immediately before the recorded SVC, a native syscall bar for
the same physical thread, and consecutive explicit PTM branches to the
architectural successor and the saved caller return address. This preserves
the call and return records while leaving the stub's active and elapsed time
unknown.

A decoded branch-and-link can retain a call whose destination has no
mapped bytes. The caller instruction or an explicit PTM branch target
must identify the destination, and the PTM return target must match the
expected continuation to pair the call. These rows preserve ancestry
and can include measured elapsed cycles when the packet clock provides
both bounds. If the raw trace counts the whole child interval in one recorded
run with an explicit return and no intervening transfer, exception or loss,
the decoder can subtract that interval from its mapped caller's active cycles.
A periodic I-sync at the proven entry may confirm the entry without adding
cycles.
The child also reports inclusive active `cycles` with `cycle_source` set to
`ptm_opaque_child_span`. Self time stays unknown while its instructions are
unmapped. The measured inclusive count and the SDK clock projection remain
separate.

`--fiber-contexts` keeps a separate call stack for each recorded fiber.
Supply the exact loaded SceFiber executable mapping from the 3.65 DevKit
and the complete RZR segments with native fiber runs. The decoder matches
the stack-transfer instructions, the saved return PC, and the fiber's native
run interval. It excludes time while the fiber is suspended. Call and
return rows carry `fiber_id`, and `occam.py --pft-calls` retains that
identity in its function tree. A capture gap or an ambiguous transfer can
leave the fiber identity unknown.

The same invocation can cross OS threads and cores. Include every segment
in the fiber's run sequence. The decoder orders transfers inside
overlapping OS-thread runs using the native switch markers and the PA
clock. A return on a different thread or core includes `entry_tid`,
`entry_core` and `entry_segment`. When a core or segment filter removes a
required run, the earlier invocation can remain incomplete.

`--ult-contexts` preserves suspended ULT stacks using the native ULT run
records and the loaded SceFiber and SceUlt mappings. The decoder identifies
the worker scheduler entry, saves the outgoing ULT at the actual transfer,
and restores it at its recorded continuation. Its active cycle totals
exclude scheduler execution and other ULTs. Call and return rows carry
`ult_id`, which the XML and SQLite exports use as the function's owner.
Combine `--ult-contexts` and `--fiber-contexts` for captures containing
both kinds of context.

With either context option, `--elapsed-cycles` keeps measured active
intervals across verified interrupt or syscall resumes and logical stack
transfers. It adds the PTM deltas from each active interval, including
after migration to another core. A resumed invocation retains its logical
owner and call ancestry. XML and SQLite can also report exclusive time
when the executed code and child timings are available. Missing active
intervals leave the invocation's timing unknown.

```sh
git clone --branch v1.5.5 --depth 1 https://github.com/Linaro/OpenCSD.git
razor/build_ptm_decode.sh OpenCSD ./ptm_decode
python3 razor/pft.py ptm/epoch-000-cpu-2.ptm --decoder ./ptm_decode --core 2 \
    --elf game.elf=0x81000000 --events pft.jsonl
python3 razor/pft.py capture.rzr --decoder ./ptm_decode --core 2 \
    --elf game.elf --recorded-code PA_Main_Trace_Buffer.raw --calls calls.jsonl
python3 razor/pft.py capture.rzr --decoder ./ptm_decode --calls all-cores.jsonl
python3 razor/pft.py capture.rzr --decoder ./ptm_decode --elapsed-cycles --calls elapsed.jsonl
python3 razor/pft.py capture.rzr --decoder ./ptm_decode --elapsed-cycles --call-profile > profile.json
python3 razor/pft.py capture.rzr --decoder ./ptm_decode --fiber-contexts \
    --runtime-code "fiber-text.bin=$FIBER_TEXT_BASE" --calls fibers.jsonl
python3 razor/pft.py capture.rzr --decoder ./ptm_decode --ult-contexts \
    --runtime-code "fiber-text.bin=$FIBER_TEXT_BASE" \
    --runtime-code "ult-text.bin=$ULT_TEXT_BASE" --calls ults.jsonl
```

The build uses a temporary copy of the OpenCSD checkout. It applies the
PTM fix for waypoint addresses on either halfword of a 32-bit Thumb
instruction. The bridge records an unresolved range as a boundary when
the last decoded instruction does not contain the waypoint address.
The same check keeps unresolved walks out of `--instruction-ranges`.
Rebuilt bridges use a buffered binary stream for range, cycle and
timestamp records. `pft.py` selects it automatically and supports the
text stream used by older builds. Invocation JSONL and summary fields
retain the same formats.

Use `--call-profile` for aggregate costs without writing a per-invocation
JSONL file. The JSON summary adds a table of functions and caller/call-site
edges for each entry thread. Each row carries observed calls, paired
returns, and separate counts and totals for measured inclusive and exclusive
cycles. The timing totals include only measurements the decoder can prove.
Calls with no verified return still contribute to the observed count.

`--profile-tid TID` selects one entry thread. `--profile-call-site START:END`
selects calls whose branch instruction lies in that address range, with an
exclusive end. Use the call-site filter when control-flow gaps make parent
attribution incomplete. Both filters affect only the profile. Add `--calls`
if you also need the full invocation history.

## Import and convert CPU captures

`rzr_write.py` makes a native CPU RZR from a live PAMP file or a matching
Sony 2WAR capture. Supply the exact ELF and the text address reported by
LOADP. The writer embeds the executable mapping, code and function names
and preserves the sampled PCs and counts. PFT authoring uses the recorded
scheduling intervals to save each thread's trace on the cores it ran on.
Saved scheduler bars include the start priority and CPU affinity and the
recorded Wait or Preempted stop incident. Unsupported stop codes and run
ends without a matching schedule-out are saved as Unknown.
Each scheduled slice keeps its trace restart and execution before the
first timestamp, including resume branches followed by a periodic sync.
With a separate event buffer, the writer estimates the restart's initial
PA tick from the prefix cycle counts within the scheduled interval. This
lets Occam time the prefix from the start of the slice. Any compressed
first timestamp expanded during authoring carries the original hardware
tick.
The writer includes completed syscall bars with their entry and exit CPU,
the first return register and four argument registers. It saves names in the
native ULT catalog even when there are no completed run intervals.
Repeat `--tid` to select threads, or supply one `--tid` when the capture
lacks schedule records. Build the OpenCSD helper above for `--packet-index`.
Repeat `--elf` and `--macho` for additional modules. Supply the full loaded
segment as `--runtime-code FILE=TEXT_BASE` when the executable differs in
memory. For a single module, `--runtime-code FILE` uses its text base.
The embedded instruction map uses ELF `$a`, `$t`, and `$d` symbols or the
function's Thumb bit. For Mach-O, it uses Thumb definitions, section
attributes, the executable header and data-in-code ranges. It recognizes
single-instruction ARM `LDR PC` import stubs and keeps their indirect-symbol
names as address labels with zero body size. This preserves the SDK call
hierarchy when a stub transfers to an imported function.

SDK Occam starts hierarchical analysis at the latest first archived ARM
tick among the cores present in the RZR. When a thread migrates to a core that
starts later, earlier calls may be absent from the SDK hierarchy. The RZR
retains the earlier segments and `pft.py --core` can decode them.

```sh
python3 razor/rzr_write.py samples.raw samples.rzr --pid "$PID" --name game \
    --elf "game.elf=$TEXT_BASE"
python3 razor/rzr_write.py run.raw run.rzr --mode pft --pid "$PID" --tid "$TID" \
    --name game --elf "game.elf=$TEXT_BASE" --decoder ./ptm_decode
```

```sh
python3 razor/rzr.py capture.rzr --index --events saved-events.jsonl
python3 razor/rzr.py capture.rzr --pft saved-pft
python3 razor/rzr.py sampling.rzr --samples pc-hits.json
python3 razor/rzr.py capture.rzr --screenshots frames
python3 razor/occam.py sampling.rzr --elf game.elf --recorded-code PA_Main_Trace_Buffer.raw --sqlite sample.db
python3 razor/occam.py capture.rzr --pft-calls calls.jsonl --sqlite capture.db
python3 razor/occam.py capture.db --xml capture.xml
```

The screenshot export writes `start.png` and `end.png` for the available
images and a `manifest.json` recording both slots. Images keep their native
pixel bytes in the RZR archive.

The native CPU reader exposes captured processes, threads, saved scheduling,
priority and syscall intervals, syscall arguments and return values, fiber
and ULT spans, thread and fiber markers, and stored PFT segments. For native
RZR input, `occam.py` exports those events into schema-5 tables. Marker
records include nested scheduled time, call counts, cycle totals and
available counter deltas. The summary lists records it could not export.
A logical branch in the marker tree requires a saved marker owned by that
fiber or ULT. Their recorded running intervals are available in the
context tables.

Native `CaptureId` values match the stock identifier when the archive
contains its original creation FILETIME and ASCII computer and user names.
The identifier stays the same when the archive is copied or renamed.
Native files without usable origin fields use a content-derived ID.
XML and SQLite conversions preserve the input's `CaptureId`.

Native XML and SQLite include the standard `ObjectType`, `FrameType`, and
`ThreadIncident` definitions even when a capture has no scheduled runs or
frame boundaries. Recorded intervals still require their source records.
Native CPU XML uses the stock context layout by default. Each FiberBar is
nested under its Fiber. XML keeps ULT identities and omits UltBar interval
children. Use schema-8 SQLite to keep the intervals. The explicit
`--xml-stock-context-bars` option selects the same XML layout.
Native exports include the stock 15-entry `FiberUltIncident` dictionary
when the captured title has a typed Fiber or ULT context. Conversions
retain the incident labels stored in the input.
Pass `--syscall-catalog` with a schema-5 or schema-8 CPU export to supply
syscall names and signatures. For a native RZR exported to XML or SQLite,
a catalog containing the NID-zero Unknown row selects stock definition IDs
automatically. Unrecognized NIDs map to Unknown. The summary lists the
original NIDs and affected interval counts. Without that catalog, native
lookups keep distinct IDs.

`--counter-catalog` supplies the CPU PMU names and precision from an export.
Pass `--pft-calls` to import completed
invocations as a schema-5 function tree. The invocation file identifies its
source RZR by SHA-256. It retains inclusive and exclusive CPU cycle counts.
Use `--pft-cpu-hz` with the capture's constant CPU frequency to convert
covered timings to the export's timebase. For titles that change frequency,
record native thread markers named `pft-clock:333000000` or
`pft-clock:444000000` around periods with the stated stable clock. Decode
with `pft.py --clock-markers` and export the call report without
`--pft-cpu-hz`. The exporter scales cycles within proven clock windows
and leaves times unset when a call crosses an unmarked transition or lacks
packet timing bounds.

Use `pft-clock-process:<Hz>` to declare the stable clock for all threads of
the marker's process. A clock-control thread can close the old interval and
open the new one while the profiled thread is blocked. For a blocking call
with a proven rate in each active interval, `--elapsed-cycles --clock-markers`
adds the scaled durations. The call history keeps mixed-rate active times
in quarter PA ticks. XML and SQLite aggregate those fractions before
converting to whole capture ticks. Exclusive time requires known child
durations.

Use `pft.py --elapsed-pa` with `--clock-markers` or `--infer-clock` to
report elapsed PA ticks for calls with independent entry and return
anchors. The decoder starts with clean leading and trailing hardware
stamps within a scheduled run. Continuously counted exception packets can
contribute elapsed time inside a bracket with an established rate.
At an unstamped slice edge, a verified native syscall arrival or exit
can bound the nearby call endpoint together with a hardware stamp in
the same recorded scheduler run. This produces an elapsed interval
without inferring the CPU frequency in that prefix or tail.
Use `--pa-raw CAPTURE.raw` with `--elapsed-cycles --elapsed-pa --infer-clock`
to recover a missing leading timestamp from the original PAMP blocks.
The decoder requires a unique packet match for the selected physical RZR
slices, matching scheduler ownership, and a hardware timestamp bracket.
It identifies recovered endpoints in `elapsed_pa_raw_companion_edges`.
With `--ult-contexts`, exact raw endpoints can also measure elapsed time
across a ULT carrier change. Each endpoint needs matching native ULT and
scheduler ownership and two agreeing timestamp intervals. These elapsed
results preserve the active-cycle measurements.
Measured function plots and time charts use the two verified running
spans when a ULT resumes on another carrier. This path keeps both physical
thread identities and leaves self time unknown when a child is incomplete.
Stock chart mode retains its physical-thread grouping.
When the same companion also proves a counted IRQ return followed by a
recorded blocking syscall, the decoder can recover on-core time for the
affected calls. These rows carry `active_cycle_provenance=raw_irq_to_syscall`.
Exclusive time still requires measured child durations.
In Occam, add `--pft-pa-raw CAPTURE.raw` with `--pft-decoder` and
`--pft-estimated-time`.
For a declared rate, up to four nearby hardware stamps on each side of the
initial bracket can tighten a bounded endpoint to one tick. Each extended
bracket must stay inside the same recorded run and rate, with continuous
packet counts.
After a trace restart, a partial stamp can serve as an anchor when the
owned scheduler run and adjacent full stamp determine one absolute value.
That bracket uses only post-restart packets. In inferred-clock mode, two
subsequent complete intervals must corroborate the rate. With a declared stable clock,
the OpenCSD bridge can also use one normal I-sync's recorded cycle count
to place a later explicit branch. This requires both hardware stamps to
belong to the recorded run and all packet counts to account exactly for
their difference. The restart still terminates continuous cycle measurement.
In inferred-clock mode, matching pairs of complete intervals on both
sides can establish the rate for a counted normal I-sync. The count and
adjacent flow must reconcile exactly with the hardware stamp bracket.
Without a clock marker, the stamp interval
around the endpoint and the interval on either side must agree on the
rate, and all three must fall outside recorded clock requests. For an exact
endpoint inside a slice's first complete interval, the two following
intervals provide the additional rate checks. For an endpoint inside the
last complete interval, the two preceding intervals provide those checks.
The decoder reports exact
elapsed time when each endpoint resolves to one
PA counter tick. When both endpoints are bounded and either spans
multiple ticks, the return record includes `elapsed_pa_tick_range`
and the inclusive `elapsed_pa_entry_tick_range` and
`elapsed_pa_return_tick_range`.
With an explicit declared clock, a clipped endpoint can also use one
hardware stamp with continuous packet counts and the captured scheduler
edge on the other side. The `elapsed_pa_scheduler_edges` field identifies
the affected endpoints. A matched syscall exit can supply a tighter lower bound after
resumption. Active CPU cycles stay separate. If a complete mapped active
interval has a declared rate across its recorded scheduler scope, its
conversion uses the counted cycles and reports `clock_bracket_source`
as `ptm_and_scheduler` when one raw stamp is missing.
The endpoints can span different scheduler runs and CPU rates. Elapsed
ticks include interrupts and time off the CPU. The Occam exporter derives
active times from separate active cycle and clock evidence. [Arm PFT
architecture, §4.4](https://documentation-service.arm.com/static/5f8ffd42f86e16515cdc0189)

For an unmarked capture, `pft.py --infer-clock` can estimate a call's clock
when complete adjacent timestamp intervals agree inside and around the
call. Clock calibration within one scheduled run can include complete
handler counts. At a PTM slice edge, a fully bracketed endpoint can use
three agreeing intervals within the owned scheduler run, including
fully counted exceptions. A normal restart outside the counted active intervals
requires two agreeing timestamp intervals on each side. Function times
use the counted active cycles. With `--elapsed-cycles`, the decoder also
estimates each recovered scheduler fragment separately. At a slice edge,
a successful native ARM clock request
can bound the interval if two adjacent PTM timestamp intervals in the same
scheduled run corroborate its rate. A request in progress makes the rate
unknown. Mixed-rate estimates retain quarter PA ticks until export.
When using `--pft-decoder` or `--pft-calls`, Occam defaults to estimated
timing unless you supply `--pft-cpu-hz` or `--pft-clock-markers`. The explicit
`--pft-estimated-time` option requests estimates with a schema-8 warning.
Calls with a fragment of unknown rate retain their records with time unset.
Use `pft.py` directly for measured timing bounds.
When the mapped self fragments are complete and each has an independently
established rate, the inferred clock can convert self time even if an
unmapped child leaves inclusive time unknown.

Use `pft.py --elapsed-cycles --stock-pa-estimate --calls CALLS.jsonl` to
compare a clean invocation within one scheduler slice or a proven
single-syscall or single-IRQ invocation with stock Razor's PA clock
accounting. Supply a complete native RZR for one process and dataset,
with its embedded executable maps. The estimate follows the stock
timestamp drift correction and appears as `stock_clock_inclusive_pa_ticks`
when the packets and scheduler bounds establish the duration.
The call history retains the measured cycles, PA values, and unknown
elapsed endpoints. The estimate follows the invocation in the Linux
call tree. Stock Occam can assign the same time and syscall to a different
frame if its executable metadata yields a different tree.

Both stock modes require `ptm_decode` with `--stock-clock-index`. If the
bridge predates that mode, rebuild it with
`razor/build_ptm_decode.sh OPENCSD_CHECKOUT OUTPUT` and pass that output
to `--decoder`. Ordinary PFT analysis still accepts the earlier bridge.

Add `--stock-callgraph NAME_OR_ADDRESS` for a separate JSON summary of a
selected function's stock-style frames. It covers observed direct Thumb
calls, named immediate ARM-to-Thumb BLX calls, and named unconditional
ARM BL calls within a clean scheduler slice with a complete named
subtree. The single-syscall scope covers
completed invocations with at most one leaf child. The single-IRQ scope
covers complete leaf calls. Stock IRQ time includes the on-core handler
interval and excludes the recorded off-core interval of a matched
schedule split. The nested scope covers named ancestors of IRQ-bearing
leaves and clean named leaves in the same tree. Enclosing calls have zero
direct IRQs. Every recorded scheduler gap must fall within one interrupted
leaf on the same core. This requires exact call endpoints and a saved trace
slice for each run. The projection follows the stock export's use of the
inclusive IRQ count in both interrupt fields.
Measured active cycles and direct IRQ counts remain available separately. Named
children get their own time, call and syscall counts. A single-syscall leaf
called wholly within one symbol-free executable mapping keeps its time and
syscall with the caller in the projected graph. Its call ID remains in the
summary for comparison with the unchanged call history. A counted overflow
I-sync contributes to the stock clock estimate. It still marks a break in
measured execution. Incomplete or ambiguous invocations appear in the
summary's `unresolved` list.

The stock projection can also account for a witnessed syscall veneer
return across two adjacent runs on the same core. When the PFT records
the IRQ at the veneer entry and both return branches, the projection
deducts the recorded scheduler gap. The separate native syscall record
identifies the wait. The stock projection retains the on-core handler
time when the PFT carries no syscall entry. Measured active time stays
unknown for the unmapped interval.

With `--clock-markers`, the nested projection can also include complete
scheduled syscalls across measured 333/444 MHz transitions with exact
endpoints. Each enclosing call and scheduled syscall needs declared rates
for its counted active fragments. The projection subtracts the off-core
gaps once, then excludes each syscall's remaining on-core handler time. It uses
the stock PA cursor and retains the independently measured clock and
cycle fields in the raw call history.

`pft.py --events` reports the native PFT timestamp R bit as
`"clock_changed": true`. It marks a clock change in the interval since
the previous timestamp. The decoder retains the timestamps, call stack
and raw cycle counts. A single-rate duration or endpoint interpolation
requires a timestamp interval clear of such a notice.
[Arm PFT architecture, §4.5 and §4.14](https://documentation-service.arm.com/static/5f8ffd42f86e16515cdc0189)

The converter preserves supported rows in schema-5 and schema-8 XML and
SQLite inputs, including their IDs, nested markers and marker counter deltas.

`python3 razor/occam.py export capture.rzr capture.db --evaluate-warnings`
exports the native CPU warning definitions and available conditions in
schema 8. The user-core warning compares the mean of the three user-core
utilizations against 90% by default. Use `--utilization-threshold PERCENT`
to override the threshold for one export. Each core's utilization uses its observed scheduler
time, with an unobserved core contributing zero. The libScePerf,
CPU-frequency-change and suspension warnings use their saved PSCI fields
when present. The JSON report identifies conditions that lack evidence.
Generated native source rows follow the evaluated warning rows in the SDK's
export ID sequence.

Use `occam.py config warning.ID.enabled yes|no` and
`occam.py config warning.ID.severity 0|1|2` for the four native types:
1 user-core utilization, 4 libScePerf compatibility, 6 CPU frequency changes,
and 7 suspension. `occam.py config warning.1.threshold 95` changes the
saved utilization threshold. The JSON report shows whether a triggered
warning is displayed. XML and SQLite preserve the triggered rows and the
configured type metadata, following stock Occam.

Native export metadata includes the saved session key, creation time,
capture application version, and computer and user names. `ClockRate` and
`CpuClockRate` use the PSCI values when present and the stock nominal 333 MHz
defaults otherwise. `CaptureLength` ends at the last saved scheduler stop.
SQLite exports include the stock saved views for context switches,
syscalls, function statistics and hits, and marker statistics and
counter deltas. A view's results depend on the tables available in the
capture.
Static exports include the stock object, frame, thread-incident and
warning type catalogs. Pass `--syscall-catalog` with a stock XML or
SQLite export to carry its syscall names and signatures into the
static export.

For Function Sampling RZR files, `--samples` exports the native capture
settings and saved address/count pairs. The Occam exporter preserves the
pairs as schema-5 `HitCount` rows. Use the matching `--elf ELF[=TEXT_BASE]`
to add function and module rows. For relocatable images, pass the runtime
text base explicitly or use the matching raw capture to resolve the base
from its captured module info.

Function Sampling reports include `pc_sampling_timing`. For raw PA,
`pc_samples.py` reads the first and last observed bookmark ticks. RZR
authoring retains this span as the saved Dummy Sync interval, and
`occam.py` reports it alongside the stock `CaptureLength` field.
`CaptureLength` follows the latest scheduler stop and is zero when the
scheduled bars are absent. The recorded interval may be available even
then. The timing report labels the source as PA bookmarks, the RZR's
saved Dummy Sync interval, or the exported frame table. When the saved
data has no positive recorded span,
`recorded_pa_interval` is null and the hit map is still available.

### Title-owned CPU buffers

A title can record its own user-marker trace or activity monitor through
ScePerf. Each start call takes an 8-byte-aligned workspace. Call the
corresponding get function while recording, copy exactly the returned
packet count from its output pointer, then stop. The file contains the
packet array returned by Get. Use a separate capture for each mode.

- User markers use 24-byte packets and alternate between two halves of
  the workspace. On firmware 3.65 each half needs room for at least 64
  packets, for a total of 3,072 bytes. Copy each batch before the next
  Get. The buffer records Sync, HUD-enabled pushes and their pops, with
  the thread ID, stack level, color and PA timestamp. Labels live in
  the separate PA marker stream. Load `SCE_SYSMODULE_PERF` explicitly,
  then reset and start PMON on the thread that will emit markers. This
  is the sequence used by the SDK's libperf samples. The buffer can
  start before the thread has PMON access, but Sync, Push and Pop return
  `0x80580005` until access is available.
- Activity monitoring uses a local DTrace session and returns 40-byte
  packets from within the supplied workspace. On the tested 3.65 module,
  the leading 131,112 bytes are workspace and Start requires at least
  131,272 bytes. Each packet contains system, idle and user runtime
  in native DTrace timestamp units, a frame index and a CPU ID.
  Frame groups come from the monitor's nominal one-second tick probe.
  Check Get even when Start reports success, since the 3.65 start
  helper can report success after an unsuccessful DTrace open.

Build the [VitaSDK buffer example](../examples/razor-title-buffers.c)
and stage the SELF under the served `host0:` directory:

```sh
arm-vita-eabi-gcc -O2 -g -mthumb -Wl,-q -o razor-title-buffers.elf examples/razor-title-buffers.c \
    -lScePerf_stub -lSceLibKernel_stub -lSceIofilemgr_stub -lSceSysmodule_stub
vita-elf-create razor-title-buffers.elf razor-title-buffers.velf
vita-make-fself razor-title-buffers.velf razor-title-buffers.self
```

Launch the title with `marker` to write `razor-user-markers-0.bin` and
`razor-user-markers-1.bin`, or `activity` to write `razor-activity.bin`.
Run the decoder against the saved files:

```sh
python3 razor/cpu_title_buffers.py marker razor-user-markers-0.bin --jsonl markers.jsonl
python3 razor/cpu_title_buffers.py activity razor-activity.bin --jsonl activity.jsonl
```

These buffers belong to the title. PAMP's host-side CPU capture uses the
PA protocol and has its own start, stop and buffer layout.

The [VitaSDK PMON example](../examples/razor-title-pmon.c) exercises the
stock ScePerf controls from one title thread. It seeds an event counter,
applies software increments and prints the initial and final values,
observed CPU cycles and both 64-bit PA endpoints as JSON. The default
run checks 32-bit wraparound. Pass `--pmon-seed=100 --pmon-increments=7`
as title arguments for a non-wrapping test. The stock PA frequency
getter reports MHz on the 3.65 DevKit. Use `--pmon-worker` to configure
and read a secondary thread in the same title. The worker performs the
increments on its own native counters.

```sh
arm-vita-eabi-gcc -O2 -g -mthumb -Wl,-q -o razor-title-pmon.elf examples/razor-title-pmon.c \
    -lScePerf_stub -lSceLibKernel_stub -lSceSysmodule_stub
vita-elf-create razor-title-pmon.elf razor-title-pmon.velf
vita-make-fself razor-title-pmon.velf razor-title-pmon.self
```

Use a title that has called a CPU HUD enable function before modifying
its thread filter. These commands inspect the native filter, set the
default for all threads or override one owned thread. Changing the
default clears the overrides.

```sh
python3 razor/target.py --socket "$SOCK" --pid "$PID" hud-cpu-threads
python3 razor/target.py --socket "$SOCK" --pid "$PID" hud-cpu-threads --all off
python3 razor/target.py --socket "$SOCK" --pid "$PID" hud-cpu-threads --thread "$TID" on
python3 razor/target.py --socket "$SOCK" --pid "$PID" hud-cpu-marker-buffer
```

The marker-buffer command reads the address and capacity registered by
the title with `sceRazorCpuHudSetUserMarkerTraceBuffer`. To supply it
from the host, pass `--set ADDRESS BYTES` with an existing writable
title buffer before the HUD starts consuming markers. Registration is
one-time, and the title keeps the buffer alive. Use
`target.py cpu-capture-status` to read the title-visible ScePerf capture bit
when the debugger pipe is available.
Use `target.py hud-cpu-history` in a title with `HUD=1` and `CPU_HUD=1`
to read ordered native CPU usage and framerate samples. Utilization
values are fractions. The framerate series includes the native 60 FPS
reference.

For title-saved buffers, use `cpu_title_buffers.py marker --intervals`
with the captured halves in chronological order to pair visible pushes
and pops. Marker text is stored separately in native PA records.
`cpu_title_buffers.py activity --utilization` derives the core and
aggregate fractions from each native activity batch.

Inspect the CPU Summary View data with `--summary`:

```bash
python3 razor/occam.py capture.rzr --summary
python3 razor/occam.py capture.db --summary --range 0x100000:0x300000 --pid 0x10009 --thread-order context-switches
```

Repeat `--include-thread PID:TID` or `--exclude-thread PID:TID` to limit
thread and process totals, core utilization, and syscall rankings. An
include list takes precedence for its process. Hidden threads still
contribute to the observed core-time denominator. Frame statistics use the
selected time range.

Save the native CPU timeline to a Perfetto trace with `--timeline`.
The file includes scheduler lanes, per-thread typed activity, marker
scopes and frame sync. The selection clips bars and retains their
original tick bounds and native fields. A physical `--tid` selection
includes the portions of a fiber or ULT marker assigned exclusively to
that thread by the recorded context runs.

Saved ULT waits appear on the logical ULT lane. Add
`--ult-wait-pa CAPTURE.raw` to split a wait into blocked and wake-to-resume
intervals when the raw PAMP wake event agrees with the captured boundaries.

```sh
python3 razor/occam.py capture.rzr --timeline cpu.json --range 0x100000:0x300000 --pid 0x10009
```

Pass `--pft-calls CALLS.jsonl` from `pft.py --elapsed-pa` to add invocation
intervals whose entry and return both have native PA timestamps. Use
`--pft-decoder DECODER --pft-clock-markers` to derive those timestamps while
exporting. The JSON keeps the elapsed interval and active cycle counts
separately. Invocation bars require exact endpoints. A hierarchy range
query can also use bounded endpoints if the bounds prove the whole call
falls inside or outside the selection.

Core utilization divides user and kernel busy ticks by each core's observed
scheduler ticks, including idle time and other threads when a focus is
active. The report averages cores 0–2 for user-core usage and reports core 3
as the system core. Process and thread shares use total scheduled ticks for
visible threads. Thread order is by runtime unless you select
`context-switches`, which counts run starts inside the selected range.
Use `--tid` to focus on one thread.

In native XML and SQLite exports, a process's `CpuCoreCount` counts the cores
on which its threads had recorded running time. A process seen only on core
3 has a count of one. A capture with no recorded running time for the process
has a count of zero.

Native RZR exports to XML and SQLite omit metadata-only physical threads
and the corresponding `ScheduledObject` rows by default. A recorded event
referencing an unscheduled thread keeps its owner. The summary reports
omitted and retained counts. `--stock-thread-rows` is accepted explicitly.

The syscall summary lists the ten highest-runtime and ten highest-count
syscall and thread pairs. Each call with positive overlap contributes one
count and its clipped duration. Runtime percentages use the selected PA
range, or the capture's scheduler extent for a whole-capture report.
Use `--find-syscall sceKernelUnlockMutex` or the exported `SyscallId` to
inspect the matching intervals and arguments. The search accepts the
same window and process/thread filters. It shows the saved interval and
the selected overlap, with process-scoped kernel-object labels when
the capture contains that metadata. Native RZR imports preserve the
object-name catalog in XML and SQLite, and the Perfetto syscall rows
carry the same labels. A saved syscall signature identifies the valid
argument slots. Typed context intervals identify ULTs independently of
the name catalog.

Add `--report FILE.csv` or `--report FILE.tsv` to save the rows of one
marker or syscall lookup, hierarchy, ranking, source-line, or disassembly
report. The text file preserves native field names and the selected
order. For example:

```sh
python3 razor/occam.py capture.rzr --find-marker Submit --range 1000:2000 --report submit.csv
```

For stripped ELF or unencrypted SELF code, give a link-time address
range and the instruction set with `--static-code START:STOP:arm` or
`START:STOP:thumb`. The range uses the original executable mapping.
This also works with compressed fSELF segments.
With `--drilldown` and a matching `--elf`, Occam checks the selected
function's bytes against the unencrypted SELF, including compressed
storage. For an encrypted SELF or SUPRX, the matching ELF supplies
instruction bytes and symbols. Package-byte verification requires
readable package segments.

Automatic function selection uses sized symbols or concrete linked
DWARF extents. Install optional `pyelftools` for linked DWARF function
and statement records. When function or ISA metadata is missing, use
`--static-code` with an independently known range and instruction set.

For a relocatable OBJ on its own, XML and SQLite exports use the SDK's
section-relative addresses by default. `--static-stock-obj-addresses`
requests this explicitly. Within a batch, the
final sized symbol at each normalized address supplies that row. The option
reports an error when parallel SDK batches can select different names
or sizes for the same address.

```sh
python3 razor/occam.py export placed.o stock.db --format sqlite --static-stock-obj-addresses
```

With pyelftools available, linked ELF and SELF exports to XML or SQLite
default to SDK min/max sizes for split DWARF-only functions
(`--static-stock-bounds`). Those export sizes can include
gaps. Source ownership uses the recorded fragments, and disassembly
uses its selected executable ranges.

Use `--plot-syscall NAME_OR_ID --range START:STOP` to export the data for
Occam's expanded syscall duration graph. Each point uses the recorded syscall
start on the time axis and the duration inside the selected range on the value
axis, both in PA ticks. The report supplies the clock rate for unit conversion.
Rows are ordered by duration by default. Add `--plot-order time` to sort by
start, `--pid` or `--tid` to select an owner, and `--report FILE.csv` to save
the points for plotting. Repeat `--include-thread PID:TID` or
`--exclude-thread PID:TID` for the stock per-process visibility rules.
The JSON and CSV/TSV plot reports use that selection. XML and SQLite capture
exports retain all captured syscall records.

Use `--plot-thread --tid TID` for the equivalent running-duration graph of a
thread. Its rows include the CPU core and the recorded incidents at both ends
of each running interval. The same `--range`, `--pid`, `--plot-order`, and
`--report` options apply. The incident labels describe how the interval began
or ended. Gaps between slices have no inferred wait or ready duration.
Use `--plot-thread` without `--tid` for all visible physical threads, or
repeat `--include-thread PID:TID` and `--exclude-thread PID:TID` to select
threads by process. An include list takes precedence for its process.
Add `--thread-plot-core CORE` to select one of the thread's per-core views.
This filters by the recorded core on each run and preserves the original start
tick and range-clipped duration when the thread migrates.
Add `--thread-plot-details` for the recorded priority at the start of each
slice and the saved CPU affinity mask and core list in a native `.rzr`. For
XML or SQLite input, the report uses the exported start priority when present.

Use `--timeline-priority-cores` with `--timeline` to also show priority change
ticks on per-core thread tracks. Each point preserves the event's recorded
time and both priority values. The extra track requires one recorded running
interval for that thread at the event tick. Changes with missing or ambiguous
running ownership remain on their physical-thread track. A selected interval
retains the recorded scheduler bar's start priority.

Use `--timeline-stock-priority-cores` as an alternative when comparing with the
SDK's per-core display. It assigns priority ticks from the full saved history
before applying `--range`. A point at an exact stop uses the ending run, and a
point before a run or in a gap uses the upcoming run. Once the run list is
exhausted, the display reuses the last core assigned to a priority tick for that
thread, initially core 0. These points carry a `CorePlacement` reason in the
trace. The original tick, priority values and scheduler intervals are preserved.

Use `--find-function NAME_OR_ADDRESS` with a native CPU RZR and
`--pft-calls` or `--pft-decoder` to find complete timed invocations.
The name must identify one recorded address. `--range START:STOP`
filters by elapsed overlap, including time off the CPU. The report ranks
matches by full duration and includes both the full and selected
intervals. Use the usual process and thread filters, `--limit`, and
`--report FILE.csv` or `.tsv` for a narrower export. Stock clock options
keep the measured bounds alongside adjusted coordinates. The finder
reproduces the SDK lookup for recursion, so a late selection can omit
an enclosing invocation after a same-address inner call returns.

Use `--plot-function NAME_OR_ADDRESS --tid TID --range START:STOP` for measured
PFT invocation points. Supply `--pft-calls` from the matching native RZR with
exact PA endpoints, or use `--pft-decoder` with `--pft-clock-markers` or
`--pft-estimated-time`. The graph accepts complete calls in one physical-thread
slice and requires exact timing for every named child of a nested call. It also
accepts a named Fiber or ULT leaf when both endpoints lie inside one verified
activation on the same physical thread. Its points use the duration inside
the selected range. Add `--function-plot-metric exclusive-time` to subtract the
selected duration of each direct child. Use `--function-plot-metric duration`
for the SDK's expanded Duration field. It uses the full clipped interval,
including off-CPU gaps, and requires some running time in the selection.
`--plot-order time` and `--report FILE.csv` apply to these points.
Use repeatable `--include-thread PID:TID` or `--exclude-thread PID:TID` in
place of `--tid` to plot visible physical threads within the recorded game
process, as in the SDK's expanded function chart.

Use `--function-chart [NAME_OR_ADDRESS]` or `--marker-chart [NAME]` to
group matched invocations into bars. Use `--chart-metric` to select total,
inclusive or exclusive time. Functions also expose calls, syscalls and
interrupts. Markers expose calls and context switches. Time uses proved
invocation bars. Selected function counters use a verified native
`--stock-function-range` hierarchy. The collapsed chart includes verified
Fiber and ULT owners alongside matching physical threads. Missing syscall
and interrupt counters remain unknown.

Use `--function-plot-stock-ties` with `--pft-decoder` and the archived code to
match the SDK's one-tick entry shift on proved same-run leaf calls. It requires
a preceding sibling return at the same tick and agreement between the measured
and SDK clock coordinates. A shifted point includes `measured_start_ticks`
and `start_source`. The stock chart omits the point if the shift places
entry at the return. Other points use their measured coordinates.
For a verified logical activation, pass one saved `--pft-calls` history with
`--pft-decoder` to match the stock clock. The stock plot omits calls before the
SDK's common start. Measured points keep their captured coordinates.
For a captured `sceUltUlthreadYield` through a direct archived VitaSDK
import, the stock view can use the first exact mapped return in the
original thread's next complete scheduler slice. The result identifies
the return record that closed the bar. Missing resume evidence and open
yields do not produce a stock bar.

An exact interrupt-resume leaf can also span consecutive recorded runs on
the same thread and core. Every intervening run requires a complete PTM slice
from the same capture stream. The plot keeps the measured entry tick and sums
the portion of each running slice inside the selected range. This excludes
off-CPU gaps and includes on-CPU handler time. The stock SDK can report a
different entry tick and duration when its clock estimate differs from the
recorded packet timing.
An interrupted Fiber can also retain its elapsed and on-schedule durations
across proved resume edges on the same carrier thread and core. The saved
Fiber activation must cover the full invocation. Incomplete child endpoints
leave exclusive time unavailable.
Pass the original PAMP companion to `pft.py --pa-raw` with `--fiber-contexts`
to recover child endpoints from matching raw timestamp intervals. Measured
and stock clipping use their independently recorded coordinates.

Use `--function-plot-stock-irq-clock` with `--pft-decoder` and the archived
code to reproduce that entry coordinate for a fully witnessed same-core IRQ
leaf. The stock entry must lie inside the recorded entry run, the stock and
measured return ticks must agree, and a recorded sibling return must rule out
an entry tie. The report labels the adjusted coordinate and retains the
measured start. Scheduler gaps still contribute only to the Duration metric.

The same option plots complete same-core IRQ caller trees accepted by the
stock callgraph model. The graph clips every verified direct child to the
recorded running slices and uses that overlap for the caller's self time.
Stock-only points carry `null` measured bounds when the captured clock anchors
do not resolve them.

A caller and its sole blocking syscall child can also span two recorded
physical runs. Both calls need exact endpoints, and the captured syscall
record must cover the scheduler gap. The caller's self time subtracts the
child's time inside the selected running slices.

Use `--function-plot-stock-wait-clock` with `--pft-decoder` and the archived
code to apply the SDK chart clock to a witnessed same-core caller and its
sole blocking syscall child. Both intervals must be verified against the
recorded runs. The selected caller's self time then subtracts the child's
stock on-schedule overlap. Adjusted points show the measured start and stop
alongside their stock coordinates.

With `--pft-clock-markers`, the same option can plot complete mixed-rate
callers accepted by the stock callgraph. It uses the recorded runs for all
named children. The chart includes the on-schedule syscall handler in both
the caller and the wait child's overlap. The stock hierarchy deducts that
handler from each. An adjusted point has `null` measured bounds when the
capture cannot resolve them.

The stock wait chart also plots a proved caller with sequential blocking
waits and same-slice syscalls. It uses the recorded thread runs and the
verified named child intervals. Inclusive time includes on-core syscall
handling. Self time subtracts each direct child's running overlap, and
Duration uses the full clipped span. A selection entirely inside an off-core
gap produces no point.

With recorded clock markers, the measured chart accepts complete same-core
mixed-rate callers with exact endpoints, recorded runs, and witnessed syscall
or IRQ gaps.
It reports inclusive running time even when a child endpoint is unknown.
For a self-time selection, timed siblings and the caller's bounds limit where
an untimed child could overlap. The report counts the self time as unavailable
when that possible overlap reaches the selected running slices.

The measured inclusive plot can also show a caller that migrates between two
recorded runs of the same physical thread during a blocking syscall. Both
caller endpoints and the scheduler transition must be witnessed. The point
reports the return core as `return_cpu_core_id`. This migration case provides
inclusive timing. The `--function-plot-metric exclusive-time` report counts
these calls in `unavailable_self_calls`.

The stock wait chart can also show a complete migrating caller with verified
named children, including a same-slice syscall and a blocking syscall across
cores. It reports both core IDs, retains the independently measured bounds
when available, and applies the same running-time and self-time calculations
across the recorded slices. A caller that entered before the stock common
clock stays outside this stock projection.

Use `--plot-ult-wait ULT_ID` to measure a user-level thread's time from a
saved Wait to its next saved Resume. With a native `.rzr`, add
`--ult-wait-pa CAPTURE.raw` to split that time into blocked and ready phases
using the captured Wakeup. Both endpoints and their process, ULT, and physical
thread IDs must agree before a wakeup can be matched. `--tid` selects the
thread that held the ULT at Wait. Each reported duration is clipped to
`--range`.

Use `--plot-ult-yield ULT_ID` for the observed time between a saved Yield and
the next Start From Executable for that ULT. `--tid` selects the yielding
physical thread. The report includes the resume thread and gives each endpoint
its core when a unique saved physical run contains the tick. The elapsed gap
can span a thread or core handoff. `--range`, `--plot-order`, and `--report`
apply to these points.

Use `--plot-marker NAME` for inclusive running time per physical-thread user
marker occurrence. Add `--marker-plot-metric exclusive-time` to subtract the
running time of direct child markers. Choose `--marker-plot-metric duration`
for the SDK's Duration metric. It uses the clipped marker interval, including
time off the CPU, and requires positive overlap with a recorded running slice.
Each point preserves the original start and recorded stack level. Zero values
are omitted for the selected metric. The graph
requires scheduler slices and complete marker nesting for each occurrence.
The same selection, ordering, and CSV or TSV options apply.
Add `--marker-plot-counters` to include the original marker's hardware
cycle count and saved PMU counter slots. These values cover the marker's
full recorded boundaries, even when the plotted interval is clipped.
Cycle-based events also report the percentage of the marker's cycle count
before the SDK tooltip's display rounding. For native RZR input,
`--counter-catalog` supplies the stock event labels and precision.

Use `--find-marker NAME --range START:STOP` to find the saved bars for an
exact user-marker name. The results include both the recorded and selected
bounds. Add `--marker-order longest --limit 1` to find the longest full bar
that intersects the range. `--pid` selects recorded process owners. `--tid`
selects bars owned directly by that thread.
Use `--include-thread PID:TID` or `--exclude-thread PID:TID` to search
the visible physical threads. An include list takes precedence for its
process. Searches without these flags also include saved logical markers.

Add `--marker-view summary` to a `--rank-markers` command to use the
Summary View's scope-sensitive accumulation. This model accepts
`--range`, `--pid`, and `--tid` when the necessary native bars were saved.
The default rank uses the whole-capture SQLite projection.

Repeat `--include-marker-thread PID:TID` or `--exclude-marker-thread PID:TID`
to filter physical threads in `--plot-marker`, the marker hierarchies,
Summary View ranks, and context-switch ranks. Each process has its own lists.
An include list takes precedence over excludes for that process. A filtered
plot uses the recorded game process by default. Use the numeric process and
thread IDs from the capture, in decimal or hexadecimal.

Use `--rank-markers context-switches` for the User Markers chart's exclusive
context-switch rank. It rebuilds the captured game's physical-thread marker
tree from saved marker and scheduler bars, with optional `--range` and
`--tid` filters. A selected run start counts for the deepest enclosing marker.
The stock XML and SQLite exports report the inclusive field under both
context-switch column names, so the rank is rebuilt from the recorded bars.

`--rank-markers exclusive-time --limit 10` ranks the captured game's
whole-capture `UserMarkerStats` rows. This uses the sums in Occam's SQLite
view, grouped by marker name. Choose `inclusive-time` or `calls` for the
other columns.

The full-capture frame mean uses the extent of each sync stream. With
`--range`, it uses the sum of fully enclosed frame durations. The report
includes the shortest frame, the frame nearest the mean, and up to ten
longest frames for each real sync stream.

Query a saved function tree or rebuild nested marker statistics in a
capture-relative PA tick range:

```bash
python3 razor/occam.py pft.db --forward-function
python3 razor/occam.py pft.db --reverse-function trace_leaf --pid 0x10009
python3 razor/occam.py capture.rzr --reverse-marker 'Update World' --range 0x10000:0x40000
```

`--forward-marker` and `--forward-function` accept an optional name or
address to start at a matching branch. A reverse query keeps the saved
occurrences and combines their exclusive measurements through caller paths.
Time percentages use the captured game's visible thread runtime, and
count percentages use the game's inclusive total for that metric.
Selected marker stats use the overlap between each marker and its saved
scheduler intervals. A marker contributes one call across multiple runs,
and nested time is charged to the innermost marker for exclusive totals.
The JSON report identifies missing owner or schedule evidence.
The stock whole-capture export writes the inclusive marker context-switch
count in both columns. A rebuilt selection uses the model's separate
exclusive count, which excludes switches charged to a child marker.

Function-tree queries support whole-capture measurements and PID/TID
selection when the saved records identify the owner. Repeat
`--include-thread PID:TID` or `--exclude-thread PID:TID` to filter physical
threads of the recorded game process in forward and reverse queries. The
include list takes precedence over exclusions. Time percentages use the
selected scopes' runtime. Whole-capture hierarchies use the physical
threads represented in the function tree. With disjoint fiber or ULT bars
and verified scheduler ownership, physical time excludes those bars and
logical function scopes contribute their own runtime. Physical-thread
visibility filters keep those verified logical scopes. With the native RZR and
`--pft-calls` or `--pft-decoder`, a function range can select complete
invocations whose membership is proved by scheduler slice bounds or PTM
endpoint anchors. The report identifies incomplete source invocations.
When physical thread filters are active, a native range retains complete
fiber and ULT calls whose possible endpoints all fit in the range and
agree with recorded scheduler ownership. Time percentages count the
clipped logical runtime and the selected physical runtime separately.
Outside the stock range mode, queries that need an unproven boundary
or timing inside a call raise an error. Eligible ranged function charts
using the native decoder and thread selection enable the stock mode
automatically. Aggregate XML and SQLite function rows support the
whole-capture and owner queries.

Use `--stock-function-range` with a named `--forward-function`, `--range`,
`--pft-decoder` and either `--tid` or the physical-thread visibility flags
to apply the SDK's right-edge cutoff. With several visible threads, each
overlapping thread needs a provable subtree and the report totals their
clipped calls and runtime. Per-thread cutoff details appear in
`stock_thread_ranges`. For each selected thread, the range must contain
the uniquely witnessed first entry of a named call in a complete scheduler
slice. It can begin in the gap between
that entry and the preceding flow item. The hierarchy starts at the first
entry, reported as `stock_first_entry_tick`, with no time charged before it.
The selection ends within that first call and includes an unambiguous child
entry or return at its right edge. Complete IRQ-interrupted call trees can span
verified slices of the same thread and core. Selected time excludes the
recorded off-core intervals, including a cutoff during an observed gap.
`stock_scheduler_slices` lists the running portions used for a cross-slice
result. A complete tree with sequential syscall leaves uses their exact PTM
trap and resume times. This includes a witnessed blocking wait and a syscall
that returns in the same scheduler slice. `stock_syscall_exclusion` shows one
stock interval inside the selection. `stock_syscall_exclusions` lists the
intervals for trees with multiple syscalls. `stock_syscall_pending_at_stop`
indicates whether a syscall remains pending at the cutoff. Each syscall
exclusion includes its scheduler gap, so the hierarchy subtracts the overlap
once. A resumed slice requires a witnessed in-range call or syscall item, or
proof that the syscall remains open through the cutoff.
A selected caller or blocking leaf can enter on one core and return on another
when the same thread and trace stream are witnessed on both sides and each core
change occurs while a verified syscall is open. `stock_scheduler_cores` lists
the core for each reported slice. Stock selected timing requires a witnessed
entry.
`StockRangeFinalizedCallCount` counts entries still active at the cutoff.
The native RZR supplies matching code and the stock PA clock inputs.
Invocation history and whole-capture XML or SQLite export retain their
recorded timing semantics.

For a stock right-edge cutoff inside a fiber or ULT function, use one matching
`--pft-calls` history together with `--pft-decoder`, `--stock-function-range`,
and the physical-thread visibility flags. This mode accepts a named Thumb
leaf or a named parent with direct named Thumb leaf children. The selected
events and cutoff must stay in one verified logical activation, with the
root's return after the cutoff. The carrier may stay visible when the
recorded context owns its entire selected span. A separately visible
physical thread contributes runtime when its scope is independently
shown to have no physical function event in the selection. This can
include a verified loop whose branches stay within one function.
The report lists these contributions in `stock_physical_runtime` and
identifies the logical context and native run in `stock_logical_scope`.
A verified open import on another physical thread can also contribute
its clipped subtotal in `stock_physical_records`. This requires a
recorded entry, syscall boundary and later return, with the cutoff
before the next measured flow in that scope. With the original loaded
import bytes archived, the projection can continue through a verified
non-link jump and a pending SVC. The projected SVC tick bounds physical
self time on the stock clock. The saved syscall bookmarks retain their
measured ticks.

Rank saved functions and inspect an address or symbol from the same data:

```bash
python3 razor/occam.py sample.db --rank-functions hits --limit 20
python3 razor/occam.py pft.xml --rank-functions small-hot
python3 razor/occam.py startup.rzr --drilldown trace_leaf --disassemble --elf startup.elf=0x81059000
python3 razor/occam.py module.o --drilldown function_name --disassemble
```

`small-hot` follows Occam's SQLite view ordering. For Function Sampling,
it sorts by function size and then descending hits. For PFT, it sorts
by function size, descending calls and descending exclusive time. PFT
rankings aggregate the recorded game's scheduled objects. The time
metrics report capture ticks. A native PFT RZR needs `--pft-calls` or
`--pft-decoder` for invocation rankings.

The drilldown uses saved function source rows when available and lists their
addresses grouped by file and line. A matching ELF supplies DWARF through
`addr2line` if the archive has no source rows. Disassembly uses the saved
ARM/Thumb maps and machine code or the explicitly supplied ELF, with the
Python `capstone` package. Supply the ELF's runtime text base for a relocated
capture. Sample counts are charged to saved hardware waypoints. They may
include samples from later instructions before the next waypoint.

PC sample rankings and drilldown use the same profiled process catalog
as the native XML and SQLite exports. When saved catalogs compete for
a PC, an executable region establishes its owning image. An unresolved
symbol leaves the raw sample address and count available.

Static drilldown also reads unlinked ARM ELF objects whose executable sections
have distinct addresses. It shows the section addresses and bytes as encoded,
including Thumb code and literal pools from the ELF mapping symbols. Link the
object to resolve relocations or to use the linked-image DWARF source lookup.
When analyzing a linked ELF or VELF without a capture, the drilldown uses its
link addresses.

## Definition provenance

`gpu_catalog.json` contains numeric selector data, SGX signal names/masks and
metric equations recovered with IDA from Razor 3.60.0.5 and firmware
3.650.011. It contains no Sony executable, firmware module or full vendor XML.
Input hashes and addresses are recorded in its `provenance` object.

The catalog includes 54 trace groups, four live groups, 1,639 signal
definitions and 587 metric equations. Five embedded equations have unmatched
closing parentheses. Only those unmatched delimiters were removed; their
original expressions and corrections are retained in the catalog.

The [GPU audit](parity/gpu-audio.md) records the comparison details and
reference implementation addresses.

`generate_groups.py` generates `recorder/gpu_groups.h` from this catalog. Run
it after changing selector definitions. The host tests check the generated
table, every trace configuration, packet framing, metric equations, native
correlation, loss boundaries and legacy input:

```sh
python3 -m unittest discover -s razor/tests -v
```

The [verification log](PARITY.md) records the
DevKit validation of all 54 trace groups, the comparisons with the SDK's
reader and metric evaluator, and the workload checks for native correlation.
