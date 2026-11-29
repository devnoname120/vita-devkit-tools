# Razor GPU and Sulpha SDK parity inventory

The inventory covers host operations and the target diagnostic APIs that feed
those operations. **Live** marks an operation exercised on the DevKit.
**Offline** marks an operation verified on captures, fixtures or original SDK
code on the host. **Partial** marks an implemented subset or an available
data path with missing SDK behavior. **Missing** marks a capability without
a repository operation. **Unverified** marks an available path whose exact
variant has no recorded verification. **Blocked** marks an acceptance check
that needs an unavailable native artifact or device setup. **SDK limit** records a native
constraint. **Excluded** covers Windows GUI, Visual Studio, compiled GXP
replacement and DevNet. A command executed in an instrumented SDK title is identified as stock
passthrough where applicable.

## Stock references and evidence

- **Razor** means the *Razor User’s Guide*, release 3.600, chapters 4–9 and
  Appendix A. Its Appendix C lists `PSP2Occam` global options and the
  `config`, `cpu-trace`, `export`, `help` and `load` commands. The
  documented trace and analysis commands in that appendix are CPU workflows.
  The GPU host surface here is the documented tool operations and target APIs. [Stock Razor guide](/Volumes/data/Documents/Codex/2026-11-18/razor-audit/razor-guide.txt)
- **Headers** means SDK 3.570 `razor_capture.h`, `razor_hud.h`, `gxm.h`,
  `sulpha.h` and `ngs/sulpha_ngs.h`. **ShaderPerf** means the SDK 3.55
  *psp2shaderperf User's Guide*, especially its documented command options and
  library interface. The native GPU analyzer comparisons use
  `PSP2Razor.dll` 3.60.0.5, the matching `RazorShaderPerf.dll`, 3.65
  DevKit firmware and the SDK `replay2500.self`.
- The installed `psp2shaderperf.exe` from SDK 3.570 carries the analysis
  options described in the guide and additional `-h/-help`,
  `-v/-version` and `-lang` options. IDA confirms usage at
  `0x0044B044` and the adjacent help descriptors. The current Linux
  model invokes the checked `RazorShaderPerf.dll` profile under Unicorn.
- **Sulpha** means the *Sulpha Tool User's Guide*, pp. 4–27. The reference PC
  executable tested with captured data identifies itself as **Sulpha 3.0.0.0**.
  The capture container comparison uses DataStore **1.0.3**. Public VitaSDK
  declarations provide a cross-check for the NGS patch endpoints, voice state
  flags, trace capacities and naming functions. [VitaSDK SceNgs user API](https://docs.vitasdk.org/group__SceNgsUser.html)
- Device tests, SDK comparator results and the remaining acceptance gates
  are in [the parity checklist](../PARITY.md). Commands below omit routine
  paths, sockets, process IDs and file names when listing operations.

## Inventory counts

| Area | Live | Offline | Partial | Missing | Blocked | SDK limit | Excluded | Unverified | Rows |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| GPU operations, including the four live group selections | 133 | 228 | 0 | 0 | 3 | 23 | 4 | 0 | 391 |
| Native full-trace group selections | 54 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 54 |
| Sulpha operations | 62 | 66 | 0 | 0 | 0 | 11 | 3 | 0 | 142 |
| Total | 249 | 294 | 0 | 0 | 3 | 34 | 7 | 0 | 587 |

Checked 7 declarations in `razor_capture.h`, the 13 GPU declarations in
`razor_hud.h`, 10 in `sulpha.h`, and 9 in `ngs/sulpha_ngs.h`.
The three CPU-only HUD declarations are tracked in the CPU inventory.
This file also checks 48 stock GXM reconstruction labels, all 14 stock
replay request IDs, and Sulpha's 11 request and 12 response enumerants.
Counts refer to rows, including individually listed method variants.

Firmware evidence is principally from the 3.65 DevKit. The clean 54-group
comparison uses one title, the low sample rate and the medium ring.
Positive checks guide the scope of each live or offline row. The stock
manual mentions a `.rzrx` extension in its heatmap workflow. Evidence
here covers native `.rzr` and `.sgx` files, with no distinct
`.rzrx` container sample. Sulpha coverage is bounded by the shipped
NGS agents and the DataStore 1.0.3 references. Third-party exporter
plugins and unrestricted SDK versions are outside that evidence.

## GPU capture, HUD and live metrics

| SDK operation and source | Coverage | Linux entry point and evidence |
|---|---|---|
| Load RazorCapture module before GXM initialization, Razor 50 | Live | `recorder/razor.cpp` and the native GXM fixture. The prepared title loads `SceRazorCapture`. |
| Load RazorHud module before GXM initialization, Razor 91 | Live | The native GXM/HUD fixture loads `SceRazorHud`. `target.py inspect` checks its live control block. |
| Unload RazorCapture module after GXM termination, Razor 50 | Live | `razor::terminate()` releases the module through the loader that acquired it. The native sysmodule fixture ends with result `0x805a1001` from `sceSysmoduleIsLoaded` after starting with `0`, then exits normally. |
| Unload RazorHud module after GXM termination, Razor 91, 156 | Live | The native-frame teardown fixture calls the HUD unload after GXM termination, checks its result, writes the final marker and exits successfully. |
| `sceGxmPadHeartbeat`, Razor 50, 91 and SDK `gxm/context.h` | Live | Prepared fixture and replay player use the native heartbeat. `razor::frame()` follows it in the recorder path. |
| `sceGxmDisplayQueueAddEntry` after the frame heartbeat, Razor 50, 91 | Live | The capture-ready GXM title and replay fixture submit their display queue entries after marking frame boundaries. |
| Build and launch the capture-ready SELF, Razor 50–53 | Live | VitaSDK fixture build and `psp2_input.py ... launch`. The project also uses stock SDK libgxm samples with the diagnostic feature enabled at build time. |
| Enable SDK sample GPU capture with `ENABLE_RAZOR_GPU_CAPTURE`, Razor 51–52 | Offline | ARM preprocessing verifies the RazorCapture load, unload and preset trigger independently of the HUD flag in all 18 audited SDK sample sources. [Build definitions](../README.md) |
| Enable SDK sample GPU HUD with `ENABLE_RAZOR_HUD`, Razor 92 | Offline | ARM preprocessing verifies the RazorHud load and unload independently of the snapshot flag in all 18 audited SDK sample sources. [Build definitions](../README.md) |
| `sceRazorGpuCaptureSetTrigger` for an absolute frame number, Razor 163 | Live | `capture-native-frame=N` arms the native absolute heartbeat index before GXM initialization. The production VitaSDK fixture uploads a 7,566,804-byte SGX with frame `4` on all ten scenes and exits zero. |
| `sceRazorGpuCaptureSetTriggerNextFrame`, Razor 164 | Live | `target.py ... capture scene.sgx` uses the native capture control block. The embedded recorder calls the next-frame API. Native SGX written and decoded on the deterministic fixture. |
| `sceRazorGpuCaptureIsInProgress`, Razor 165 | Live | `target.py capture-status` reads the active flag. The host query and the in-title getter agree before, during and after a managed SGX capture. |
| `sceRazorGpuCaptureEnableSalvage`, Razor 166 | Blocked | `salvage=PATH` registers before GXM. The DevKit started the native worker before the first frame, saved a separate normal frame-4 SGX, unloaded the module and exited zero. No native loss-path SGX artifact is available to verify recovery. |
| Register dynamic uniform or memory-export buffer ranges with `sceGxmAddRazorGpuCaptureBuffer`, Razor 58 | Offline | `razor::register_buffer()` calls the native API. Controlled 3.65 ARM execution verified the bit 16 gate on bound category-4 descriptors, GPU-to-CPU mapping, selection of the smallest containing end and the SGX type-0x11 extent. The decoder matches the native 16-byte fallback, 48/128/176-byte overlapping extents as registrations are removed, and a zero-byte extent at an exact registered end. The retained DevKit captures contain no qualifying descriptor. |
| `sceGxmRemoveRazorGpuCaptureBuffer`, SDK `gxm/memory.h` | Live | `razor::unregister_buffer()` calls the native API. The DevKit fixture succeeds on removal and captures both adjacent states. Native ARM execution separately verifies removal of the most recent matching base, restoration of older extents and the absent-entry result. |
| Attach the host to a selected debuggable GXM process, Razor 52–53, 97 | Live | `target.py --pid PID --socket SOCK inspect` identifies the loaded modules and validates their descriptors. `devkit/process_snapshot.py` supplies process discovery. |
| Trigger a prepared title from host rather than code, Razor 52–53 | Live | `target.py ... capture scene.sgx` writes to a bounded native module mailbox, then waits for the SGX terminator. The installed module and render heartbeat are prerequisites. |
| Set the snapshot destination, Razor 51–52, 163–164 | Live | Native `target.py --host0 DIR ... capture relative/path.sgx` supports ASCII paths inside the served root. `capture=PATH` passes a path from the application recorder. |
| Select a non-host0 snapshot device, Razor 163–164 | Live | `target.py capture app0:/frame.sgx` passes the destination to the native writer. The host-launched fixture saved complete SGXs through both `app0:` spellings. Native title permissions apply. Opening its separate `ux0:/data` path failed with capture error flag `0x40`. |
| Check process/module support and capture readiness, Razor 98 | Live | `target.py inspect` reports HUD and capture descriptors independently. The fixture exercises both. |
| Generate `hud_settings.ini` before launch, Razor 98–100 | Live | `target.py configure OUT.pmon --frame N --group G --rate R --size S` stages the native startup file. Three DevKit launches read it and save automatic PMONs. |
| Discover startup INI at `host0:`, Razor 92, 98 | Live | The fixture loads the native INI from the host root at startup. Both the title's SDK getter and `target.py hud-info` report HUD mode 4 before an independent trace command. |
| Discover INI fallback at `app0:`, Razor 92, 98 | Offline | The native ARM HUD loader resolves the first present file in `host0:`, `app0:`, `sd0:`, `ux0:data/` order. The simulated filesystem exercises all four choices and the actual parser applies the staged display-frame value. |
| Apply default settings without an INI, Razor 92 | Offline | The native ARM defaults and configuration routine produce HUD mode 4 with a one-frame display interval after the search finds no file. |
| `ENABLE=0/1` for the native HUD family, Razor 93 | Offline | `target.py configure-hud --enable` generates the startup setting. The stock native parser clears the global enable bit for `0` and forces mode `none` when the file is read. |
| `HUD=0/1` for the live overlay, Razor 93 | Offline | `configure-hud --hud` writes the switch for the stock renderer. The native 3.65 parser accepts both values and sets or clears the overlay mode flags. |
| `GPU_HUD=0/1` to control the GPU overlay, Razor 93 | Offline | `configure-hud --gpu-hud` sets the native GPU overlay flag independently. The stock parser verifies it alongside the disabled CPU flag. |
| `CPU_HUD=0/1` alongside GPU HUD, Razor 93 | Offline | `configure-hud --cpu-hud` writes the separate CPU overlay flag. The stock parser verifies independently disabled CPU display with the GPU overlay enabled. |
| `HUD_CORES=1/4` for vertex and fragment lanes, Razor 93 | Offline | `configure-hud --cores` sets the lane count. The stock native parser accepts the requested four lanes during the startup-settings test. |
| `HUD_FIRMWARE=0/1/4`, Razor 93 | Offline | `configure-hud --firmware` sets the native firmware lane count. Setting zero disables the lanes in the stock native configuration state. |
| `HUD_DISPLAY_FRAMES`, Razor 93–94 | Offline | `configure-hud --frames` sets the startup duration. The stock parser records seven frames, and `target.py hud-frames` also sets it on an active audited HUD. |
| `HUD_SCENE_COLOR_MODE=0/1`, Razor 93–94 | Offline | `configure-hud --scene-colors` selects phase or scene coloring. The stock parser records mode `1`, and the native HUD renders it. |
| `TTY=0/1` for a native text performance report, Razor 93, 96 | Live | `target.py configure-report --format txt` enables the stock text renderer. `hud_report.py` reads the file report. |
| `CSVTTY=0/1` for a native CSV performance report, Razor 93, 96 | Live | `configure-report --format csv` enables native CSV. Match its 211 complete rows across all three report formats. |
| `XMLTTY=0/1` for a native XML performance report, Razor 93, 96 | Live | `configure-report --format xml` selects the native XML. The reader retains complete Kick records from the buffered document. |
| `FILE=0/1` to choose the INI report sink, Razor 93 | Live | `configure-report` directs reports to the console or files on host0. Both paths are verified on the DevKit. |
| `FILENAME` for the native performance-report prefix, Razor 93 | Live | `configure-report results/jobs` combines a relative prefix with the SDK's host0 writer. Verify native TXT, CSV and XML filenames. |
| Job Timeline widget, Razor 94 | Live | `target.py hud-gpu-jobs` reads the native widget's completed input buffers and lane settings. Five DevKit snapshots include 962 TA, 960 3D and 6,485 firmware job records, with advancing timestamps. The native HUD can render the overlay. |
| Ring buffer widget for VDM, vertex, fragment and fragment USSE rings, Razor 94–95 | Live | `target.py hud-buffer-history` reads chronological peaks from the native widget. The DevKit exposes four series and matching widget-context capacities. Wrap order is checked with a controlled fixture. The widget has no per-sample GXM context identity. |
| Parameter buffer peak/partial-render widget, Razor 94–95, 158 | Offline | `hud-buffer-history` reads native peak history. `hud-gpu-jobs` exposes the peak and both flag bytes from the widget input. Controlled 3.65 ARM execution verified flag accumulation, emission at offsets 0x14 and 0x15, RZLV decoding and the stock widget's peak read at 0x10. Its dark-red partial-render phase color comes from the separate fragment job flag set by PA bookmark 0x12. The retained DevKit HUD records have both parameter flags clear and the retained PMONs have no fragment partial-render bookmark. |
| Frame rate history widget, Razor 95 | Live | `target.py hud-frametime-history` reads the widget's native vertex, fragment and frame durations in milliseconds. Verify all three histories on the DevKit. |
| `sceRazorHudReloadSettings` and switch performance mode during a title, Razor 94, 197 | Live | `recorder/native_trace.h` exposes the title API for VitaSDK. The title rewrote the native INI and verified HUD → live → trace → HUD while continuing to render. |
| `sceRazorHudSetDisplayEnabled`, Razor 195 | Live | `target.py hud-display` verifies the native setter's layout before changing its display flag. On the DevKit, the app's native off setting is read and the host changes it to on. |
| `sceRazorHudSetDisplayFrameCount`, Razor 196 | Live | `target.py hud-frames` changes the native display duration. Verify 17 frames set by the fixture and 19 after the host update and trace restoration. |
| `sceRazorGpuPerfGetMode`, Headers | Live | `target.py hud-info` follows the relocated pointer used by the verified native getter. Compare HUD mode 4 and trace mode 2 against the fixture's SDK calls, then verify restoration to HUD mode. |
| `LIVE=0/1` for native background live metrics, Razor 155 | Offline | `target.py configure-live` writes `LIVE=1`; `configure-hud` writes `LIVE=0`. The stock parser selects native live mode `3` for the generated live settings. |
| `LIVE_METRICS_GROUP`, Razor 155 | Offline | `target.py configure-live --group 0..3` uses the native live selector separately from full trace groups. The stock parser records the requested group `3`. |
| `sceRazorGpuLiveSetMetricsGroup`, Razor 185 | Live | `recorder/native_live.c` selects the requested SDK group after the previous collection stops. Native batch metadata verifies all four groups. |
| `sceRazorGpuLiveStart`, Razor 186 | Live | `razor_native_live_start` starts the Sony collector in a title with `LIVE=1` and installs the first buffer. |
| `sceRazorGpuLiveStop`, Razor 187 | Live | `razor_native_live_stop` drains remaining entries and writes the native stop result. Five windows in one title stop successfully. |
| `sceRazorGpuLiveSetBuffer`, including alternating caller buffers and result count/size/overflow/start/end, Razor 159, 188 | Live | `razor_native_live_sample` swaps the title's aligned buffers and streams the native records to host0. Verify bounds, byte capacity and sequence. An 80-byte buffer produces tracked overflow. |
| Stop, change live group and restart, Razor 158 | Live | The native recorder completes five windows in one title, reconfiguring four distinct groups between stops. |
| DrawCount field in native live job entry, Headers | SDK limit | The header marks it unimplemented by the SDK live metrics entry producer. Sampled full-trace draw correlation is a separate mechanism. |
| Frame/scene/PID on native firmware job records, Razor 179 and Headers | SDK limit | The SDK leaves these identifiers undefined on firmware jobs. `rzlv.py entries()` follows that restriction. |
| Use PMON and CPU clocks interchangeably without anchors, Razor 159 | SDK limit | Native live timestamps use the PA clock domain. The recorder can supply CLCK anchors for a separate, coverage-bounded CPUX comparison. |

### Four live counter configurations

The DevKit fixture runs all four groups through the stock live-buffer API.
`rzlv.py entries()` decodes these native job, frame and parameter-buffer
records. The raw PA recorder also supplies the groups through `group=N`.

| SDK group and observed measurements, Razor 157–159 | Coverage | Linux behavior |
|---|---|---|
| 0 · parameter buffer usage: peak time, bytes, partial render, stalled vertex flag | Live | Decode nine native parameter-buffer records. The workload does not exhaust the parameter buffer. |
| 1 · Overview 1: vertex/fragment/firmware jobs, USSE activity, dependent and nondependent texture read activity | Live | Decode the native entries, including positive vertex and fragment USSE and nondependent texture activity. |
| 2 · Overview 2: VDM/MTE primitive and vertex counts, pre-HSR pixels, output pixels and samples | Live | Positive native readings for all seven fields in the fixture. |
| 3 · Overview 3: TA parameter writes and ISP parameter fetch reads | Live | Positive native readings for both transfer byte counts. |

## Full GPU trace acquisition and group selection

| SDK operation and source | Coverage | Linux entry point and evidence |
|---|---|---|
| Start native capture from host, Razor 97 | Live | `target.py ... start OUT.pmon --group G --rate R --size S`. Native module writes the ring after stopping. Replay profiling exercised start and stop. |
| Stop native capture and write current ring, Razor 97–98 | Live | `target.py ... stop OUT.pmon --wait SECONDS` waits for a complete PMON when supplied its configured file. |
| Cancel GPU trace, Razor 98 | Live | `target.py cancel` is acknowledged by the native HUD. No file appears for the cancelled run. The DevKit starts and completes a fresh trace afterwards. |
| Restore previous HUD/TTY/live performance state after stop, Razor 98 | Live | Separate DevKit trials verify restored HUD settings, resumed TTY reports and a return from trace to native live mode. The live-mode trial saves a readable group-36 PMON. |
| Restore previous performance state after cancel, Razor 98 | Live | The host and title's native getter agree on restoration to HUD, TTY or live mode in separate DevKit trials. CSV output resumes in the TTY trial. The cancel tests leave the output absent. |
| Enforce mutual exclusion of overlay, TTY, trace and live, Razor 93, 98, 155 | SDK limit | The native INI parser selects a single performance mode. Repo trace mode uses its own native INI. |
| `TRACE=1` to enable native trace collection, Razor 98–100 | Live | `target.py.settings()` emits this value in the configuration replayed by the SDK HUD. The matched M00–M53 acquisitions use it. |
| `TRACE=0` to disable native trace collection, Razor 98 | Offline | `configure-hud`, `configure-live` and `configure-report` set `TRACE=0`. The stock parser verifies mode selection for generated HUD and live settings. `target.py stop` remains the runtime dump/stop command. |
| `TRACE_METRICS_GROUP=0..53`, Razor 99–100 | Live | The managed start path and SDK selector tables agree for the 54 separately enumerated groups. |
| `TRACE_STOP` to trigger on a chosen frame, Razor 98, 106 | Live | `target.py configure --frame 34` saves three PMONs from native startup without a host stop request. |
| `sceRazorGpuTraceTrigger` to dump at end of frame, Razor 106, 192 | Live | `target.py stop` requests a host-triggered dump. With startup tracing configured, the title calls the SDK trigger and saves separate numbered files. Same-frame duplicate calls save one file. |
| `sceRazorGpuTraceSetMetricsGroup` at runtime, Razor 191 | Live | `recorder/native_trace.h` exposes the title API. The fixture switched one continuous native session from group 0 to 36 and then 37. Both saves carry their selected group and valid footers. |
| `sceRazorGpuTraceRingBufferSize`, Razor 193 | Live | `target.py trace-ring-size` reads the current capacity through the verified 3.65 HUD layout. The title's SDK getter and post-stop PMON capacity match the live results. |
| `sceRazorGpuTraceRingBufferUsed`, Razor 194 | Live | `recorder/native_trace.h` exposes the in-title getter. In the fixture the native getter reported 8,388,608 used bytes at three points during recording, equal to the configured capacity. |
| `TRACE_FILENAME`, Razor 98 | Live | `target.py configure` and `start` supply the native INI path. Native fixtures preserve the requested names. |
| `sceRazorGpuTraceSetFilename`, Headers | Live | `recorder/native_trace.h` exposes the in-title setter. The fixture changed the active destination and counter width between saves, producing `runtime-first00.pmon` and `runtime-next001.pmon`. |
| `TRACE_FILENAME_COUNT_LEN` and rollover numbering for successive triggers, Razor 98 | Live | `target.py configure --filename-count 3` uses the native zero-padded counter. Three saves on one launch use suffixes 000, 001 and 002. |
| Choose PMON output device, Razor 98 | Live | `target.py configure` and `start` accept explicit Vita device paths. A host-launched title saved a complete M36 PMON under `app0:`. The native writer requires title write access to the selected device. |
| Continue a ring across paused CPU threads, Razor 106 | SDK limit | The stock PA ring can overwrite title work with idle time while the application is stopped. Resume and render before interpreting a newly dumped ring. |
| Low sampling rate, nominal 100 kS/s, Razor 99 | Live | `target.py ... --rate low`. The all-groups run records 3,330 PA ticks at the native 333 MHz timebase. |
| Medium sampling rate, nominal 300 kS/s, Razor 99 | Live | The M36 automatic save with `--rate medium` reports sampled and counted periods of 999 ticks. |
| High sampling rate, nominal 1 MS/s, Razor 99 | Live | The M36 automatic save with `--rate high` reports sampled and counted periods of 333 ticks. |
| Low trace ring size, 8 MiB, Razor 99 | Live | Both the native capacity query and timed PMON verify `--size low` as 8,388,608 bytes. |
| Medium trace ring size, 32 MiB, Razor 99 | Live | `target.py ... --size medium`. All 54 native captures were checked with 33,554,432-byte rings. |
| High trace ring size, 96 MiB, Razor 99 | Live | `target.py ... --size high` emits the SDK value. The saved M36 and both M53 captures report 100,663,296 bytes. The embedded recorder has a separate 64 MiB limit. |
| Collect retained windows across wrap, Razor 98–99 | Live | `pmon.py read_pmon()` uses the target-writer rotation. Forty-seven of the first 54 captures wrapped and their retained packets were checked. The later run uses clean captures. |
| GPU normal/high mode clock and native timebase, Razor 111 and PMON | Offline | `pmon.py read_pmon()` reads QMON plus the PMON v3 GPU-info override and corrects 166 MHz encodings to 166.5 MHz. `gpu_trace.py` uses the recorded frequency for cycle-window computations. |
| Choose a distinct GPU power/performance configuration in the title, Razor 111 | Live | Native titles can call `scePowerSetConfigurationMode`; the replay session exposes it via `set-power-mode`. DevKit PMONs show 222 MHz with the project player's startup clock requests and 111 MHz after the SDK mode-A request. |
| Read separate counted and sampled periods and selectors for each SGX core, PMON | Offline | `pmon.py read_pmon()` covers independent periods and asymmetric profiles in format fixtures. Native exhaustive comparison uses the per-core symmetric group catalog. |
| Read custom PMON selector windows outside the catalog, PMON | Offline | `pmon.py identify_group()` labels unrecognized profiles custom. `MetricDecoder` evaluates signals from actual selector windows. There is no managed arbitrary hardware-selector writer. |

### All 54 native full-trace groups

Every row is **Live** for selection, native PMON acquisition and decoding
using the same `settings()` and `Debugger.trigger()` path as
`target.py start --group ID` and `stop`, then `rzlv.py --counter-csv`. The
clean workload recorded 47,885 counted records, 47,885 sampled records and
1,738 bookmarks. Original SDK and Linux agree on 22,384,380 decoded series
values. Independent selector checks cover 15,560,160 values, including 46,368
cross-column values for 13 distinct sampled signals. Group names and
counter bindings come from the checked [native catalog](../gpu_catalog.json).
The catalog holds 1,639 signal definitions and 587 metric equations.
The correlation column is the SDK's intended draw/tile visibility for
that group, subject to activity and sample timing. Normal job activity
is separate. [All-groups device and SDK comparison](/Volumes/data/Documents/Codex/2026-11-18/razor-audit/sdk-parity-evidence.VyfuVH/gpu/all-groups-complete.GdEGdv/verification.json)

| ID | SDK group | Coverage | Draw/tile capability in Razor 99–100 |
|---:|---|---|---|
| 0 | Overview | Live | — |
| 1 | Parameter Buffer Usage | Live | — |
| 2 | Parameter Buffer Usage | Live | — |
| 3 | Overview | Live | — |
| 4 | PDS Overview, PDS Services USSE [0..1] | Live | — |
| 5 | PDS Overview, PDS Services USSE [2..3] | Live | — |
| 6 | DCU Pipe 0, USSE [0..1] | Live | — |
| 7 | DCU Pipe 1, USSE [2..3] | Live | — |
| 8 | USSE Stalls | Live | — |
| 9 | USSE Tasks Pipe 1 | Live | — |
| 10 | TCU Pipe 0 | Live | — |
| 11 | TCU Pipe 1 | Live | — |
| 12 | USSE Instructions | Live | — |
| 13 | USSE Source Fetch Bank Clashes | Live | — |
| 14 | USSE Source Fetch Bank Clashes (Data Master) | Live | — |
| 15 | ISP / TSP | Live | — |
| 16 | TA | Live | — |
| 17 | PBE | Live | — |
| 18 | TCU / ISP | Live | — |
| 19 | USSE Tasks Pipe 0 | Live | — |
| 20 | PBE Tile XY, DCU L2 | Live | Tile |
| 21 | USSE [0..1] Task Manager, Slot Manager | Live | — |
| 22 | USSE [2..3] Task Manager, Slot Manager | Live | — |
| 23 | PDS Stalls | Live | — |
| 24 | TSP / TAG Pipe 0 | Live | — |
| 25 | TSP / TAG Pipe 1 | Live | — |
| 26 | USSE [0..1] Tile XY | Live | Tile |
| 27 | USSE [2..3] Tile XY | Live | Tile |
| 28 | TAG Tile XY, TAG Draw | Live | Draw, Tile |
| 29 | BIF Memory Read, Write | Live | — |
| 30 | BIF Requesters | Live | — |
| 31 | PDS Primary Attributes Allocation | Live | — |
| 32 | PDS Primary Attributes Allocation | Live | — |
| 33 | PDS Secondary Attributes Allocation | Live | — |
| 34 | PDS Secondary Attributes Allocation | Live | — |
| 35 | USSE Transfers | Live | — |
| 36 | MTE Draw | Live | Draw |
| 37 | PDS Vertex Processing Draw (USSE [0..1]) | Live | Draw |
| 38 | PDS Vertex Processing Draw (USSE [2..3]) | Live | Draw |
| 39 | ISP Tile XY (Back), ISP Draw (Back) | Live | Draw, Tile |
| 40 | ISP Tile XY (Front) | Live | Tile |
| 41 | PDS Tile XY, Fragment Processing PDS Draw | Live | Draw, Tile |
| 42 | TSP FPU Tile XY, Fragment Processing TPF Draw | Live | Draw, Tile |
| 43 | Vertex Job, Global Pipeline Analysis | Live | Draw |
| 44 | Vertex Job, Tiling Pipeline Analysis | Live | — |
| 45 | Fragment Job, Global Pipeline Analysis | Live | Draw |
| 46 | Fragment Job, ISP Pipeline Analysis | Live | Draw |
| 47 | Fragment Job, USSE Parallelism Analysis | Live | Draw |
| 48 | Fragment Job, Texture Cache Pipeline Detail | Live | — |
| 49 | Fragment Job, USSE Task Queue, Thread Slots, ALU Slowdown Analysis | Live | Draw |
| 50 | USSE 4 Pipes, Task Queue Analysis | Live | Draw |
| 51 | USSE 4 Pipes, PA / Temp Register Allocation Failures | Live | Draw |
| 52 | Fragment Job, USSE 4 Pipes, Unified Store Usage | Live | Draw |
| 53 | Heatmap, PDS Tile Time and USSE Efficiency | Live | Draw, Tile, Heatmap |

## GPU trace files, correlation and reports

| SDK operation and source | Coverage | Linux entry point and evidence |
|---|---|---|
| Open native PMON v2 with the QMON clock record | Offline | `rzlv.py INPUT.pmon` calls `pmon.py read_pmon()`. Version `0x10002` fixture exercises fixed clocks and rotated ring extent. |
| Open native PMON v3 with GPU IFF footer | Live | `rzlv.py INPUT.pmon` decodes `0x10003`, the version of the native M00–M53 comparisons. IDA `PSP2Razor.dll:0x101CDDF0` handles footer tags `0x1C2B00–08`. |
| Read PMON SoC revision, tag `0x1C2B02` | Offline | `pmon.py read_footer()` names the captured revision from the v3 chunk. |
| Read native GPU clock and PA/ARM/bus rates, tag `0x1C2B03` | Offline | `read_footer()` extracts each clock and wireless-state field. `gpu_trace.py` computes native durations from the measured timebase. |
| Read PMON libgxm driver version, tag `0x1C2B04` | Offline | `read_footer()` emits build, major, minor and revision. Per-process build type is a separate gap. |
| Read native capture date/time, tag `0x1C2B05` | Offline | `read_footer()` retains the six serialized date/time fields. |
| Read native PMON core-count descriptor, tag `0x1C2B06` | Offline | `read_footer()` emits the recorded header word and export operates on the four SGX lanes. |
| Decode PMON target info, tag `0x1C2B07` | Offline | `pmon.target_info` names the capture-owner PID, process name, app build SDK, libgxm build and both parameter-buffer sizes. Match 366 original SDK reader fields across 61 saved captures. |
| Read additional PMON counter IDs/names, tag `0x1C2B08` | Offline | `read_footer()` exposes eight recorded ID/name entries with strict extent checking. |
| Open sampled-only PMON, native `mode=1` | Live | Acquire an isolated mode-1 stream from the DevKit's native PAMP service. A host-authored PMON wrapper selects 16,650 ticks and Linux matches all 2,428 native Razor sample records and zero counted records. |
| Open counted-only PMON, native `mode=2` | Live | Acquire an isolated mode-2 stream from the DevKit's native PAMP service. A host-authored PMON wrapper selects 33,300 ticks and Linux matches all 1,210 native Razor counted records and zero sampled records. |
| Open mixed counted/sampled PMON, native `mode=3` | Live | The recorded mode of the clean 54-group PMON suite. The per-core clocks, counted packets and sampled coordinates were checked in this configuration. |
| Read older repository RZLV HUD entry layouts and PA records | Offline | `rzlv.py INPUT.rzlv` reads legacy `BATS`/`DATA`/ `PACF` and newer native PA records. RZLV is the repository's app-recorder format. |
| Open a GPU trace saved as standalone native RZR, Razor 110 | Offline | `rzlv.py TRACE.rzr` decodes the standalone GPU dataset. Its summary matches the original M36 PMON. The SDK's native reader extracts the full 17,927,244-byte PMON. |
| Save a PMON analysis as native GPU RZR, Razor 101–110 | Offline | `gpu_rzr.py TRACE.pmon TRACE.rzr` writes the SDK's standalone trace section and retains the original PMON bytes. |
| Parse counted signals, sampled values and native bookmarks, Razor 118–119, 126 | Live | `pa.py` and `rzlv.py --counter-csv/--json` match the stock PA parser under all 54 selectors. |
| Calculate high-level GPU metrics and recorded validity predicates, Razor 119, 141–145 | Live | `metrics.py MetricDecoder` uses the stock mask/shift and expression catalog. The complete valid series test matches every available SDK value in its workload. |
| Decode sampled fields that span native columns | Offline | `MetricDecoder` reconstructs split fields and the independent sample-bit comparison confirms 13 affected definitions. Stock 3.60.0.5 drops these operands in its series builder at `0x101CBA90`. |
| Identify aborted, wrapped, partial and lossy traces, native PMON/PA | Live | `rzlv.py` reports collection/completeness state, wrap, epochs and reasons. Both wrapped and unwrapped native evaluations were checked. |
| Plot vertex, fragment and firmware jobs, Razor 117–118 | Live | `rzlv.py --trace FILE` exports counted native job intervals and separate per-core lanes from the fixture PMON. |
| Merge cores in event overview, Razor 118 | Offline | `--timeline-event-mode overview` combines job activity across cores. Verify 15,948 cells in six saved capture groups and preserve every draw, tile and metric row. |
| Inspect one core or four, Razor 117, 134 | Offline | `--trace` exposes individual core lanes and `--counter-csv` records core on every value. Choose lanes in Perfetto or filter the exported rows. |
| Show per-sample activity and counter budgets, Razor 118–119 | Live | `rzlv.py --counter-csv/--trace` preserves acquisition ticks and counted/sampled flags. Exact SDK histogram bar rendering at each zoom level is excluded UI. |
| Show downsampled average and maximum metric envelopes, Razor 119 | Offline | `--metric-envelope ORDINAL:CORE --metric-bins N` emits the SDK histogram's integer averages and maxima with column bounds. The native drawing routine matches all 842 visible bars across 35 synthetic and saved-capture cases. |
| Filter counter metrics by name, core, vertex phase, fragment phase and Include Unverified, Razor 120 | Offline | The metric report supports caption/identifier search, core selection, phase visibility and the catalog's 73 Verified flags. Match 75,136 decisions against the original visibility procedure, including dual-phase metrics. |
| Sort all metrics by default order or by name, Razor 120 | Offline | `--metric-sort sdk-default` uses the shipped selector-specific order templates and visible graph flags. Match 1,524 graph positions across 14 saved groups to SDK RCDATA 1400 and 1401. `--metric-sort name` orders by caption and core. |
| Sort metrics by similarity over a selected interval, Razor 120 | Offline | `--metric-sort sdk-similarity` retains the SDK's cached full-trace score while range statistics use the selected interval. Match 188 full scores in both views. The separate `similarity` mode ranks the selected interval itself. |
| Correlate selected metric with all metrics and clear coefficient selection, Razor 120 | Offline | `--metric-reference` selects a series, optionally within `--metric-range`. Match all 188 coefficients on aligned capture positions to the SDK. Omit the reference to clear coefficient selection for the next report. |
| Export GPU trace CSV for a selected time range, Razor 120–121 | Offline | `--timeline-csv --metric-range` exports counted/sampled axes, jobs, draw and tile cells. `--timeline-event-core` and `--timeline-metric-layout sdk-default` reproduce stock visibility and metric order. `--timeline-event-stats` matches 84 native event-lane summaries. `--metric-analysis` supplies the metric sidebar's numeric statistics. Localized Windows layout is outside scope. |
| Export complete metric, event and job datasets, Razor 120–121 | Offline | `--counter-csv` for signals/metrics, `--event-csv` for draw/tile intervals and `--csv` for job intervals. Full-layout JSON and Perfetto exports additionally preserve loss and native bookmarks. |
| Query selected-range utilization, minimum, maximum and sum per series, Razor 121 | Offline | `--metric-analysis --metric-range` reports minimum, maximum, unsigned sum, average and utilization. Match the native interval report in 424 saved and 16 synthetic series-window cases, including count and percentage scales and all-zero values. |
| Read trace summary file, metric group, ring size/rate, timestamp and captured-by values, Razor 110 | Offline | `capture_overview` gives the file, group, raw size/rate and native preset captions. Stock functions match 76 saved traces and 84 synthetic combinations. Host/user come from the native RZR header when available. PMON preserves the target timestamp. |
| SDK SELF column in trace summary, Razor 110 | SDK limit | The guide says the SELF field is empty in that release. A path from an independent launch log is separate evidence. |
| Show trace system software version and target metadata, Razor 112 | Offline | `capture_overview.system_software` uses the QMON word and the DevKit tab's exact caption format from 0x101EF6F0. PMON GPU-info, driver, SoC and capture-owner data remain in the JSON metadata. |
| Identify processes in native trace, Razor 110–111, 127 | Live | Native PID bookmarks decoded in all 54 groups. `--pid` selects correlated jobs and draw/tile rows. Counter values retain system scope. |
| List process names and primary process SDK version, libgxm build, allocated parameter buffer, and GPU clock mode, Razor 111 | Offline | `capture_overview.processes` joins observed GPU PIDs with native footer chunk 8 and uses chunk 7 for the owner fields. Compare 222 names to the native reader. Stock 0x101F5860 uses the QMON GPU clock for Normal or High. |
| Identify other processes' work by PID, Razor 127 | Live | `correlation.py` separates process metadata and `--pid` filters jobs without relabeling missing PIDs. The fixture PID matches LOADP. |
| Distinguish full job durations from native partial renders, Razor 127–128 | Live | `correlation.py` associates SPM/partial-render bookmarks and scene flags. Job and event exports retain the partial metadata when present. |
| Correlate GPU frames by native fragment boundaries, Razor 122–123 | Live | Native frame sequence and per-PID tags go to JSON and Perfetto. Verified fixture metadata across all groups, including 11 groups missing busy counters. |
| Fall back to GXM CPU-heartbeat frame intervals on older trace format, Razor 123 | Offline | `--frame-overview` brackets SDK-pre-1.500 PMON at exact `sceGxmPadHeartbeat` ticks within each PA epoch. The legacy PMON fixture verifies two intervals and a GPU job clipped across their boundary. |
| Give a frame count and absolute frame numbers, Razor 111 | Offline | Stock scene and frame builders match all 16 reported frame numbers and fragment brackets on three saved captures' decoded kicks, including the final-kick fallback with next-frame scene eligibility masked. Both omit the initial partial frame. The report preserves observed frame IDs and skips gaps in the sequence. |
| Rank longest/shortest by frame utilization and show frame mean, Razor 111–112 | Offline | `--frame-overview` ranks complete native brackets by the arithmetic mean of vertex and fragment utilization and reports frame means. The SDK overview routine matched all 16 accepted brackets from three native captures. |
| Show per-frame idle, active, vertex and fragment processing times, Razor 111–114 | Offline | Clips both phases to the fragment bracket, includes same-PID vertex work submitted ahead of the frame, and averages work over four cores. The stock phase queries match all accepted frames. |
| Show per-frame vertex/fragment overlap and other-process activity, Razor 113–114 | Offline | `--frame-overview` reports TA/3D overlap and separate vertex and fragment averages for other known PIDs. The stock activity query matches the accepted brackets, and a mixed-PID fixture verifies nonzero foreign activity. |
| Associate vertex and fragment jobs to scenes and group their kicks, Razor 123–124 | Live | `correlation.py` establishes native PID/frame/scene/stage identity, scene flags and MT counts. M36 live fixture matched 13 frames, scene zero and draw through 38. |
| Report scene draw count, vertex job count, fragment job count and phase durations for a selected scene, Razor 129 | Offline | `--scene-overview` reports grouped native kicks, phase durations and the captured master draw count. All 48 phase sums match the SDK duration routines across three native traces. The NBA master counts match all 237 draws in the original SGX. |
| Show vertex early flush cause and GXM memory/ring overflows, Razor 129 | Offline | `--scene-overview` decodes the explicit mid-scene flush and four ring-overflow reasons by kick. Branch masks and reason order match the stock tooltip in IDA. |
| Show fragment early flush cause, macrotile sync, macrotile ordinal, depth-only and dependency, Razor 129–130 | Offline | `--scene-overview` decodes all fields from the native kick flags and MT bookmarks. IDA confirms bit meanings and suppression for partial renders. Unknown macrotile indices stay unavailable. |
| Correlate draw number and tile coordinates at the selected GPU stage, Razor 124–126 | Live | `--event-csv` supplies sampled draw/tile intervals, stage, core, verified parent identity and unknown spans. Native M36 expected draw and M53 tile comparisons exist. |
| Select global-to-frame versus local-to-scene draw numbering, Razor 126–127 | Offline | `--draw-numbering frame` gives frame-wide indices for a compatible embedded replay or explicitly paired SGX and PMON frame. It matches 145 embedded rows and 72 separately paired rows with complete master counts. |
| Handle sampled-out very short draws and tiles, Razor 126 | SDK limit | Unobserved or rejected GPU work cannot be recovered from a sample trace. Linux keeps unknown/truncated records explicit and exposes the selected sample period. |
| Synchronize libgxm scene creation, notification waits and synchronization APIs with GPU activity, Razor 128 | Live | `--cpu-events` and `--trace` pair native A8 markers on the PA clock. The DevKit fixture verifies 14 waits, seven mid-scene flushes, and both GPU phases for 12 CPU scene spans. The initial incomplete GPU frame lacks scene ordinals. |
| Synchronize VSYNC start, display flips and display queue behavior, Razor 128 | Live | `--cpu-events` and `--trace` expose native B3 VSYNC events, framebuffer submissions and Vblank waits with A8 queue calls. The live fixture verifies six scheduled submissions with their next observed VSYNC and six complete callback wait spans. |
| Link separate trace views, Razor 130–131 | Excluded | The documented operation links scrolling, scaling and selected regions between Visual Studio panes. Explicit native trace-frame association and perf data export are audited separately. |
| Rank draws by hardware-block time across a frame, per scene or submission order, Razor 114–116 | Offline | `--draw-overview --sdk-kicks` supports native frame, scene and submission ordering. Two retained M53 frames match 158 draws in each stock sort, four scene means, 1,438 native window attachments and every frame-wide ordinal. The retained M36 trace matches twelve scenes with six split vertex scenes. Controlled records verify SPM, macrotile inheritance and fragment ring continuation. |
| Show per-draw approximate USSE processing and overlapped phase activity in M37/M38 or M41, Razor 115–116 | Offline | `--sdk-draw-windows` reconstructs 1,070 stock event windows and 2,140 inclusive USSE averages in four native captures, including NBA M37. `--draw-metrics` retains cycle-weighted averages and phase overlap on correlated hardware intervals. |
| Aggregate timing and overlap by bound shader and rank by cost/index, Razor 116–117 | Offline | `--shader-identity native` matches 172 native program IDs, 2,092 draw-stage bindings and all 13,315 memory views across 26 complete retained SGXs. The stock resource interner distinguishes equal code bytes after a memory-version change or changed DOUTT operand in controlled records. `--shader-timing sdk-windows --sdk-kicks` matches ten timed M53 shader rows and 158 uses. Controlled windows cover nonzero overlap. The native mode requires the complete SGX memory feed. |
| Show replacement-program binding, model cost and draw usage in a trace, Razor 110, 117 | Excluded | Compiled GXP replacement workflow. The stock replacement model records active fragment and vertex original/selected program pairs in RZR tags `0x81401009` and `0x8140100a`. Linux reports those tags read-only. Existing `rep.py --replace-usse` updates compatible raw instruction bytes. |
| Manually associate captures and neighboring GPU traces, Razor 126 | Offline | `rzlv.py --snapshot SGX --snapshot-frame EPOCH:PID:FRAME` validates all native master draw counts and labels the selected frame with the SGX digest. An extracted PMON and SGX pair matched the embedded archive's 72 draw rows and five shader totals. An unrelated SGX was rejected. |
| Attach native replay PMON to a GPU RZR, Razor 59, 101–103 | Offline | `gpu_rzr.py SNAPSHOT.rzr OUT.rzr --replay-trace PROFILE.pmon` appends a trace. The real M53 PMON became slot 1 and both Linux and the native SDK reader recover it byte for byte. |
| List embedded replay slots in a GPU RZR, Razor 59, 101–103 | Offline | `rzr.py CAPTURE.rzr` emits numbered trace records and payload sizes from `Document.gpu_traces()`. |
| Author capture-side replay selection metadata for a new slot, Razor 103–106 | Offline | `gpu_rzr.py` assigns the SDK replay ID and looks up the group using PMON core 0 selectors. Stock machine-code comparisons match all 54 groups, the legacy group 45 alias, unknown selectors and four ID allocations. Stock readback matches metadata and PMON hashes after appending and removing slots. |
| Preserve retained slot metadata when editing a capture | Offline | `edit_archive()` copies each retained chapter tree and referenced payload as-is. The targeted repack test includes opaque shader information and compacts the slot indices. |
| Store at most 16 native replay trace chapters per capture | SDK limit | `rzr.py` uses the bounded SDK tag range `0x81305001..0x81305010`. `gpu_rzr.py` rejects larger lists. |
| Analyze an embedded replay PMON directly from GPU RZR, Razor 59, 101–103 | Offline | `rzlv.py CAPTURE.rzr --gpu-trace SLOT` decodes the selected native PMON. Archived and standalone M53 summaries match. |
| Extract an embedded native PMON to a separate file | Offline | `rzr.py CAPTURE.rzr --pmon OUT.pmon --gpu-trace SLOT` produces the full original PMON. The saved live M53 result is 33,555,148 bytes. |
| Select a replay slot when more than one trace exists | Offline | `Document.select_gpu_trace()` requires `--gpu-trace SLOT` when ambiguous. This slot index is independent of the replay SELF’s two allocation slots. |
| Delete one embedded replay trace while retaining its GPU capture, Razor 59, 102 | Offline | `gpu_rzr.py --drop-replay SLOT` repacks the remaining payloads. The fresh M53 trace moves from slot 1 to slot 0. A fresh offline CLI comparison also confirms preservation of the native SGX after removing an embedded trace. |
| Follow a selected scene and draw across SGX API/VDM, trace summary and timeline, Razor 103–106 | Offline | `--link-draw SCENE:DRAW` joins those records for a verified embedded or explicitly paired frame. The saved capture joins scene 1 draw 18 to frame-wide draw 57, its API/VDM records and seven fragment timeline intervals. |

## GPU snapshots, API reconstruction and resource queries

| SDK operation and source | Coverage | Linux entry point and evidence |
|---|---|---|
| Open a raw SGX frame and index its version, scene boundaries and record extents, Razor 52, 59 | Offline | `sgx_capture.py INPUT.sgx --json DOCUMENT` parses native headers, scene metadata and bounded sections. Fixtures and saved SDK/device captures exercised. |
| Open GPU RZR and recover its embedded SGX, Razor 52 | Offline | `rzr.py INPUT.rzr --sgx FRAME.sgx` and `sgx_capture.py INPUT.rzr`. The saved 218-draw GPU RZR supplies the reference. |
| Save SGX v2 as native GPU RZR, Razor 52 | Offline | `gpu_rzr.py SNAPSHOT.sgx OUT.rzr` checks the native v2 header and end tag. SDK reader recovered all 6,634,192 SGX bytes. A REP generated from the archive later matched the native surface on device. |
| Save As an existing GPU RZR without changes, Razor 52 | Offline | `gpu_rzr.py INPUT.rzr OUTPUT.rzr` writes a new file and preserves the input bytes if no replay edit is requested. |
| Wrap a pre-v2 SGX in GPU RZR | SDK limit | The stock SGX header reader at 0x10423890 requires version 2. Native and Linux checks both reject versions 0, 1, 3 and 0xffffffff and accept version 2. |
| List frame sections, scenes, resources and capture summary metadata, Razor 59, 63–64 | Offline | `sgx_capture.py --json` reconstructs the scene resource inventory and preserves opaque records. Independent capture tests cover metadata, draw counts and memory. |
| Export CPU/GPU address mappings and exact captured memory ranges, Razor 63 and native SGX | Offline | `sgx_capture.py --extract-memory` writes captured bytes and manifest. `Memory.read_cpu()` marks failed ranges unavailable. `Memory.cpu_address()` handles extent and ambiguous mappings. |
| Parse VDM link, PDS, index/draw and termination packets, Razor 62 | Offline | `sgx_capture.py decode_vdm()` follows native links, bounds traversal and returns source addresses and words. Saved 218-draw archive and live 46-draw capture decode. |
| Query full VDM command fields including raw/unresolved words, Razor 62 | Offline | `--vdm-csv-sdk-fields` matches the stock viewers for 2,794 commands in 26 complete retained SGXs, including the ordered scalar cells, context links, alignment comments, index/stream IDs and state-block program children. It retains raw words and reports missing references explicitly. Render-target and surface references belong to the stock scene heading and have separate surface CSV exports. |
| Reconstruct `sceGxmSetPrecomputedVertexState`, Razor 62 | Offline | `--api-json` identifies the precomputed vertex VDM command, with its draw boundary and PDS address. Stock ARM writer 0x8101F680 verifies ordinary and precomputed vertex state. |
| Reconstruct `sceGxmSetPrecomputedFragmentState`, Razor 62 | Offline | The captured MTE VDM command identifies precomputed fragment state and its PDS address. Stock ARM writer 0x8101F5C0 verifies ordinary and precomputed fragment state. |
| Attribute API calls to immediate and deferred contexts, Razor 62 | Live | API JSON supplies `deferred_context_id` for the SDK's numbered deferred contexts. The stock VDM context assignment matched the captured stream through both list boundaries. |
| Reconstruct draw and scene hierarchy, Razor 59–62 | Offline | `sgx_capture.py --api-json` lists recognized operations with the originating scene and VDM addresses. Coverage by actual stock call name is enumerated below. |
| `sceGxmBeginScene` in the reconstructed hierarchy, Razor 59–62 | Offline | `api_view()` displays the SGX boundary with effective region, target and color/depth/stencil attachments. Saved depth fixture verifies the scene arguments and raw offsets. |
| `sceGxmBeginSceneEx` with separate load/store attachments, Razor 66 | Offline | The scene boundary identifies Ex when the same depth/stencil aspect has independent load and store addresses. GXM 0x8100556C copies two descriptors. The saved ten-scene depth fixture identifies exactly its one Ex scene and both native addresses. Same-address descriptors do not distinguish the entry point. |
| Group opaque, translucent and other ISP pass types around draws, Razor 60 | Offline | `api_view()` reports consecutive front-ISP pass groups and each draw's group index. Check the native pass bits for all 237 draws in the NBA capture. It contains 24 groups across the mask-update, opaque, translucent and discard types. |
| Export reconstructed API and VDM tables as CSV, Razor 63 | Offline | `--api-csv` and `--vdm-csv` export captured calls, words and arguments. `--vdm-csv-sdk-text` adds stock captions and scalar text verified for 480 commands in four saved captures. GUI hierarchy and replay columns are outside scope. Unresolved resource associations are tracked separately. |
| Query a texture descriptor, dimensions, format and layout, Razor 64–65 | Offline | `--extract-resources` and `--resource` report descriptors and level ranges. `sgx_pds.py` decodes known formats and captured layout. |
| Resolve shader-dependent texture descriptors, Razor 64–65 | Offline | `sgx_capture.py inspect_draw_state()` derives PDS and shader-dependent references. The DevKit compressed texture fixture verifies shader-dependent descriptors. |
| Export exact texture bytes and palettes, Razor 64–65 | Offline | `--extract-resources` exports level bytes, palette references and digests. 159 textures in the saved GPU RZR were checked. |
| Select cube face 0–5 and mip levels, Razor 65 | Offline | `--texture-png` produces per-face, per-level files. Device fixture verifies all six faces with five levels each and 1×1 small mip layouts. |
| Preview supported ordinary, paletted, BC, YUV and packed formats, Razor 64–65 | Offline | `--extract-resources DIR --texture-png` and the decoder helpers preserve bytes alongside PNGs. Saved, fixture and device-capture checks cover these subsets. |
| Preview PVRTC I, PVRTC II and ETC texture compression, Razor 64–65 | Offline | `--texture-png --texture-decoder FILE` uses the optional compiled helper. Verified tiny PVRTC mips and native capture colors. ETC is fixture-checked. |
| Export texture image as PNG, Razor 65 | Offline | `--texture-png`. Captured bytes remain separate. |
| Export texture image as BMP, GIF or JPEG, Razor 65 | Offline | `--texture-format` exports each supported level as PNG, BMP, GIF or JPEG. The fixture verifies four real captured levels in each format, including matching raw source hashes. Extra encoders use Pillow. |
| Flip texture exports on X or Y, Razor 65 | Offline | `--texture-flip-x` mirrors columns and `--texture-flip-y` mirrors rows, matching the stock view's coordinate axes. The Linux flags explicitly apply these transforms to the output preview. Sixteen decoded image checks cover each combination and codec. |
| Remap texture display range with scale and bias, Razor 65 | Offline | `--texture-range LOW:HIGH` applies the SDK color matrix to decoded RGB and preserves alpha. Nine cases match all 4,608 pixels from the stock matrix and GDI renderer, including transparent pixels and rounding ties. |
| Export texture browser properties as CSV, Razor 65 | Offline | `--texture-csv-sdk-browser en` or `ja` writes the stock first-frame CSV in default texture resource order. The six columns, decimal values, trailing commas, CRLF, English UTF-8 and Japanese code page 932 matched the shipped formatter and file-writing rules byte for byte across 46 resource rows in 23 complete frames and three rows from the original footerless warning model. Four complete models had no textures, and the stock browser disables the export when its grid is empty. The authored SGX and RZR parser control export the same first-frame bytes. `--texture-csv-sdk-resources` retains the project catalog and native view extents, including verified cross-scene lifetimes and controlled changed-view splits. The default dialect uses resource ID order. Interactive Windows sorting is outside the CLI. [Stock browser CSV proof](/Volumes/data/Documents/Codex/2026-11-18/razor-audit/sdk-parity-evidence.VyfuVH/gpu/texture-browser-csv.Zmorg8/verification.json) · [Stock IDs and lifetimes](/Volumes/data/Documents/Codex/2026-11-18/razor-audit/sdk-parity-evidence.VyfuVH/gpu/texture-browser-producer-index.lJ2h9v/browser-stock-corpus-verification.json) |
| Query scene render target, color, depth, stencil and mask attachments, Razor 65–66 | Offline | `--json` and `--resource` expose scene-local attachments, dimensions and formats. Device depth fixture compares all 22 load/store bindings. |
| Query the final color surface captured in a scene, Razor 65–66 | Offline | `--extract-resources --texture-png` exports the raw allocation and available color preview. Three captured surfaces checked in the original saved SDK capture. |
| Preview 70 named color format/swizzle combinations, Razor 65–66 | Offline | `sgx_color.py` and `--texture-png` cover 26 base formats. Verified 222 fixtures, 82 saved surfaces, and 66,528 pixels from 78 device-rendered surfaces. Size-only undocumented base formats retain raw bytes. |
| Query captured depth and stencil resources, Razor 65–67 | Offline | `sgx_depth.py` returns D16, DF32, DF32M, S8D24 and separate S8 layouts, units and sample grid. SDK reader comparison covers linear, tiled, 2× and 4× MSAA fixtures. |
| Query captured mask bit image, Razor 65–67 | Offline | `--texture-png` previews mask samples and device evidence includes both DF32M mask values. |
| Distinguish independent depth/stencil load versus store from `sceGxmBeginSceneEx`, Razor 66 | Offline | `sgx_depth.py` tags captured resources by role. Both bindings and pitches checked against stock on actual captures. |
| Remap captured depth/stencil displays by selected range, Razor 66 | Offline | `--depth-range` and `--stencil-range` apply explicit bounds or the initial native extrema with `auto`. The stock decoder and GDI matrix match 1,171,200 native samples and 5,856,000 RGBA pixel comparisons across 80 previews of saved depth and stencil surfaces. |
| Export scene/render target and surface browser tables as CSV, Razor 66 | Offline | `--surface-csv-sdk-targets` adds the stock MSAA, Scenes In Frame and Macrotile Sync fields, checked on 86 saved render targets and 12 controls. `--surface-csv-sdk-colors` and `--surface-csv-sdk-aspects` export native color, depth, stencil and mask resource and instance IDs in stock order. Five saved frames matched 121 resources and 151 instances, including pitch, backing and view extents and paired aspect roles. |
| Inspect named vertex and fragment programs across a frame, Razor 69–72 | Offline | `--extract-programs` emits GXP binaries with metadata and associations to scenes. Shader model identifies original program and compiled stages. |
| Inspect index address, format, bounds and count in each draw, Razor 74 | Offline | `sgx_capture.py --json` and `--extract-resources` expose 16/32-bit index buffers and their min/max. Wrapped 32-bit instance fixture is checked. |
| Query input and output primitive state for each draw, Razor 74–75 | Offline | `--draw-state` reports native primitive and index state, output-register width, position/color/fog/point/clip selectors and texture-coordinate components. The stock vertex layout agrees on 121 saved draws. Direct execution of the MTE property formatter matches 1,553 `halfN` and `floatN` labels across 1,046 saved draws. The ten precision bits come from the extra output word, with its other bits retained raw. |
| Show accumulated state versus changes for the current draw, Razor 75 | Offline | `--draw-state` reports defined and undefined fields, effective values, differences from the preceding draw and the VDM write sites. Verify 912 field queries across 57 draws with both changed and undefined cases. |
| Query vertex default-buffer uniform names, types and per-draw values, Razor 61, 73–74 | Offline | `--api-json` and `sgx_uniforms.py` use native buffer and GXP layouts. Checked named values and array strides. |
| Query fragment default-buffer uniform names, types and per-draw values, Razor 61, 73–74 | Offline | Same decoded native layouts with fragment selection. Checked against the stock reader and device bindings. |
| Inspect readable user-bound vertex and fragment uniform buffers, Razor 61, 74 | Offline | `--api-json` includes captured user bindings such as slot 3. Missing bytes remain unavailable. Earlier stock Shader Variables view is documented as default-buffer-only. |
| Inspect writable uniform values at the point they were produced, Razor 61 | SDK limit | Stock capture views flag writable buffers and direct the analyst to later reads. The Linux export preserves captured bytes with their binding/scene provenance. |
| Inventory resource references for a selected draw, Razor 76 | Offline | `--draw-resources STREAM DRAW --scene N` lists texture, stream, index, attachment, buffer and program references for one draw. Match 16 resource rows and the vertex and fragment program addresses from the NBA capture. |
| Query resource aliases, Razor 82 | Offline | `--resource [cpu:]ADDRESS --scene N` intersects captured memory ranges, including separate GPU aliases onto one CPU range. Saved scene reuse and partial-overlap checks exist. |
| Query explicit resource sets versus inherited uses, Razor 81–82 | Blocked | `--resource` and `--draw-resources` distinguish observed state updates from inherited bindings. For complete supported captures, `--api-json` accepts `--api-sdk-vertex-streams`, `--api-sdk-program-resources`, `--api-sdk-index-buffers` and `--api-sdk-texture-usage` for native Set At Draw and Used At Draw maps on the first stream frame. Later API rows retain their raw fields. The four options also match stock together on the authored two-frame control. Stock comparisons cover 223 vertex entries in each map, 31 program IDs with 444 uses and 102 sets, 162 index-buffer IDs with 222 entries in each map, and 325 texture sets and 506 texture uses across 27 complete frames. All SDK resource report options accept a standalone capture that ends after one complete supported scene. On the retained footerless warning model they matched stock for 39 vertex IDs, 5 GXM program IDs, 2 index-buffer IDs, 3 texture IDs, and 71 PDS/USSE IDs, with exact Set and Use lists including the PDS/USSE scene-closing slot. [Stock warning-model comparison](/Volumes/data/Documents/Codex/2026-11-18/razor-audit/sdk-parity-evidence.VyfuVH/gpu/texture-reference-corpus.uNwXF4/verification.json) The DevKit fragment-enable control matched stock reference maps before, during and after disable, including restored inherited use. Stock in-memory controls cover mask update and palette-only version splits. An ordinary stock-compiled vertex shader now verifies dependent texture samples in its secondary program. The DevKit witness matched all 546 ordered memory registrations and the 10 texture sets and 13 uses. A and inherited A share a texture ID, and the third draw sets B. Standalone or ungrouped PDS texture producers remain unavailable. The tested GXM setters stage textures until draw preparation. The driver scene close emits fixed terminal PDS and no pending texture binding. Across 28 complete captures and one footerless warning model, all 167 closing positions had zero stock kind-14 set or use entries. [Secondary vertex texture comparison](/Volumes/data/Documents/Codex/2026-11-18/razor-audit/sdk-parity-evidence.VyfuVH/gpu/secondary-vertex-texture-boundary.iM2RpA/verification.json) · [Driver scene-closing path](/Volumes/data/Documents/Codex/2026-11-18/razor-audit/sdk-parity-evidence.VyfuVH/gpu/secondary-vertex-texture-boundary.iM2RpA/driver-terminal-boundary.json) `--api-sdk-pds-resources` matches 3,759 PDS/compiled USSE identities, 11,442 uses and 7,664 sets across 28 retained frames, including fences and 165 closing positions. On the authored SGX and RZR first-frame control it matches all 162 stock IDs, 344 sets, 714 uses and both closing positions. The live stencil-only draw suppresses uses of its four active fragment program identities and the following draw resumes those uses without a new bind. The documented GXM mask-update program was captured with modes 0, 3, 3 and 0 across its four marked draws. The complete stock model and the CLI match 128 resource identities, 264 sets and 388 uses. [Live mask resource map](/Volumes/data/Documents/Codex/2026-11-18/razor-audit/sdk-parity-evidence.VyfuVH/gpu/native-mask-update-witness.qYUAVR/live.avvXXS/stock-verification.json) Standalone PDS/compiled-program kinds 6 and 13 with zero or one compiled launch match the stock host-model control. The resources are set and used at the command's associated draw or terminal position, with no inherited use. [Offline model control](/Volumes/data/Documents/Codex/2026-11-18/razor-audit/sdk-parity-evidence.VyfuVH/gpu/native-standalone-resource-control.czsED3/README.md) End-to-end acceptance needs an original complete SGX containing the standalone non-fence Vertex Processing State command outside the MTE and secondary paths, plus its stock model. Kind 13 also needs a captured compiled launch. The standalone texture map needs an original captured texture reference outside the grouped routes and a stock kind-14 entry. The audited ordinary SDK routes and 21 original captures yielded no standalone witness. [Standalone capture prerequisite](/Volumes/data/Documents/Codex/2026-11-18/razor-audit/sdk-parity-evidence.VyfuVH/gpu/native-resource-query-audit.yldWmj/README.md) [Live texture differential](/Volumes/data/Documents/Codex/2026-11-18/razor-audit/sdk-parity-evidence.VyfuVH/gpu/fragment-off-witness.mTMqBi/texture-live-differential.json) · [Terminal texture scan](/Volumes/data/Documents/Codex/2026-11-18/razor-audit/sdk-parity-evidence.VyfuVH/gpu/native-resource-browser.Nzi8HR/program-identities/terminal-texture-reference-scan.json) · [Compound first-frame reference comparison](/Volumes/data/Documents/Codex/2026-11-18/razor-audit/sdk-parity-evidence.VyfuVH/gpu/texture-first-frame-control.0uQN1Z/compound-scope/verification.json) · [Stock PDS/USSE comparison](/Volumes/data/Documents/Codex/2026-11-18/razor-audit/sdk-parity-evidence.VyfuVH/gpu/pds-usse-resource-maps.ynODbk/verification-with-fragment-disabled.json) · [PDS/USSE first-frame comparison](/Volumes/data/Documents/Codex/2026-11-18/razor-audit/sdk-parity-evidence.VyfuVH/gpu/texture-first-frame-control.0uQN1Z/pds-scope/verification.json) |
| Query vertex-stream addresses, attributes, format, stride, DMA layout and element count, Razor 76–77 | Offline | `--api-json --vertex-elements` and `--extract-resources` expose typed inputs and raw data. SDK comparisons cover 28 attribute descriptions and 208 components across ten formats. |
| Show normalized and unnormalized values and raw hexadecimal representation, Razor 77 | Offline | `--vertex-mode` selects `normalized`, `standard` or `hex` for vertex JSON and CSV. A saved capture checks 15,414 components in all ten formats and preserves the previous normalized CSV byte for byte. |
| Export vertex stream attributes as native CSV, Razor 77 | Offline | `--vertex-stream-csv` exports typed elements across the capture. `--vertex-csv-stream VDM DRAW STREAM` selects the stock wide table with its native row and named component columns. Stock attribute readers and formatters match 624 selected cells across all ten formats and normalized, standard and hex modes. |
| Show de-indexed vertex inputs for every draw instance, Razor 77–78 | Offline | `sgx_vertices.py vertex_elements()` provides per-index/instance observed inputs. Verified typed fixture and equivalence with native instanced draw inputs. |
| Look up corresponding input/output by instance/index and primitive, Razor 78 | Offline | `geometry.py --pair-inputs` joins captured attributes to replay output by instance and vertex index, with native primitive references. A saved instanced draw verifies nine paired vertices and three primitives, including all changing instance colors. |
| Browse pre-transform wireframe with named position attribute and fallback rules, Razor 78–81 | Offline | `geometry.py --mesh FILE --mesh-space input` uses POSITION, the stock `pos; Pos` patterns, or the first bound attribute. An explicit name overrides the selection. Saved instanced and NBA inputs verify OBJ geometry. |
| View post-transform wireframe in screen or world space, Razor 78–81 | Offline | `geometry.py --mesh-space screen` applies the captured native viewport. `--mesh-space world` inverts the stock free-camera projection. The stock x86 routines agree for 15 controlled positions and nine saved replay vertices. Repeat `--draw-buffer JOB DRAW FILE` to export several draws from one scene in a shared mesh. |
| Apply projection-W mode or include degenerate faces, Razor 80–81 | Offline | Use `--project-w` for input position data and `--include-degenerate` to retain degenerate triangles. Fixtures exercise nonzero and zero W, collinear vertices and native triangle-edge flags. |

### Stock reconstructed GXM methods

The 48 names below have string/type references in the SDK GPU API
construction region, including `PSP2Razor.dll:0x10435140` and its builder
at `0x10458870`. Razor reconstructs these operations from captured state.
The Linux comparison reruns `sgx_api.api_view()` over saved SGX.
Offline rows establish the emitted operation and captured fields.
Partial rows identify missing arguments or stock call boundaries.
[Saved SGX command witness](/private/tmp/psp2-parity-gpu-audio.3BL7c8/sdk-gxm-methods-linux-witnesses.json)

| SDK operation and reference in PSP2Razor.dll 3.60.0.5 | Coverage | Linux equivalent and evidence |
|---|---|---|
| `sceGxmDraw` (0x104580B0) | Offline | `sgx_api.indexed_call()` emits the ordinary indexed draw. Saved SGX rerun produces 158 rows. |
| `sceGxmDrawInstanced` (0x104580D0) | Offline | `indexed_call()` projects primitive, format, GPU index address, total index count, index wrap and derived instance count. Check the stock ARM writer's six words and the retained 32-bit instanced geometry fixture. |
| `sceGxmDrawPrecomputed` (0x104580C0) | Offline | `indexed_call()` selects the precomputed opcode from bit zero of the second VDM word. The dedicated offline test verifies the label. |
| `sceGxmDrawPrecomputedInstanced` (0x104580E0) | Offline | The flagged and wrapped packet reconstructs the precomputed instanced draw. Stock ARM writer validates the packet flag, nine indices, wrap three, 32-bit format and GPU index address. |
| `sceGxmEndCommandList` (0x104291F0) | Live | The API view displays the captured return link in its deferred context. The stock formatter matched context 0 after two deferred draws. |
| `sceGxmEndScene` (0x104580F0) | Offline | `api_view()` emits the end boundary with available VDM terminator locations and words. Stock dispatch 0x1045910F creates the end API object from decoded VDM kind 3. Verify the terminators of all ten closed scenes in the depth capture. |
| `sceGxmExecuteCommandList` (0x10429200) | Live | The API view records the entry link with its target command-list ID. The stock formatter matched ID 0 before the two deferred draws. |
| `sceGxmReserveFragmentDefaultUniformBuffer` (0x10458100) | Offline | `--api-json` emits the reservation row when a captured default fragment binding changes, with the address, extents and typed values. The stock callback matches 100 rows across two saved captures. |
| `sceGxmReserveVertexDefaultUniformBuffer` (0x10458110) | Offline | `--api-json` emits the reservation row when a captured default vertex binding changes. The stock callback matches 227 rows across two saved captures. |
| `sceGxmSetBackDepthBias` (0x10458120) | Offline | `state_calls()` emits this typed back ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetBackDepthFunc` (0x10458130) | Offline | `state_calls()` emits this typed back ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetBackDepthWriteEnable` (0x10458140) | Offline | `state_calls()` emits this typed back ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetBackFragmentProgramEnable` (0x10458150) | Offline | `state_calls()` emits this typed back ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetBackPointLineWidth` (0x10458160) | Offline | `state_calls()` emits this typed back ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetBackPolygonMode` (0x10458170) | Offline | `state_calls()` emits this typed back ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetBackStencilFunc` (0x10458180) | Offline | `state_calls()` emits this typed back ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetBackStencilRef` (0x10458190) | Offline | `state_calls()` emits this typed back ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetBackVisibilityTestEnable` (0x104581A0) | Offline | `state_calls()` emits this typed back ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetBackVisibilityTestIndex` (0x104581B0) | Live | The API view combines the captured back ISP high bits with the bias word's low bits. The DevKit witness verifies `0x2345` and `0x2789`, plus deferred state restore. |
| `sceGxmSetBackVisibilityTestOp` (0x104581C0) | Offline | `state_calls()` emits this typed back ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetCullMode` (0x104581D0) | Offline | `state_calls()` emits cull mode from the decoded MTE rasterizer field. The saved SGX rerun emits four calls. |
| `sceGxmSetFragmentProgram` (0x104581E0) | Offline | `api_stream()` emits the effective compiled shader binding from PDS and GXP. The stock formatter creates a frame-model resource from the captured PDS state. SGX does not record the title's original API handle. |
| `sceGxmSetFragmentTexture` (0x104581F0) | Offline | The stock formatter at 0x10428EE0 shows the captured texture and uses `?` for the original slot. Linux retains the PDS position and resolves the GXP sampler slot for dependent textures. The NBA capture verifies 181 bindings and 70 typed setter rows, plus resource lookup. |
| `sceGxmSetFragmentUniformBuffer` (0x10458200) | Offline | `--api-json` emits the setter with slot and address from the captured fragment secondary PDS. The stock callback matches the two slot-3 bindings in the saved uniform fixture. |
| `sceGxmSetFrontDepthBias` (0x10458210) | Offline | `state_calls()` emits this typed front ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetFrontDepthFunc` (0x10458220) | Offline | `state_calls()` emits this typed front ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetFrontDepthWriteEnable` (0x10458230) | Offline | `state_calls()` emits this typed front ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetFrontFragmentProgramEnable` (0x10458240) | Offline | `state_calls()` emits this typed front ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetFrontPointLineWidth` (0x10458250) | Offline | `state_calls()` emits this typed front ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetFrontPolygonMode` (0x10458260) | Offline | `state_calls()` emits this typed front ISP/MTE setting. Saved SGX rerun finds 44 rows. |
| `sceGxmSetFrontStencilFunc` (0x10458270) | Offline | `state_calls()` emits this typed front ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetFrontStencilRef` (0x10458280) | Offline | `state_calls()` emits this typed front ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetFrontVisibilityTestEnable` (0x10458290) | Offline | `state_calls()` emits this typed front ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetFrontVisibilityTestIndex` (0x104582A0) | Live | The API view combines the captured front ISP high bits with the bias word's low bits. The DevKit witness verifies `0x1234` and `0x1278`, plus deferred state restore. |
| `sceGxmSetFrontVisibilityTestOp` (0x104582B0) | Offline | `state_calls()` emits this typed front ISP/MTE setting. Saved SGX rerun finds 4 rows. |
| `sceGxmSetRegionClip` (0x104582C0) | Offline | The API view retains MTE tile bounds and emits the stock formatter's mode and tile-aligned pixel coordinates. Verify all four mode codes and the capture's four native clip updates against x86 0x10428C90. |
| `sceGxmSetTwoSidedEnable` (0x104582D0) | Offline | `--api-json` emits the initial and changed enable values from front ISP bit 11, matching the stock reconstruction rule. Verify both values and suppression of repeated writes across 88 front ISP updates. |
| `sceGxmSetUniformDataF` (0x10429210) | Offline | Reconstructed reservation and setter rows expose the named, typed shader values using the captured binding and GXP parameter table, corresponding to the stock expansion of captured uniform values. The saved uniform fixture checks its authored scalar, vector and array values. |
| `sceGxmSetVertexProgram` (0x104582E0) | Offline | `api_stream()` resolves the effective compiled binding by launch and link ID. The stock formatter builds a frame-model resource from the captured PDS objects. SGX does not record the title's original API handle. |
| `sceGxmSetVertexStream` (0x10429220) | Offline | `--api-sdk-vertex-streams` applies native IDs, per-draw grouping and synthesized setters to the first stream frame. Four original frames matched 222 IDs, 223 bindings and 222 setter rows. The authored two-frame control matched all 79 first-frame IDs and setters, and its later API rows stayed raw. The original standalone SGX that ended after a complete scene opened with a stock warning. Linux matches its 39 vertex IDs, bindings, setters and both reference maps, and flags the missing footer. The empty input is rejected. [Stock warning-model export](/Volumes/data/Documents/Codex/2026-11-18/razor-audit/sdk-parity-evidence.VyfuVH/gpu/partial-browser-exports.xWrNBB/verification.json) The stock browser builds this view for the first frame of the input. [Stock frame-scope comparison](/Volumes/data/Documents/Codex/2026-11-18/razor-audit/sdk-parity-evidence.VyfuVH/gpu/texture-first-frame-control.0uQN1Z/vertex-scope/verification.json) |
| `sceGxmSetVertexTexture` (0x104582F0) | Live | The API view resolves the vertex sampler slot through the GXP and secondary PDS DMA. Slot 3 bindings A, inherited A and B match all three draws. Resource usage reports both addresses and REP relocates both sources. Eight post-transform records match the shader math and both players' raw readback. |
| `sceGxmSetVertexUniformBuffer` (0x10458300) | Offline | `--api-json` emits user slots and backing addresses when vertex secondary PDS carries the binding. Stock callback and split binding tests verify the slot-3 constructor and byte ranges. |
| `sceGxmSetViewport` (0x10458310) | Offline | `--api-json` names the X, Y and Z offsets and scales in the stock call-argument order. Nine captured updates match the original six register words and VDM addresses. |
| `sceGxmSetViewportEnable` (0x10458320) | Offline | `state_calls()` emits the decoded MTE enable field. Seen in saved SGX reread. |
| `sceGxmSetWBufferEnable` (0x10458330) | Offline | `state_calls()` emits the decoded MTE W-buffer state. Seen in saved SGX reread. |
| `sceGxmSetWClampEnable` (0x10458340) | Offline | `state_calls()` emits the decoded MTE W-clamp enable state. Seen in saved SGX reread. |
| `sceGxmSetWClampValue` (0x10458350) | Offline | `state_calls()` emits the decoded MTE W-clamp value. Seen in saved SGX reread. |
| `sceGxmVertexFence` (0x10458870) | Live | The API view emits two captured context-only fences before draws 2 and 4. REP relocates both fence PDS/USSE targets. Five draw steps match all 10,444,800 color bytes across the VitaSDK and Sony players. |


### Extended VDM marker and command-list records

SDK `gxm/context.h` limits marker operations to titles with RazorCapture
loaded. In an immediate context marker operations occur within a scene
during capture. Deferred operations occur within a command list, where
the module can record VDM labels independently of active capture.
`PSP2Razor.dll:0x104441F0` resolves the extended link tags. Immediate
labels use the scene-local range from SGX tag `0x0D`. Deferred labels
use bounded inline strings. The API formatter at `0x104290F0` emits the
marker call names. [DevKit verification](../PARITY.md#L1189)

| SDK operation and native variant | Coverage | Linux equivalent and evidence |
|---|---|---|
| `sceGxmPushUserMarker`, immediate context (`0xC0DEBF00`) | Live | `--api-json` resolves labels per scene. The fixture verifies multiple nested scopes and reuse of the string-table address between scenes. |
| `sceGxmPopUserMarker`, immediate context (`0xC0DEBF01`) | Live | The API view reports the matched push scope and draw position. Match both immediate pops after the deferred command list. |
| `sceGxmSetUserMarker`, immediate context (`0xC0DEBF02`) | Live | The API view reports the marker label and draw position. The stock formatter matched both a nonempty label and an empty label. |
| `sceGxmPushUserMarker`, deferred inline label (`0xC0DEBF05`) | Live | Inline label `list/push` matches stock and scopes both deferred draws. |
| `sceGxmPopUserMarker`, deferred variant (`0xC0DEBF06`) | Live | The deferred pop closes the inline scope after the second list draw. |
| `sceGxmSetUserMarker`, deferred inline label (`0xC0DEBF07`) | Live | Match the stock formatter's 63-byte label and its position between the two list draws. |
| Marker classifier values `0xC0DEBF03` (push) and `0xC0DEBF04` (set) | Offline | The stock decoder retains both as ordinary links. An offline check confirms that neither advances the string cursor. |
| Extended VDM context link without explicit ID (`0xC0DEBF08`) | Live | Match the SDK's return to the immediate context after draw 5 of scene 1. |
| Extended VDM context link with ID (`0xC0DEBF09`) | Live | Match the SDK's entry to deferred context 0 before draw 4 of scene 1. |

## Shader tools and source associations

| SDK operation and source | Coverage | Linux entry point and evidence |
|---|---|---|
| Analyze standalone GXP for straight-line longest-path cycle cost, Razor 70–73, ShaderPerf 7 | Offline | `shader_perf.py INPUT.gxp --sdk RazorShaderPerf.dll` executes the matching original model under Unicorn. The ten saved GXP programs have checked source-model timing. |
| Analyze compiled draw-specific primary and secondary USSE, Razor 73 | Offline | `shader_perf.py INPUT.sgx --draws --sdk DLL` resolves captured PDS launches. Verified 218 vertex and 216 fragment programs, with two draws lacking fragment launch. |
| Report loop/alternate path costs and performance warnings, Razor 73, ShaderPerf 7 | Offline | `ShaderModel.report()` exposes alternate paths, native estimates and diagnostics from the stock DLL. These are static estimates. |
| Report primary, secondary and temporary register counts, Razor 71, ShaderPerf 7, 9 | Offline | `shader_perf.py` emits named register counts, and `sgx_capture.py` reports captured program metadata. |
| Report shader parallel/per-instance mode, Razor 71 | Offline | Named `parallel_mode` follows the stock program flag and compiled metadata. Match 20 source GXP cases and four compiled cases against the SDK. |
| Report shader bytes spilled and shader program memory location, Razor 72 | Offline | Reports expose captured CPU and GPU addresses plus `spill_bytes`. Match the stock getter on 182 captured metadata records and six synthetic cases, including nonzero primary and secondary spill sums. |
| Report nondependent and conditional/unconditional dependent texture counts, Razor 71, ShaderPerf 7 | Offline | Both analyzer engines expose three named SDK texture query counts. The standalone DLL returns those fields directly. |
| `psp2shaderperf -stats` instruction statistics: ALU, memory, texture query, float, integer, pack, move, NOP, ShaderPerf 7–8 | Offline | `shader_perf.py --standalone-sdk DLL --stats` reports the original SDK counters and localized text. Match all 704 counts in 78 English and 10 Japanese stock CLI reports. The Japanese message table also matches the executable's UTF-8 bytes. |
| `psp2shaderperf -symbols` with constants, sampler/iterator/vertex attribute names and register assignments, ShaderPerf 8 | Offline | `shader_perf.py --standalone-sdk DLL --symbols` returns the SDK's symbol and register listing. |
| `psp2shaderperf -disasm` for primary and secondary programs, Razor 73, ShaderPerf 8 | Offline | `shader_perf.py --standalone-sdk DLL --disasm` returns the original standalone disassembly. |
| `psp2shaderperf -h/-help`, native CLI | Offline | `shader_perf.py --help` and the standalone GXP inspection tools document their available options. |
| `psp2shaderperf -v/-version`, native CLI | Offline | `shader_perf.py -v`, `-version` and `--version` match the original executable's build identifier. |
| `psp2shaderperf -lang en/jp`, native CLI | Offline | `shader_perf.py --standalone-sdk DLL --language en` or `jp` sets the native locale and emits its text. |
| `psp2shaderperf -sdb FILE`, ShaderPerf 9 | Offline | `shader_perf.py --standalone-sdk DLL --disasm --sdb FILE` verifies both GUIDs and annotates the native listing through its actual program and instruction IDs. Five GXP/SDB fixture pairs match the stock mixed disassembly exactly, including 74 source lines. |
| `psp2shaderperf -cachedir DIR` and default SDB discovery, ShaderPerf 9 | Offline | The standalone analyzer searches the explicit cache, the GXP directory and the current directory in stock order. All four stock CLI cases matched, including no match. The parser still verifies both GUIDs and reports ambiguous candidates. |
| `scePsp2ShaderPerfInitializeOptions`, ShaderPerf 11 and header | Offline | The standalone engine calls the original initializer and then sets the requested options. |
| `scePsp2ShaderPerf`, ShaderPerf 11 and header | Offline | The standalone engine invokes the DLL export with the SDK's GXP, locale, disassembly and symbol inputs. |
| `scePsp2ShaderPerfDestroyOutput`, ShaderPerf 11 and header | Offline | The standalone engine calls the original cleanup export after copying each result. |
| Associate Cg source by global cache identity generated with SDK `psp2-cgc -cache`, Razor 53–56 | Offline | `sgx_capture.py --cg-cache DIR --cg-associations FILE` reports every captured program. It matches both GXP GUIDs against the compiler filename and SDB contents. |
| Associate Cg source from explicitly named local SDB generated with `psp2-cgc -sdb`, Razor 55–56 | Offline | `sgx_capture.py --cg-local DIR --cg-associations FILE` uses embedded GUIDs, with repeatable search directories and explicit ambiguity reports. |
| Show association state, refresh all, update paths, clear all and cancel a search, Razor 54, 76 | Offline | Rerun the foreground search with the desired paths for a fresh report. Ctrl-C cancels a running search. `gpu_rzr.py --clear-cg-sources` removes the associations from a new archive while preserving embedded SGX and PMON. |
| Show cache path/size information and 80-percent warning, Razor 54–55 | Offline | The association report includes per-directory and aggregate byte counts. `--cg-cache-limit BYTES` emits a warning above 80 percent. |
| Decode existing embedded Cg source and association metadata, Razor 54 | Offline | `rzr.py --cg-sources` emits typed legacy and indexed association records and extracts the embedded SDB bytes. The stock DLL reads both fixture forms through its native archive loader and yields matching indices, names and payloads before and after replay edits. |
| Preserve existing opaque Cg association sections when saving, Razor 54 | Offline | `gpu_rzr.py` preserves shader-association payload bytes on Save As and replay edits. The heap-crossing regression verifies byte identity. |
| Show original Cg compilation options, source/includes and diagnostics, Razor 72 | Offline | `shader_debug.py` decodes the original compiler's XML and GZip dialect, including named options, source text, include references and diagnostics. Verify field layouts in IDA and extract source text from the writer-format fixture. |
| Show alternative SDB candidates and choose a match, Razor 72 | Offline | `--cachedir` reports each candidate's content hash or validation error. Verify identical copies, distinct valid matches and a mismatched GUID. Use `--sdb FILE` to choose a candidate. |
| Export flattened Cg source, renaming dependent includes, Razor 72–73 | Offline | `shader_debug.py --extract-sources DIR --flatten-includes` uses the SDB file IDs, include locations and duplicate IDs to produce a flat source tree. A host preprocessor verifies the nested writer-format fixture. |
| Flatten Cg includes using macro expressions, Razor 73 | SDK limit | Stock flattening requires manual repairs for macro includes. |
| Associate stock HUD shaders with Cg source, Razor 54 | SDK limit | The stock distribution lacks the matching HUD SDB files. |
| Cg editor symbols, inactive code display and clipboard actions, Razor 72 | Excluded | Windows editor and GUI integration. Underlying source/data extraction gaps are tracked separately. |
| Compile, load/export, bind, replace and activate a replacement GXP, Razor 83–89 | Excluded | This covers create-copy/delete, dry-run binding, Cg compiler, active-replacement controls and native comparison traces. |
| Patch compatible USSE instructions in an existing replay | Offline | `rep.py --replace-usse HANDLE:OFFSET FILE --output REPLAY.rep` preserves phase and relocation constraints. |

### Standalone shader analyzer option and result fields

The SDK 3.570 native header `host_tools/include/cgc/psp2shaderperf.h`
declares four input fields and sixteen result fields. The standalone
engine runs all three exports under Unicorn and presents a JSON result.
The separate Razor model supports captured USSE by draw.

| SDK field | Coverage | Linux equivalent and evidence |
|---|---|---|
| `ScePsp2ShaderPerfOptions.gxpData` | Offline | `shader_perf.py INPUT.gxp --sdk DLL` passes the exact GXP plus validated code extents to `ShaderModel.gxp()`. Ten saved programs were checked. |
| `ScePsp2ShaderPerfOptions.locale` | Offline | `--language en/jp` sets the actual standalone SDK option. |
| `ScePsp2ShaderPerfOptions.disasm` | Offline | `--disasm` enables the standalone SDK disassembly result. |
| `ScePsp2ShaderPerfOptions.symbols` | Offline | `--symbols` enables the SDK's symbol listing. |
| `ScePsp2ShaderPerfOutput.errorMessage` | Offline | The CLI prints the native localized error and exits unsuccessfully. Verify the response for GXP version 1.3 in both languages. |
| `ScePsp2ShaderPerfOutput.disassembly` | Offline | Return the SDK's text directly. Verify native disassembly up to 16,786 bytes in the NBA capture. |
| `ScePsp2ShaderPerfOutput.symbols` | Offline | Return the native binding and register assignment text. |
| `ScePsp2ShaderPerfOutput.performanceWarnings` | Offline | `performance_warnings` carries the standalone DLL's localized text. The Razor model also returns an array of native diagnostics. |
| `ScePsp2ShaderPerfOutput.profile` | Offline | `analyze_gxp()` adds the parsed GXP stage. Draw-specific reports distinguish vertex and fragment launches. |
| `ScePsp2ShaderPerfOutput.nonDependentTexQueryCount` | Offline | `texture_queries.nondependent` reads the SDK model's fragment varying count. Verify a single nondependent query in a saved GXP. |
| `ScePsp2ShaderPerfOutput.dependentConditionalTexQueryCount` | Offline | `texture_queries.dependent_conditional` reads the classified native model count. Verify one query through a predicated branch around a real texture instruction. |
| `ScePsp2ShaderPerfOutput.dependentUnconditionalTexQueryCount` | Offline | `texture_queries.dependent_unconditional` reads the native count for unconditionally reached texture instructions. Verify a real saved shader with one unconditional query. |
| `ScePsp2ShaderPerfOutput.straightLineCycleCost` | Offline | `Runtime.report()` reads getter 6 as `estimated_cycles`. Same SDK model on exact archived GXP code. |
| `ScePsp2ShaderPerfOutput.loopCount` | Offline | Report the number of loop starts and verify it against getter 7. Compare nine backward-branch fixtures and saved shaders with zero loops. |
| `ScePsp2ShaderPerfOutput.loopStarts` | Offline | Read the original model's loop basic-block vector before the Razor result adapter copies it. Verify the expected instruction index in nine fixtures. |
| `ScePsp2ShaderPerfOutput.loopCosts` | Offline | `loop_costs` preserves the model's parallel start/cost order. Verify nine cost/start pairs against the native model and keep the existing alternate-path values. |
| `ScePsp2ShaderPerfOutput.primaryRegCount` | Offline | `Runtime.report()` exposes getter 3 as `primary_registers`. |
| `ScePsp2ShaderPerfOutput.secondaryRegCount` | Offline | `Runtime.report()` exposes getter 4 as `secondary_registers`. |
| `ScePsp2ShaderPerfOutput.tempRegCount` | Offline | `Runtime.report()` exposes getter 5 as `temporary_registers`. |
| `ScePsp2ShaderPerfOutput.parallelMode` | Offline | `parallel_mode` reads the native result and matches both settings in compiled GXP fixtures. |

## Replay, readback and heatmaps

| SDK operation and source | Coverage | Linux entry point and evidence |
|---|---|---|
| Select a DevKit and launch the capture replay executable, Razor 56–57 | Live | Build `razor/player` with VitaSDK and launch the SELF with `psp2_input.py`, or launch stock `replay2500.self`. Both were exercised by the native texture workload. |
| Connect a capture to Replay and automatically transfer it, Razor 57 | Live | `replay.py start --capture` compiles an image, launches the player and waits for the slot-0 load response. The DevKit test verifies the existing-service refusal and matches all 2,088,960 bytes of the final captured surface. For a two-frame native capture, the normal SGX route exports frame 136 and the explicit RZR selection exports frame 399. Both run to completion and match their original stock export byte-for-byte on the DevKit. Evidence `gpu/replay-stock-frame-scope.TRajH5/live.DYrfmd/retry.ux10H5/retrieved/verification.json`. |
| `GetStatus`, native replay request 0 | Live | `replay.py ... info` reads status, mode values and loaded state. Both stock and project players were exercised. |
| Disconnect a capture from Replay, Razor 57–58 | Live | `replay.py disconnect PID --player PATH` confirms the active player's executable and terminates its PID. The DevKit witness loads twice, refuses a wrong player path, then verifies both correct disconnects and process exits through DBGP. |
| Open or inspect a native REP image | Offline | `rep.py INPUT.rep` parses allocations, jobs and relocations. Native ARM loader fixture verifies the layout. The project player accepts the exact allocation-first, headerless stream from the original SDK writer. The host C validator and hardware both accept the retained original. Evidence `gpu/replay-empty-scene-live.2fRRxz/retry.xOIQl1/retrieved/replay-verification.json`. |
| Extract REP allocation bytes | Offline | `rep.py INPUT.rep --extract DIR`. Bounds and records checked by offline fixture. |
| Compile supported SGX or GPU RZR to REP, Razor 56–58 | Offline | `rep.py INPUT --compile OUT.rep` rebuilds VDM, relocates shader/PDS buffers and packs surfaces. SDK decoder verified 3,773 relocations and 218 draws on the saved capture. Three original stock exports verify that empty jobs in a mixed frame keep their targets and surfaces and submit zero VDM bytes. The compiler preserves those jobs with equal draw bounds. Evidence `gpu/replay-compile-corpus.NXnwIV/empty-job-verification.json`. The original writer preserves a final empty job and its surface aliases. Linux now preserves its target and an equal executable draw range. All 30 complete corpus snapshots compile, while the 27 previous successful outputs remain byte-identical. The two incomplete captures still fail their footer check. Evidence `gpu/replay-empty-scene-live.2fRRxz/retry.xOIQl1/retrieved/replay-verification.json`. Both compiler CLI paths default to the first native stream frame, as stock Razor does. `--frame ID` selects a captured frame before memory aliasing. `--all-frames` retains the aggregate replay. Frames 136 and 399 match independent standalone builds and their corresponding stock job widths. Evidence `gpu/replay-stock-frame-scope.TRajH5/frame-selection-verification.json`. The production C loader independently accepts both the default and aggregate products for all 30 complete retained snapshots (60 valid images). Evidence `gpu/replay-native-loader-corpus.EDK5VJ/verification.json`. |
| `LoadReplay`, native replay request 1 | Live | `replay.py ... load --host0 DIR IMAGE.rep --slot N` initiates the native loader. Both stock and project players verified load and readback. The portable C loader also accepts the allocation-first streams emitted by the stock writer. Evidence `gpu/replay-compile-corpus.NXnwIV/host-loader-verification.log`. |
| `ReplayLoaded`, notification `0x80000000` | Live | `Replay.load()` validates the result and active slot. Used by the full stock and replacement renderer checks. |
| `LoadProgress`, notification `0x80000001` | Live | `replay.py load --progress` reports native load percentages. The DevKit comparison verifies monotonically increasing progress and a separate completion on both players, then matches the full 2,088,960-byte readback. |
| `SwitchSlot`, native replay request 10 | Live | `replay.py select-slot --slot N` switches between two loaded native slots. Verified 0→1→0 and all color bytes/nine outputs. |
| Load a compatible alternate replay alongside the base in the SDK player | Live | `rep.py --base-replay SLOT0.rep` offsets slot-1 handles and checks the shared scene/draw ranges. Live geometry and byte-exact surface comparison cover both slots. |
| Replay capture made before SDK 1.800, Razor 57 | SDK limit | Stock replay requires SDK 1.800 or later. Linux REP compilation is for supported SGX records and does not promise earlier compatibility. |
| Render using captured VDM and associated resources, Razor 56 | Live | Native SDK and VitaSDK players match saved and live output surfaces, including final 2,088,960-byte texture fixture and an instanced 32-bit-index draw. The empty-scene fixture gives the same 2,088,960 bytes on the stock player and on the project hardfp player with either the stock writer's headerless REP or the Linux compiler's output. The stock direct scene read refuses the empty scene with `0x40010`. The stock player renders the frame and reads the underlying allocation. Evidence `gpu/replay-empty-scene-live.2fRRxz/retry.xOIQl1/retrieved/replay-verification.json`. |
| Render one image headlessly and save one allocation after the render | Live | Project player command-line SELF before the protocol loop accepts the image, destination, allocation, scene and draw. Device readback checked. |
| `SetDrawIndex`, native replay request 2 | Live | `replay.py draw INDEX` renders through a selected global draw. The four device draw steps produced their expected intermediate surfaces. |
| `GetSurfaceEnableDraws`, native replay request 13 | Live | `replay.py read-surface --enable-through-draw` is exercised by the saved instanced and dual-slot fixture calls. They compare the entire requested surface at the selected draw. |
| Preserve all other scenes while stepping the selected scene, Razor 67–68 | Live | `track-surface` enables every draw outside the selected draw's scene. Verify native masks and the unchanged output of the other scene on both players. |
| Read a later scene after stepping an earlier draw, Razor 67–68 | Live | `track-surface --draw N --scene S` has independent selection and readback. The VitaSDK player renders to a separate later allocation. The stock player matches the original nine-scene image's 16,384-byte reference. |
| Replay only the selected draw in its scene with background clear, Razor 68–69 | Live | `track-surface --only-selected` replaces the containing scene's draws and selects its background clear. Verify the selected-only surface against the manually constructed mask and watch the tracked-through surface differ. |
| `SetDrawStatus`, native replay request 7 with one final mask | Live | `replay.py set-draws IMAGE.rep --enable INDEX` supplies a complete LSB-first mask. A live native bitmap and selected surface output were checked. |
| `SetDrawStatus`, multi-packet staging and rollback | Live | Stock and replacement players committed the split nine-draw mask, returned `0x40003` for a short final fragment and `0x40011` on cancellation. The rollback cases preserved the committed mask and matched both 16,384-byte render readbacks. |
| Enable/disable all draws in the selected scene, Razor 69 | Live | `set-draws IMAGE.rep --scene N --all` or `--none` replaces that scene's mask. Both players preserve other scenes from the supplied base mask. Verify a zero earlier surface and an identical rendered later surface. |
| Enable all draws in the frame, Razor 69 | Live | `prepare-trace` enables the whole frame and repeats renders, or `set-draws` accepts an explicit complete bitmap. |
| Disable all draws in the frame, Razor 69 | Live | `set-draws IMAGE.rep --none` clears the full draw mask. Both players return the same 16,384 zero bytes after clearing the fixture's color surface. |
| `SetClearStatus`, native replay request 8 | Live | replay.py set-clear replaces the scene mask. Both players matched the retained and cleared 16,384-byte surfaces for a nine-scene replay after a multipart commit, a short final fragment and cancellation. |
| `GetSurface`, native replay request 3 for color backing bytes | Live | `replay.py read-surface HANDLE OFFSET SIZE OUT --draw N --scene S`. Intermediate and full device/SDK outputs match. |
| Read native depth/stencil/mask after each draw, Razor 65–69 | Live | `read-surface --force-store` and raw resource decoder. Eight scenes were inspected. Six scenes, 16 readbacks and 578,112 bytes match stock including MSAA. |
| View a separate load depth/stencil attachment as a replay output, Razor 67 | SDK limit | Stock Replay exposes store output when load/store differ. Linux uses explicit native load/store bindings to replay and can download allocation bytes, with store-result parity verified. |
| `GetMemory`, native replay request 9 | Live | `replay.py read-memory HANDLE OFFSET SIZE OUT` reassembles the selected allocation bytes. Verified with native resources and vertex output. |
| `GetData`, notification `0x80000002` | Live | `Replay.read_bytes()` checks each transaction, size and final-chunk flag. Native surface and memory transfers match their expected extents. |
| Render the selected scene without rerendering unnecessary later scenes, Razor 67–68 | Live | The project-built player's earlier-scene readback leaves a separate later surface untouched. The stock tracker also returns the exact earlier scene output when the selected draw is from a later scene. |
| Read vertex-program outputs by instrumented draw, Razor 57, 77–78 | Live | `rep.py --vertex-output N --compile` and `replay.py read-memory` followed by `geometry.py --scene S --job J --draw D`. Live 16/32-bit and instanced paths, including nine registers at high indices, match expected output. |
| Export vertex varyings by semantic as CSV, Razor 78 | Offline | `geometry.py --csv` names captured output registers using native MTE selectors. Compare 201 layouts with the stock reader and all 72 position and color components from a saved instanced DevKit replay. |
| `PrepareForTrace`, native replay request 5 | Live | `replay.py prepare-trace` switches to repeating render, followed by `target.py ... start --group N` / `stop`. Live measurement and stock matching cover M53. |
| Select one-scene-at-a-time rendering in a trace, Razor 153 | Live | `replay.py prepare-trace --finish-each-scene` supplies this option to request 5. The live heatmap trace supplies verified fragment intervals. |
| `SetJobOverlapMode`, native replay request 12 | Live | set-job-overlap on/off changes the active replay setting. Both players acknowledged both modes during repeated rendering. The instrumented player reported 1, 9 and 1 scene finishes per frame as overlap changed. |
| `SetPowerMode`, native replay request 4 mode 0 | Live | set-power-mode 0 returned success on both players. The instrumented player passed mode A (0x80) and measured a 111 MHz GPU clock. |
| `SetPowerMode`, native replay request 4 mode 1 | Live | set-power-mode 1 returned success on both players. The instrumented player passed mode B (0x800) and measured a 166 MHz GPU clock. |
| `SetPowerMode`, native replay request 4 mode 2 | Live | set-power-mode 2 returned success on both players. The instrumented player passed mode C (0x10880) and measured a 166 MHz GPU clock. |
| `TriggerCapture`, native replay request 11 | Live | trigger-capture arms a native SGX. Both players captured the same 39 display draws, five source GXP binaries and matching color data after recompiling the REP with relocated shader trailers. The replacement player also captured a 64×64 offscreen scene. The stock player acknowledged that offscreen trigger without producing a file. |
| Clear each repeated replay frame | Live | `replay.py prepare-trace --clear-each-frame` clears the recorded output ranges before each repeat. Both players clear the same 16-byte marker in the recorded range and preserve the adjacent marker in both overlap modes. |
| `StopTraceRender`, native replay request 6 | Live | `replay.py stop-trace` restores the previous draw and clear masks. Both players restore the masks and report `0x40001` when stopped from idle or asked to start again during a trace. |
| Reproduce original cached GPU memory accesses, Razor 101 | SDK limit | Stock replay remaps cached main memory and may change memory behavior. REP results reproduce captured rendering under replay semantics. |
| Reproduce original scene kick times and TA/3D scheduling overlap, Razor 101 | SDK limit | Original kick schedule is not part of stock replay. The repeat and finish-each-scene options establish a separate workload. |
| Reproduce original absolute GPU allocation addresses and locality, Razor 101 | SDK limit | Stock relocates resources to replay memory. Linux emits relocation entries and preserves observed ranges. |
| Replay libgxm transfer calls, Razor 101 | SDK limit | Stock SGX capture omits transfer operations for replay. No transfer workload is inferred from inspected bytes. |
| Derive M53 tile timing and USSE grid for an actual replay, Razor 146–154 | Live | `rzlv.py INPUT.pmon --tile-heatmap DIR` exports native grid data and PNGs. Device comparisons with stock and project replay match 24 fragment scene ranges and 5,752 tile rows. |
| Show heatmaps blended with the original color surface or its grayscale image, Razor 146–150 | Offline | `--heatmap-overlay` selects captured SGX color pixels, MSAA and tile geometry. `--heatmap-visibility` sets the background contribution. All 144 synthetic image cases matched the stock native compositor. The CLI also exercised a paired 960×544 DevKit scene. |
| Show PDS time relative to the slowest tile, Razor 150 | Offline | `heatmap.py render_heatmap()` normalizes PDS PNGs to the per-grid maximum. Numeric PDS sample count and time are independently matched. SDK palette and overlay styling are outside this equivalence. |
| Show USSE processing percentage and per-pipe activity, Razor 150 | Offline | `--tile-heatmap` emits a per-scene grid, USSE percentage PNG, native per-pipe samples and coverage. SDK numeric values match. |
| Combine normalized PDS red and USSE green in one image, Razor 150 | Offline | `--tile-heatmap` exports combined red/green maps using the SDK's visible-tile denominator and blending. Matched the stock compositor across three MSAA modes and both tile settings. |
| Show absolute PDS time with fixed comparable ceiling, Razor 150–151 | Offline | `--heatmap-ceiling US` renders the SDK's absolute PDS color scale with a fixed upper bound. Matched the native palette and background blend with a 120 μs ceiling. |
| Show per-tile draw count and each draw's PDS time, Razor 148–152 | Offline | `heatmaps.json` lists counts, draws and PDS microseconds in native cost order. Stock tile queries matched 7,274 draw rows across 5,243 tiles in two saved DevKit M53 captures. |
| Show PDS tile time as an annotated image, Razor 150 | Offline | `--heatmap-labels pds-time` emits a standalone labeled SVG over the PDS map or selected SGX surface. `draw-count` labels the distinct sampled draws instead. |
| Show ISP triangle-limit, discard/translucent-overlap and tile/pass-change flush counts per tile, Razor 150 | Offline | `heatmaps.json` includes all three native values in order. Verified against the stock tile accumulator. |
| Select one draw in a tile, show every tile intersected and its four-core average cost, Razor 148–149 | Offline | `--heatmap-draw INDEX` selects the native sampled draw, lists every associated tile and divides their total PDS time across four GPU cores. Verified all source tile counts against the stock queries. |
| Choose among associated M53 traces recorded with original shaders, Razor 149 | Offline | `--gpu-trace SLOT --tile-heatmap DIR --heatmap-original-shaders` requires both native selection vectors to be present and empty. Nine saved M53 slots match the stock test. Selecting either slot of a two-trace archive verifies the distinct PMON payloads and heatmaps. Active shader replacement compatibility is outside scope. |
| Select high or medium sampling for stock heatmaps, Razor 147 | SDK limit | The stock UI allows those presets for heatmap generation. `target.py` can capture M53 at low and the offline numerical grid accepted the verified 3,330-tick captures where required columns were present. |
| Omit scene-switch/partial-render overhead from heatmap samples, Razor 153–154 | SDK limit | Stock estimates use sampled activity in selected job windows, with uncertainty at tile (0,0), corners, overlaps and flush boundaries. Matched numeric windows retain that behavior. |
| Show auxiliary-surface heatmaps, Razor 154 | SDK limit | Native metrics do not provide the required tile coordinates for auxiliary surfaces. |

## GPU crash material

| SDK operation and source | Coverage | Linux entry point and evidence |
|---|---|---|
| Open a standalone GPU core dump `.bin` and summarize engines, Razor 160 | Offline | `devkit/parse_core.py GPU.bin --details` identifies and dispatches the native sidecar parser. The saved real DevKit sidecar yields four GPU cores and the checked depth/stencil fault. |
| Recognize embedded `GPU_INFO` in `.psp2dmp` or gzip-compressed renamed dump, Razor 160 | Offline | `parse_core.py DUMP --details --json REPORT` identifies GPU notes. Controlled notes and a real CPU-only process dump exercise the dispatch boundary. |
| Analyze a matching GPU process core and its sidecar, Razor 160 | Blocked | `parse_core.py DUMP --gpu-dump GPU.bin` and `--gpu-dump-dir` verify consistency and select a unique candidate. Controlled matching and mismatch cases pass offline. The parity archive contains two original sidecars and 48 distinct usable process dumps, with no pair matching ownership and capture time. Evidence `core/native-gpu-pair-inventory.6jSN8G/pair-verification.json`. The supplemental search located one additional original DevKit sidecar and no matching process core in the examined filenames or prior metadata index. Evidence `core/native-gpu-pair-supplement.9ijk3qhs/verification.json`. |
| View a GPU core from firmware before 1.650, Razor 160 | SDK limit | Stock documentation places native GPU information in process core dumps from 1.650 onward. |
| Request a GPU-side fault dump through the live HUD API name | SDK limit | The audited 3.65 `sceRazorGpuLiveTriggerDebugDump` writes a PMON buffer. The standalone fault sidecar is a separate native diagnostic path. |

## Verification gates for incomplete operations

| Operation | Required comparison |
|---|---|
| GXM marker and context reconstruction | Capture nested push, set and pop around known draws in one immediate scene and in deferred command lists. Compare label resolution in both encodings, context identity, command-list transitions and reconstructed draw ordering against stock API and VDM output. Check the separately recognized `sceGxmVertexFence` label. |
| Native Cg source associations | Compare the full stock-authored RZR save workflow using an archive with populated shader references. The stock archive reader comparison already covers both descriptor versions. |
| PMON acquisition settings and cancellation | The three presets, automatic startup stop and restoration to HUD mode are verified. Compare single acquisition modes and restoration to TTY or live mode separately. |
| Shader analyzer result differences | Feed the identical GXP to the standalone stock analyzer and the wrapper. Check individual nondependent and dependent counts, loop start/cost association, parallel flag, locale and source/debug output separately. |
| Sulpha event/property filtering | Verify individual filters against the full device stream. Compare the configured event/property IDs and exact retained payloads, including the dependency between selected PCM streams and their voice/output schema. |
| Sulpha circular capture and selection/export | Compare the retained time window and initial graph state after rollover, exact PCM samples, typed bookmark identity and seek-table consistency against stock. Verify a stock CSV export independently of the current JSONL output. |

### Deprecated capture names in the Razor target headers

| SDK operation and source | Coverage | Linux entry point and evidence |
|---|---|---|
| Deprecated `sceRazorCaptureSetTrigger`, `razor_capture.h` | Offline | The old export at `0x81000344` forwards the same frame, path and request flags to the same native scheduler as the verified absolute-frame API. |
| Deprecated `sceRazorCaptureSetTriggerNextFrame`, `razor_capture.h` | Offline | The old export at `0x81000370` forwards to the same next-heartbeat scheduler as the supported current API. |
| Deprecated `sceRazorCaptureIsInProgress`, `razor_capture.h` | Offline | The old export at `0x81000388` and the current export both return the same active-capture flag. `target.py capture-status` reads the verified flag. |

The CPU-only HUD declarations are counted under [CPU instrumentation](cpu.md).
They are `sceRazorCpuHudUserMarkerEnableThreadId`,
`sceRazorCpuHudUserMarkerEnableAllThreads` and
`sceRazorCpuHudSetUserMarkerTraceBuffer`.

## Sulpha target setup and capture controls

| SDK operation and source | Coverage | Linux entry point and evidence |
|---|---|---|
| Find potential targets, Sulpha 10 | Offline | `tm_network.py --registry SULPHA_TARGETS find --include-registered` queries known endpoints before broadcast and merges by hardware ID. Fixture verifies saved ports, duplicate suppression and progress phases. |
| Add a target to the Sulpha list, Sulpha 10 | Offline | `tm_network.py --registry SULPHA_TARGETS register HOST` manages a separate capture list. Replay the registration of two units without changing the common registry. |
| Delete a saved Sulpha target, Sulpha 10 | Offline | `tm_network.py --registry SULPHA_TARGETS unregister NAME` removes an entry from the capture list. The selected entry's removal promotes the remaining unit in the offline fixture. |
| Select and remember one target across launches, Sulpha 10 | Offline | `tm_network.py --registry SULPHA_TARGETS default NAME` persists the selection. `deci4p_host.py --registry SULPHA_TARGETS --target` resolves the selected unit and supplies its control socket to Sulpha. The command-line fixture checks exact host, port and hardware ID. |
| Connect to an initialized target, Sulpha 5, 10 | Live | `sulpha.py OUT.sul --record SOCK` opens DECI4p `0x2a000` and exchanges Sulpha HELO. Verified with the stock Vita server. |
| Cancel a pending target connection, Sulpha 10 | Offline | Press Ctrl-C during HELO or profile/filter negotiation to cancel the setup. The recorder attempts native SessionEnd 115 and preserves the cancellation. Verify a cancellation before any producer starts. |
| List available server agents and per-agent profiles, Sulpha 11 and native protocol | Live | `SulphaServer.record()` announces selected tickets and requests schema opcodes 97/99. Live fixture reports six agents. |
| Select one or more whole agents, Sulpha 11 | Offline | Repeat `--agent` with numeric tickets or advertised names. The stock protocol fixture starts only the selected tickets and ticket 0. Fine-grained filters use `--event`. |
| Always retain server session events, Sulpha 11 | Offline | Restricted capture selections retain every advertised server event on ticket `0`. The stock filter-provider fixture verifies the session event's request alongside selected agent requests. |
| Filter NGS Synth Trace events for systems, racks and voices, Sulpha 11 | Live | `--event 1:2:` retains nine Rack events with zero properties. `--event 1:3:8` keeps fourteen Voice events with the selected name field. Wire frames and replies match stock. |
| Filter NGS API Trace calls/returns, Sulpha 11 | Live | Numeric selectors retain only ReturnCode in the original live test. A later run uses the advertised names and preserves exactly that property in all 117 retained API events. |
| Filter NGS Module Trace, Sulpha 11 | Live | `--event 3:11:1,20` retains three PCM/VAG module events with the requested fields, including the 48,000 Hz rate. Firmware sends additional node data and the host projects the filter. |
| Filter NGS PCM Audio Capture events, Sulpha 11 | Live | Numeric and advertised-name selectors choose PCM events. Selecting Data retains the native SinkId and Seq dependencies. The named capture yields both 119,808-byte PCM streams, matching the stock reader. |
| Filter NGS Named Objects events, Sulpha 11 | Live | `--event 5:1:3` retains the expected named sample and property. The request matches the stock serializer. |
| Filter NGS Message Log events, Sulpha 11 | Live | `--event 6:4:4` retains all five known phase messages and their selected text property. The request matches the stock serializer. |
| Apply a native event/property list before start, Sulpha 11 | Live | The recorder negotiates the selection before starting producers. The firmware selected the event but kept both fields. The host retained only the requested property. |
| Normal capture to a temporary file with real-time analysis, Sulpha 11–12 | Live | The DevKit verified 864 live typed events against the saved native SUL and ten NGS graph progress updates. Native saved-wire replay separately verifies 33 graph cursors and 440 PCM packets across two sinks for `--live-pcm-sink`. |
| Direct to Disk, Sulpha 12 | Live | `--record` stages native packets and publishes the recording. `--record-datastore` produces the final `.sulpha` directly through the recording command. |
| Circular Buffer with adjustable seconds retained, Sulpha 12 | Live | Retain the last two seconds with `--retain-seconds 2`. The named live capture writes 463 events and 11 initial nodes in a native snapshot. The stock reader matches all events, six seeks and both PCM hashes. Evidence `sulpha/capture-control-verification.dEneuk/live/retrieved/verification.json`. |
| Start Immediately on completion of setup, Sulpha 12 | Live | `--record` starts after HELO, profiles and the filter negotiation. |
| Remain connected after setup and start manually later, Sulpha 12 | Live | `--wait-start` pauses after negotiation. The DevKit fixture starts only after the operator sends Enter. |
| Monitor elapsed time and events during the capture, Sulpha 12 | Live | `--progress` emits elapsed time and event counts while the DevKit records. The same report carries requested live properties. |
| Stop at a host-selected duration | Live | `sulpha.py --record SOCK --seconds N` stops started agent tickets and performs the closing command. Checked fresh capture and native datastore conversion. |
| Stop on demand and retain the capture, Sulpha 12 | Live | Send `stop` with `--interactive`. The DevKit recording stops early and publishes the 218 retained events in a native datastore. |
| Save full analyzed capture as `.sulpha`, Sulpha 12 | Offline | `sulpha.py IN.sul --write-sulpha OUT.sulpha` writes v1.0.3. Original SDK Sulpha opened the authored artifact. |
| Save As a renamed or duplicated capture, Sulpha 6–7 | Offline | `--save-as FILE` creates a byte-identical native archive. Editing user bookmarks during the copy preserves the capture ID and all 639,115 event, index, profile and snapshot bytes in the 1,186-event fixture. |
| Save only a selected time interval, Sulpha 12 | Offline | `--save-as FILE --capture-range START:STOP` writes a stock starting snapshot, selected events and seek index. Stock deserialized all 28 starting nodes and read 275 events in the 1–2 s fixture, including the event that crosses the end. |
| Export analyzed capture as stock CSV, Sulpha 7, 12 | Offline | `sulpha.py INPUT --csv OUTPUT.csv` matches all 91,782 bytes of the stock export for the 633-event reference after normalizing the stock exporter host's LF to Windows CRLF. Evidence `sulpha/csv-stock.LGhtTi/verification.json`. |
| Open saved `.sulpha` for analysis, Sulpha 13 | Offline | `sulpha.py INPUT.sulpha` reads the embedded schema through `netfleece` and sequential events. Cross-checked stock readback and known saved files. |
| Import target-generated `.sul` when host communication was unavailable, Sulpha 5, 13 | Offline | `sulpha.py INPUT.sul` understands the native raw packets. The independent SDK file-writing API remains stock passthrough. |
| Analyze on capture stop/open with a cancellable progress indicator, Sulpha 13 | Offline | `--analysis-progress SECONDS` reports the parse or datastore-write progress and cancellation on stderr. The saved capture completes its selected graph query and 1,186-event datastore export. A cancelled CSV export leaves no destination file. |
| Set capture cache location, Sulpha 15 | Offline | `--cache-dir DIR` selects capture staging. The serialized replay verifies use and cleanup of that directory and publishes the completed file to a separate destination. |
| Direct file opening, Recent Files, toolbars, window layouts and Help/About, Sulpha 6–9, 14–15 | Excluded | Windows shell/GUI behavior. The corresponding file and configuration operations are listed independently. |

### Native Sulpha capture messages

These names and values are read from the installed `Sulpha_Comms.dll`
3.0.0.0 metadata. The SDK `BinarySerializer.Serialize` dispatch proves
which listed request kinds it actually emits. Stock protocol declarations
contain eleven request enumerants and twelve response enumerants.
[Managed metadata readback](/private/tmp/psp2-parity-gpu-audio.3BL7c8/managed-method-audit/metadata.txt)

| SDK request and wire opcode | Coverage | Linux equivalent and evidence |
|---|---|---|
| `StartHandshake` 97 | Live | `SulphaServer.record()` sends HELO on server ticket 0 and waits for the announcement. Captures six live NGS agents. |
| `Profile` 99, `DetailFlag.Detailed=1` | Live | `SulphaServer.record()` requests detailed profiles per chosen ticket, with the negotiation flag set. The resulting metadata drives typed capture. |
| `Profile` 99, `DetailFlag.Brief=0` | Live | `--profiles-only brief` matches the stock request and returns the fixture's GUID with an empty event catalog. |
| `Profile` 99 with negotiation disabled | Live | `--profiles-only detailed --no-negotiate` matches the stock request. The DevKit returns `negotiated=false` and all four event schemas for the selected agent. |
| `SetFilter` 101, all declared events/properties for an agent | Live | `SulphaServer.record()` constructs the filter from each returned profile. The typed device capture uses that full mask. |
| `SetFilter` 101 with selected event items | Live | The selected event mask matched stock serialization. The live API stream contained only SystemUpdate calls. |
| `SetFilter` 101 with selected property items | Live | The property request matches stock serialization. On the tested firmware the producer sent both fields, and the host projected the selected ReturnCode bytes. |
| `SetFilter` 101 with empty event/property lists | SDK limit | The tested 3.65 dispatcher rejects the stock empty event-list serialization because it requires the `0x31` event container. Empty property lists are accepted by the Rack device fixture. `--event 4:` keeps the selected PCM producer stopped. |
| `HandshakeComplete` 103 | Live | `record()` completes the schema/filter handshake before starting trace producers. |
| `TakeSnapshot` 105 | SDK limit | The stock serializer raises `NotImplementedException` and the 3.65 dispatcher lacks this operation. Normal `StartTracing` recovered the existing NGS graph in the late-attach fixture. |
| `StartTracing` 107 on an agent ticket | Live | `command(107, ticket)` is issued per selected ticket and checked before timing the raw recorder. |
| `StartTracing` on broadcast ticket 255 | SDK limit | The 3.65 broadcast branch at `0x810062f0` enumerates tickets and returns `0x804d0102` when eligible agents are present, without invoking the agent handlers. Linux uses the verified per-agent start path. |
| `TakeSnapshotAndTracing` 109 | SDK limit | The stock serializer rejects the enumerated request. The verified `StartTracing` path acquires existing NGS state and subsequent events. |
| `StopTracing` 111 | Live | `record()` sends the operation for each started agent and consumes the acknowledgements. |
| `Status` 113 | SDK limit | Linux encodes the optional status value in the stock format. The 3.65 dispatcher has no reply path. The live zero-status probe received no reply and preserved its profiles and raw packets. |
| `SessionEnd` 115 | Live | `command(115, reply=False)` is the normal device-tested close. The 3.65 wire dispatcher enters connection state 7 and does not write a normal close reply. |
| `Command` 116 carrying a registered agent command | Live | `--profiles-only detailed --command TICKET:ID` resolves the advertised command and encodes its inputs. The DevKit read-only callback receives the exact witness value through the stock-matched packet. An unavailable profile is rejected before sending. |
| `Command` field encodings for signed 8/16/64-bit, float and double | SDK limit | The tested stock command writer throws for those input field types. The event decoder has a distinct path for recorded numeric fields. |

| SDK response and wire opcode | Coverage | Linux equivalent and evidence |
|---|---|---|
| `StartHandshake` 98 | Live | `--profiles-only` reports the negotiated protocol and server versions with the selected tickets. Both Brief and Detailed fixtures verify the native reply. |
| `Profile` 100 | Live | `profile()` decodes agent, event and property catalogs. Raw/full Linux–SDK event comparisons use these profiles. |
| `SetFilter` 102 | Live | `command()` checks the result and matching ticket/request ID for the full-list fixture path. |
| `HandshakeComplete` 104 | Live | `command()` waits for the acknowledged setup transition before starting trace. |
| `StartTracing` 108 | Live | The response is consumed per agent by normal timed capture. |
| `TakeSnapshotAndTracing` 110 | SDK limit | The stock enum names the response, but the request is rejected by its serializer and the 3.65 dispatcher has no reply path. |
| `StopTracing` 112 | Live | `record()` receives the acknowledgement for each stopped ticket. |
| `Status` 114 | SDK limit | The profile-only reader can preserve returned status attributes. The inspected 3.65 dispatcher does not emit this reply, and the live probe reports `status_reply_received=false`. |
| `SessionEndNotification` 116 | Offline | A server-channel notice ends collection and is decoded as `session_end`. The wire fixture verifies asynchronous handling even when the request ID differs from the outstanding command. |
| `InvalidRequest` 118 | Offline | `SulphaServer.command()` converts a matching agent error response into a rejection. The wire fixture preserves the connection state. |
| `EventNotification` 120 | Live | `capture()` decodes typed events, sparse node updates and deletions. The native writer/readback matched the captured event stream. |
| `SetBookmarkNotification` 122 | Live | Decode both the SDK host ID tag and the device file writer’s typed tag. Preserve all five names and IDs from the standalone recorder in the listing and conversion. |

### Sulpha event property kinds

The native event schema has fifteen declared `PropertyValueType` values.
Where the encodings share implementation, the row enumerates them.
The recorder stores non-event protocol fields and the original bytes.

| SDK property kinds | Coverage | Linux equivalent and evidence |
|---|---|---|
| `UInt8`, `UInt16`, `UInt32`, `UInt64` (1, 2, 3, 4) | Offline | `typed_value()` and `datastore_properties()` handle each unsigned width. The stock datatype metadata controls the conversion. |
| `Int8`, `Int16`, `Int32`, `Int64` (129–132) | Offline | Signed integer fields are sign-extended by the native width. Tested typed event transport and datastore support vary with captured fields. |
| `Float` and `Double` (7, 8) | Offline | Native event reader and datastore converter preserve their binary32/binary64 values. Command-side support is a separate SDK limit. |
| `Utf8` (142) | Offline | Text fields decode in `sulpha.py` and are saved as .NET strings in the authored datastore. The stock comparison checks named trace messages. |
| `Dump` (254) | Offline | Binary payload is retained and length-checked. The PCM recordings establish byte-identical `byte[]` data. |
| `Node` (141) | Offline | `--node-references` resolves typed values against captured node lifetimes across all profiles. Compare 253 references in 247 events from both raw and native datastore captures. A fixture verifies references to a generic node before and after destruction. |
| `Timestamp` (255) | Offline | `typed_value()` and `datastore_properties()` preserve the 64-bit value. Datastore timing and event order were checked on saved captures. |
| `Unknown` (0) | SDK limit | Stock metadata marks this as unknown. Raw data remain available. There is no general typed value semantics for this kind. |

### Sulpha Runtime and NGS trace-agent entry points

The historical live routing fixture directly calls native initialization and
shutdown APIs. SDK calls below run inside the instrumented title. The Linux
host operates the capture side of that runtime. [Live NGS routing verification](/Volumes/data/Documents/Codex/2026-11-18/razor-audit/sdk-parity-evidence.VyfuVH/sulpha/ngs-graph.fG3E8A/verification.json)

| SDK operation and source | Coverage | Linux path and evidence |
|---|---|---|
| `sceSulphaNetworkInit`, `sulpha.h` | Live | Native passthrough in `routes.c`. The host reads its Sulpha server through the debug host. This does not establish a separate direct-IP Sulpha transport. |
| `sceSulphaNetworkShutdown`, `sulpha.h` | Live | Native passthrough at fixture teardown after removing nodes. |
| `sceSulphaGetDefaultConfig`, `sulpha.h` | Live | Fixture uses native default initialization, with the title's config available to the SDK server. |
| `sceSulphaGetNeededMemory`, `sulpha.h` | Live | Fixture allocates the size reported by the SDK runtime before init. |
| `sceSulphaInit`, `sulpha.h` | Live | Fixture starts the native Sulpha server and the host captures its profiles/events. |
| `sceSulphaUpdate`, `sulpha.h` | Live | Fixture pumps updates while rendering audio and generating events. |
| `sceSulphaShutdown`, `sulpha.h` | Live | Native fixture calls shutdown after the traced workload. |
| `sceSulphaFileConnect`, `sulpha.h` | Live | A title records 551,608 native bytes to host0 using native file mode. The Linux importer processes the file directly. |
| `sceSulphaFileDisconnect`, `sulpha.h` | Live | The title disconnects the native file and exits successfully. The captured file imports and converts to 1,186 native datastore events. |
| `sceSulphaSetBookmark`, `sulpha.h` | Live | List all five device-emitted IDs 0x1234 through 0x1238 with the matching phase names and timestamps. |
| `sceSulphaNgsGetDefaultConfig`, `ngs/sulpha_ngs.h` | Live | The device fixture obtains defaults before allocating the trace agent. |
| `sceSulphaNgsGetNeededMemory`, `ngs/sulpha_ngs.h` | Live | Fixture uses native size calculation including trace and naming capacities. |
| `sceSulphaNgsInit`, `ngs/sulpha_ngs.h` | Live | Agent initialized in the verified fixture and its raw records decoded. |
| `sceSulphaNgsShutdown`, `ngs/sulpha_ngs.h` | Live | Verified fixture tears down NGS and recorder nodes. |
| `sceSulphaNgsSetSynthName`, `ngs/sulpha_ngs.h` | Live | Native fixture names the synth and the host retains the node properties. |
| `sceSulphaNgsSetRackName`, `ngs/sulpha_ngs.h` | Live | Native fixture names the racks. `--ngs` reconstructs their properties and parent relationships. |
| `sceSulphaNgsSetVoiceName`, `ngs/sulpha_ngs.h` | Live | Native fixture names voices. `--ngs` retains the names, IDs and transitions. |
| `sceSulphaNgsSetSampleName`, `ngs/sulpha_ngs.h` | Live | Resolve the registered Named fixture tone to its 512-byte active PCM buffer in a real native file capture. |
| `sceSulphaNgsTrace`, `ngs/sulpha_ngs.h` | Live | Fixture emits named phase trace messages. Typed raw decoding and SDK datastore write preserve the fields. |
| Configure title notification callback and allocated bookmark slots, `SceSulphaConfig` | Live | `devkit/sulpha_title.h` exposes the native VitaSDK ABI. The DevKit fixture got one callback with a null argument, measured the 156-byte slot stride, filled both slots and reused one after update. Linux recovered all three accepted bookmarks. Generic port 46011 still uses native DECI4p `0x2a000`. |

### Sulpha datasets, querying and audio export

| SDK operation and source | Coverage | Linux operation and evidence |
|---|---|---|
| Read native raw `SULP` v1000 messages, Sulpha 13 | Offline | `sulpha.py capture()` reads framed packets and schema definitions. Fixture and device recordings checked. |
| Decode native typed agent, event and property catalogs, Sulpha 5, 11, 24 | Offline | `profile()`, `capture()` and `datastore_profiles()` retain native IDs, names and basic types. The SDK native read check covers 5,399 property values. |
| Include command/profile metadata, event flags, defaults and string tables, native 1.0.3 registry | Offline | `sulpha_datastore.py registry()` writes these from captured wire profiles. Native reference catalog matched after NRBF null-run normalization. The lightweight JSON view shows a subset. |
| Open `.sulpha` without its original raw file, Sulpha 13 | Offline | The embedded DataStore 1.0.3 catalog is parsed with optional `netfleece`, without constructing SDK objects. `--schema-raw` can supply profiles separately. |
| Preserve timestamped node create/update/destroy, Sulpha 4, 16–18 | Offline | `capture()`, `datastore()` and `write_datastore()` preserve event and node-state fields. SDK match confirmed 1,186 fresh authored events. |
| Write a native time-seek table | Offline | `write_datastore()` writes the native event-offset index. Saved stock reference event and seek sections were byte-identical. The original SDK reader seeks through the actual device capture. |
| Seek in the native input by timestamp/index using its seek table, Sulpha 13 | Offline | `--from-time` and `--event-start` validate and use the native seek table. Seven stock timestamp seeks matched 4,820 selected records. Linux also returns the final stored record after a seek. |
| Load historical/alternate `.sulpha` datastore versions, Sulpha 13 | SDK limit | The shipped reader requires DataStore 1.0.3. Native header checks accept 1.0.3 and reject 1.0.0, 1.0.2, 1.0.4 and 2.0.0. |
| Step backward or forward by one event, Sulpha 7, 13 | Offline | `--step next` and `--step previous` accept an event index or time cursor. Saved-capture comparisons cover equal timestamps and capture boundaries. |
| Step backward or forward by selected event type, Sulpha 7 | Offline | `--step-kind current` follows the event profile at the current cursor. An explicit agent and event ID selects another profile. Match the stock cursor and filter rules across the saved captures. |
| Skip to beginning or end of capture, Sulpha 7, 13 | Offline | `--ngs --at-event 0` and `--ngs` at the last event reconstruct both endpoint states. |
| Navigate by slider time and select a time interval, Sulpha 13 | Offline | `--at-time` selects NGS state, `--from-time` selects the first event and `--capture-range` saves a selected interval. Verified live state on a named PCM fixture and offline range/seek behavior with the stock reader. |
| Play/pause recorded event history at capture-time pace, Sulpha 13 | Offline | `--play` emits paced JSONL from an event index or elapsed capture time. `--play-control` accepts pause, resume and quit via stdin. Verify 44 cursor rows and the unchanged 275-row default playback. |
| Add a user bookmark during capture, Sulpha 14 | Live | With `--interactive --record-datastore`, enter `bookmark NAME` on stdin. The saved DevKit archive contains the expected name and target timestamp. |
| Add a user bookmark after capture, Sulpha 14 | Offline | `--save-as --add-bookmark` rewrites the bookmark table. The stock reader accepts the edited capture and reads its original 633 events. |
| Edit a user bookmark, Sulpha 14 | Offline | `--save-as --rename-bookmark` changes the selected user bookmark. The native reader verifies the edited name. |
| Delete one or all user bookmarks, Sulpha 7, 14 | Offline | `--save-as --delete-bookmark` and `--clear-bookmarks` remove the selected entries in a copy. The stock reader checks deletion and clearing. |
| List and preserve target/server bookmarks, Sulpha 14, 27 | Live | `--bookmarks` lists the five device-emitted names, timestamps and IDs. Native datastore conversion preserves the bookmark ID as a typed property. |
| Edit or delete a server bookmark, Sulpha 14 | SDK limit | The native tool treats them as immutable. Any future Linux editor should represent that distinction. |
| Navigate to next, previous or named bookmark, Sulpha 7, 14 | Offline | `--bookmark-step next` or `--bookmark-step previous` with `--from-bookmark INDEX` matches 14 stock adjacent-row selections, including equal timestamps and endpoints. `--bookmark-name` queries names and elapsed-time controls compare integer capture ticks. |
| List the Synth Explorer signal chain for a chosen event, Sulpha 16–17 | Offline | `sulpha.py --ngs --at-event N` shows synth, rack, voice, module, patch and PCM nodes. Stock archive and raw graph matched at all 633 saved event positions. |
| Query synth configuration and active patch edges, Sulpha 4, 17 | Offline | `--ngs` outputs per-node properties and `ngs_routes()` resolves a patch using destination voice instance within the source synth. Live toggle/disconnect/switch fixture checked. |
| Query rack voice index, name and playing/paused/stopping state, Sulpha 17 | Offline | Graph output includes per-node identity/name and active/pause fields. Device test verifies pause, resume and re-route states. |
| Query the current playing buffer and byte position, Sulpha 17–18 | Live | `--ngs --at-time .3 --pcm-playback` reports buffer 0, 512 bytes, byte position 0 and loop count 12 for the active fixture tone. |
| Resolve the current named sample at a voice buffer position, Sulpha 18 | Live | The active buffer address and extent match the Named fixture tone record from the DevKit capture. |
| Read output voice level in dB, Sulpha 18 | Offline | `--pcm-levels --voice NODE --pcm-at SECONDS` matches 212 stock channel values from saved captures and 494 more across long-duration signed 16-bit PCM fixtures. Verify stock analysis blocks and the window edges at 120, 600 and 1,800 seconds. |
| List a voice's modules and parameter counts, Sulpha 18 | Offline | `--ngs` exports module nodes beneath their voices and the properties present at the chosen event. |
| Show module parameter value, change history and bypass state, Sulpha 18, 24 | Offline | `--history NODE:PROPERTY` retains typed scalar values with stock creation and teardown points. Compare 2,151 points across 1,149 histories and use the native `BypassFlag` property. Host-dependent DateTime defaults are omitted. |
| Hide inactive voices and bypassed modules, Sulpha 16 | Offline | `--ngs --hide-inactive-items` matches the stock combined filter at the chosen cursor. Verify 2,105 activity/bypass values and 537 trees across saved raw, full and selected native captures. |
| Watch two nodes independently during save/playback, Sulpha 16, 19 | Excluded | GUI watches and change indicators. Snapshot query and node property gaps are tracked independently. |
| Show a selected object's typed properties, Sulpha 16, 24 | Offline | `--ngs --at-event N` shows the current accumulated property set by node and event position. |
| Show the SDK's property category, help text and ranges, Sulpha 24 | Offline | `--schema AGENT:EVENT:PROPERTY` accepts IDs or exact names. It reports the agent and event context, descriptions, captured metadata and stock numeric analysis bounds. The adapter matches all 488 numeric profiles in each of three fixture cases. |
| Show a separate active voice timeline with start/end of activity, Sulpha 20–21 | Offline | `--voice-timeline` lists active, paused and routed intervals. The native raw and stock archive agree at both route boundaries and the interior pause/resume. A second fixture links the active span to its named sample. |
| Decode NGS call log timestamp, call name, all parameters and return, Sulpha 21 | Offline | `sulpha.py INPUT --call-log` emits typed event rows with `ReturnCode`. `--format-calls` includes the SDK's plain signature and formatted return. The detached stock reader matches 459 calls from two DevKit captures through both raw and `.sulpha` input. Evidence `sulpha/call-signature-display.zKhg0c/verification.json`. |
| Follow an event's NGS handle to the corresponding object at that time, Sulpha 21 | Offline | `--call-log --resolve-handles` resolves typed arguments against captured node lifetimes. Saved pause/resume calls link to Player node 5, and release calls link to their recorded synth and patch objects. |
| Filter Call Log by event category or selected call type and clear filters, Sulpha 22–23 | Offline | `--call-log --log-type NAME` selects call events. Stock matches all 251 native calls, the 220 `SystemUpdate` rows and the cleared filter result by exact event index. |
| Filter Call Log to errors and count filtered calls, Sulpha 22–23 | Offline | `--errors-only` combines with type selection. The stock differential verifies a negative failure, a positive return and the same count after clearing filters. |
| Filter Call Log by any matching handle argument, Sulpha 23 | Offline | `--call-log --handle ID` checks typed native handle arguments. Stock matches all six selected native rows and eight rows in the augmented fixture. |
| Read chronological application trace log and severity fields, Sulpha 23–24 | Offline | `--trace-log` reports typed messages at their capture times. All five native Info rows and a synthetic Warning are checked against the stock filter. |
| Filter Trace Log by message type and clear filters, Sulpha 24 | Offline | `--trace-log --log-type NAME` selects severity. The original SDK agrees on Info, Warning and cleared selections by exact event index. |
| Read Sulpha's own capture/open/warning/error output, Sulpha 24 | Offline | `--output-log` records capture and open lifecycle messages with the SDK's Error, Warning and Info types. `--output-type` filters those categories. Offline checks cover valid open, invalid input and cancellation. |
| Select one recorded PCM bus or sink, Sulpha 20 | Offline | `--sink ID --node ID` picks the bus according to `PCM Sink Register` and data updates. Two verified named fixture buses. |
| Select a raw PCM property by agent/event/property, Sulpha 20 and native protocol | Offline | `--pcm AGENT:EVENT:PROPERTY --wav FILE` extracts the captured bytes using property IDs. |
| Save recorded bus audio to WAV, Sulpha 20 | Offline | `--sink ... --wav OUT.wav` reads the recorded PCM metadata, with `--rate`, `--channels` and `--sample-bytes` overrides. Two 56,320-frame 48 kHz stereo exports matched the captured sample bytes. |
| Export a selected PCM time range, Sulpha 12, 20 | Offline | `--pcm-selection START:STOP --pcm-raw FILE` reproduces stock whole-packet export. The comparison matches 59,392 bytes per bus and a separate 1,024-byte crossing packet. `--pcm-range` also supports sample-exact capture-clock WAV clips. |
| View/render a time-domain waveform for the selected bus, Sulpha 20 | Offline | `--waveform-columns N --pcm-range START:STOP` exports stereo extrema on the capture clock. Match 972 boundaries and extrema to the original SDK tree across native buses, silence and edge impulses. |
| Open captured audio in a preferred external editor, Sulpha 15, 20 | Excluded | Windows editor launching and preference UI. WAV is the portable output. |
| Plot the latest data during capture with bounded sampling, Sulpha 25 | Live | `--live-channel` emits selected property values at a 10 Hz default interval. The DevKit reports LoopCount 4, 10, 16, 21 and 27 before the manual stop. |
| Plot full recorded value transitions during analysis, Sulpha 25–26 | Offline | `--history` reports the value transitions. The stock plot comparator matches all 187 retained PCM LoopCount rows. |
| Add/remove multiple independent parameter plots and display current values, Sulpha 26 | Offline | Give one `--history NODE:PROPERTY` per channel and use `--at-time` or `--at-event` for all channels at one cursor. Six saved cursors match 76 stock current values and 422 history points across 18 selected channels. Display colors, layout and zoom are excluded. |
| Export selected plot data to CSV, Sulpha 26 | Offline | `--history NODE:PROPERTY --plot-csv` produces 187 loop-count rows and 2,695 bytes identical to the stock plot exporter. |
