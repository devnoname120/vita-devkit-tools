# AGENTS.md

Use this guide to launch, debug and profile VitaSDK applications. The Python host
commands run on Linux, macOS and Windows. The automated sessions below use Linux
with Bash, GNU coreutils and `lsusb`. CFI unwinding needs elfutils `libdw`. HDMI
and audio capture need a capture card, `ffmpeg` and `arecord` on the DevKit host.

## Start a performance investigation

- [Find the command by question or capture type](docs/performance.md).
  Check the saved files before starting another device run. Verify the PID,
  scene and output freshness. Keep release timing separate from profiler runs.
- For [mach-o-vita and .so loaders](docs/guest-profiling.md), identify the
  loader and guest execution ranges separately. Check guest hit coverage
  before ranking functions. The module list can omit a manually loaded image.
- [Follow a worked investigation](docs/performance-cookbook.md) for slow
  frames, CPU hotspots, waits, GPU load or a build comparison. For a CPU
  RZR, start with `vita-analyze occam capture.rzr --summary`. Reuse the
  returned frame bounds with `--range START:STOP` in capture ticks. If the
  frame list is empty, use the scheduler or marker timeline.
- [Reuse the Python readers](docs/analysis-api.md) for custom queries.
  Keep title-specific markers and workload checks in the port. Report
  missing data and the time basis alongside any timing conclusion.
- [Test the potential gain](docs/performance-cookbook.md#test-the-potential-gain)
  before a costly rewrite. Check the same route with normal visuals after
  the change. Track simulation advance, displayed cadence and input latency
  separately when changing a frame limiter, thread layout or queue depth.
- For [profile-guided optimization](pgo/README.md), collect on representative
  scenes. Time the optimized release separately from the training build.

## Start from a checkout

Run these from the repository root. The dump parsers are Git submodules.

```sh
git submodule update --init --recursive
uv sync
uv run vita-devkit doctor
uv run vita-devkit list
```

Activate the checkout environment (`source .venv/bin/activate` in Bash) for the
`python3` and shell examples below. Use `vita-devkit` for a DevKit, `vita-retail`
for [a configured retail Vita](RETAIL.md) and `vita-analyze` for saved captures.
Use `vita-devkit doctor --usb` to check the host and USB enumeration. On retail,
`vita-retail doctor --device --json` checks boot and registration evidence.
Release its managed host with `vita-retail stop` before starting a session. See the [DevKit SDK inventory](razor/parity/README.md)
and [retail hardware results](RETAIL.md#status) for their different test coverage.

## Tools by step

| Step | Tool | Example |
|---|---|---|
| Power the Vita on, off, cycle; log the consoles | `devkit/devkit_console.py` | (inside `session.sh`) |
| Serve `host0:`, launch and kill apps, input, a socket for the rest | `devkit/deci4p_host.py` | (inside `session.sh`) |
| Commands to that socket from the shell | `devkit/psp2_input.py` | |
| One boot with timed actions and cleanup | `devkit/session.sh` | `examples/call-stacks.sh` |
| Install a VPK | `vita-devkit promote`, `vita-retail promote`, `devkit/vpk_promoter/` | `examples/install-and-run.sh` |
| Screenshots: HDMI or the framebuffer | `session.sh` `GRAB=`, `devkit/vcp_capture.py` | `examples/install-and-run.sh` |
| CPU, selected cores across processes, kernel and syscalls | `profile/sampler/`, `profile/psp2prof.py`, `profile/perf_data.py` | `examples/cpu-profile.sh` |
| CPU, one process: flat and call stacks | `profile/vita_prof.py`, `profile/unwind_snapshots.py`, `profile/leaf_callers.py`, `profile/perf_data.py` | `examples/call-stacks.sh` |
| Waits, PMU and sampled stacks | `vita-analyze waits`, `pmu`, `unwind` | [CPU profiling](#5-profile-the-cpu) |
| DevKit CPU PA/PTM traces | `razor/pamp.py`, `vita-analyze pft`, `vita-analyze occam` | [Razor CPU guide](razor/README.md#capture-and-decode-cpu-trace) |
| Perfetto, Speedscope, Firefox Profiler | `vita-analyze pftrace`, `vita-analyze flamegraph` | [Analysis](#8-analyze) |
| GPU | `razor/recorder/`, `razor/rzlv.py`, `razor/sgx_capture.py` | `examples/razor.sh` |
| Crashes | `psp2_input.py ... pdump`, `vita-analyze core` (`third_party/psp2_core_parse`), `vita-analyze gpucrash` (`third_party/psp2_gpucrash_parse`) | `examples/core-dump.sh` |
| Retail files, resets, reports and uninstall over USB | `vita-retail` or `devkit/retail_vita.sh` | [Retail workflow](RETAIL.md#running-the-tools) |

Names used below:

- `HOST0`: the host directory served as `host0:`, always an absolute path (see Rules).
- `TITLEID`: the app's title ID, nine capitals and digits such as `ABCD00001`.
- `APP.elf`: the unstripped ELF of the build that runs.
- `OUT`: a session's output directory (`session.sh`'s `OUT=`).
- `$TOOLS`: this repo's root.

## How a session runs

A session is one boot of the DevKit, and `devkit/session.sh SECONDS LAUNCH...` runs it:

```
power cycle ─▶ launch 1 ─▶ timed GRAB / AUDIO / PRESS / RUN ─▶ kill ─▶ launch 2 ... ─▶ power off
     │                                    │
     ▼                                    ▼
OUT/console.log, OUT/deci4p.log      OUT/launch-N/, HOST0/psp2prof/, HOST0/*.rzlv
```

1. `devkit_console.py --power cycle` through the CP board (the mini-USB port, `054c:0432`);
   the Vita's own USB port (`054c:04cd`) drops and comes back once VitaOS is up.
2. `devkit_console.py --follow` logs the consoles; `deci4p_host.py --usb` serves `HOST0` and
   opens the control socket (`$SOCK`).
3. Each `LAUNCH` (a `host0:` path with its arguments, or an installed `TITLEID`) is started
   over LOADP, the timed actions run T seconds after it, and after `SECONDS` it is killed.
4. The Vita is powered off, also on Ctrl-C, a `STOP` match or a refused launch.

**Retail:** `RETAIL=1`. Step 1 is a Syscon cold reset through retail-cp over the Vita's USB
port (`NORESET=1` keeps the running boot), step 2 has no CP console (the console is
`OUT/tty.log`), launches wait until LOADP is announced, and step 4 leaves the Vita on.

Plan the launch and measurement windows before booting. Timed actions run for
each launch. `LAST_EVENT_TIMEOUT=SECONDS` can end a launch after a period without
console or loader activity. A quiet application may still be running.

## Rules

- **Measure the cost of instrumentation.** Reproduce the scene with logging
  off or reduced. Clock reads in a draw loop, TTY backpressure and in-window
  file writes can create the stall under investigation. Keep short summaries
  in memory and flush after the timed window. [Stall runbook](docs/performance-cookbook.md#catch-a-first-use-stall)
- **One owner.** Only one session drives the DevKit at a time. Two `deci4p_host.py` on the
  same link, or a second `session.sh`, break both. Reuse the running host's socket.
  After managed retail file or reset commands, run `vita-retail stop` with the same
  `--work` directory before starting a separate session.
- **Always power off.** Ctrl-C `session.sh` (or kill the PID in `OUT/session.pid`); it powers
  the Vita off. Never leave the Vita on a static screen while you work something out: the
  OLED burns in. Power off and relaunch later.
  **Retail:** `session.sh` leaves the Vita on; reset it for a fresh boot instead
  (`retail_vita.sh reset`).
- **Small register snapshots.** With `vita_prof.py --registers` pass `--stack-bytes 2048`
  (the tool's default is 8192; stay at 4096 or below), and keep `--stack-depth` at 0, 8 at
  most. Larger stack copies and deeper USTACK walks overrun the stack and freeze the whole
  console. A thread that runs near its stack top needs 1024.
- **The exact ELF.** The profilers need the unstripped ELF of the same build as the
  `eboot.bin` that ran. Keep it beside the run. The DTrace `--info` unwinder checks
  the recorded ELF hash. A `.p2pf` file carries no independent ELF hash, so record
  the matching build yourself.
- **Absolute paths.** `RUN=` commands run inside `OUT/launch-N/`: a relative `HOST0` or ELF
  path there points nowhere. The examples take `HOST0` from their first argument, so give
  them an absolute one.
- **Short socket paths.** Keep Unix socket paths under 100 characters.
  `session.sh` uses `$XDG_RUNTIME_DIR` or falls back to `/tmp`.
- **Console first.** When the app dies, hangs or a profile comes back empty, read
  `OUT/console.log` and `OUT/tty.log` before anything else (see Crashes).

## Once per DevKit

- **Setup the tools were tested with:** firmware 3.65 with Ensō and taiHEN, unsafe homebrew
  enabled. psp2prof depends on 3.65's kernel layout.
- **Connections.** `session.sh` uses both the CP board's mini-USB and the Vita's USB
  port. Only `GRAB` and `AUDIO` need HDMI capture. Keep Sony Target Manager
  disconnected from the same target.
- **Permissions:** Linux needs read/write access to `054c:0432` and `054c:04cd` (the udev
  rule is in `devkit_console.py`'s header). `python3 devkit/devkit_console.py --state` checks
  the CP link.
- **Capture card:** `session.sh` grabs from `CAPDEV` (a V4L2 device that delivers MJPEG
  1280x720 at 60 fps) and records audio from `AUDDEV` (an ALSA device, 48 kHz stereo). Set
  both for your card, `CAPDEV` by its stable `/dev/v4l/by-id/...` path: a `/dev/videoN`
  number can belong to another camera and changes between boots.
- **psp2prof:** build and install it once. The first half of `examples/cpu-profile.sh` builds
  `profile/sampler` (`psp2prof.vpk`, title `PSP2PROF0`) and `devkit/vpk_promoter`, and
  installs the VPK. It has to be installed: taiHEN gives the kernel-module load only to
  installed unsafe apps, not to a SELF launched from `host0:`. To install without
  a template, build the VPK and use the appropriate `promote` command in step 1
  with `build/psp2prof/psp2prof.vpk`.
- **Recommended `deci4p-unlock`:** `deci4p-unlock/` (formerly `rdrfp-unlock`) builds
  `deci4p_unlock.skprx` to unlock all 16 RDRFP partitions (`ur0:`, `os0:`, `vs0:`, …),
  non-debuggable LOADP/DBGP targets, and kernel DTrace across DevKit firmware 3.50–4.00.
  Install with `vita-devkit plugin install deci4p-unlock/build/deci4p_unlock.skprx --reboot`
  (works even with HENkaku Unsafe Homebrew disabled). On a retail Vita, copying
  `deci4p_unlock.skprx` to `ur0:tai/` is enough — `retail-cp` auto-loads it after starting
  the ported DECI4p services.

## Once per retail Vita

- **Install retail-cp** following the [retail prerequisites and setup](README.md#retail-vita).
  The first copy needs VitaShell or FTP; from then on `devkit/retail_vita.sh put FILE PATH`
  copies over USB.
- Connect the normal Vita USB port with read/write access to `054c:04cd`. Check
  [the boot report and USB owner](RETAIL.md#running-the-tools). A successful
  reconnect alone does not confirm that DTrace or the Performance Analyzer started.
- **psp2prof** installs the same way as on a DevKit (`examples/cpu-profile.sh`, `RETAIL=1`).
- **Razor snapshots** need an fSELF of the decrypted `librazorcapture_es4` in `ur0:data/`
  (`razor/recorder/razor.h`).

## The session step by step

### 1. Stage HOST0

`HOST0` holds what the app reads from `host0:`: its `eboot.bin`, data and config files. The
Vita can't reach outside it (`..` is refused).

```
HOST0=$PWD/host0
mkdir -p "$HOST0/app" runs
cp build/eboot.bin "$HOST0/app/"
cp build/APP.elf runs/APP.elf          # the ELF of this exact build
```

For a VPK or unpacked app directory, use one of these commands with a powered
target and a free USB link. Supply `--socket "$SOCK"` to reuse an existing host.

```sh
vita-devkit promote APP.vpk
vita-retail promote APP.vpk
```

The command builds the promoter when VitaSDK and CMake are available, or accepts
an existing binary via `--promoter FILE`. Add `--launch` to start the installed title. The staging tool
keeps an existing `sce_sys/package/head.bin` by default and generates one if
absent. `--head-template` is optional. The example scripts
`examples/install-and-run.sh APP.vpk VITASHELL_HEAD_BIN TITLEID` and
`examples/cpu-profile.sh` still take an explicit template argument.

To install and run inside a Linux session, stage into a fresh directory with
the built promoter. Replace `TITLEID` with the package's title ID.

```sh
python3 devkit/vpk_promoter/stage.py --vpk APP.vpk \
    --promoter build/promoter/promoter.bin --out "$PWD/host0-install"
HOST0="$PWD/host0-install" OUT=runs/install INSTALL=1 devkit/session.sh 60 TITLEID
```

Add `RETAIL=1` to the session command for retail. The session waits for
`[vpk-promoter] promote: 0x00000000` before continuing.

### 2. Power cycle

`session.sh` does it. By hand:

```
python3 devkit/devkit_console.py --state                    # state on, off or standby
python3 devkit/devkit_console.py --power cycle --timeout 5  # off, then on
python3 devkit/devkit_console.py --power on --timeout 5     # when cycle is refused (0x2007): it was off
```

Each request prints its status: `accepted`, or why it was refused (`0x2007` wrong power
state, `0x2011` the Syscon link is gated, `0x2014` the Vita holds the power lock).
`[POWER]` lines in the console show the CP's power events.

**Retail.** Use `vita-retail reset` to request a Syscon cold reset. Inspect
`vita-retail get ur0:data/retail-debug/cp.txt` and then run `vita-retail stop`
before using a standalone host. `RETAIL=1` sessions reset automatically unless
`NORESET=1` is set.

### 3. Launch

```
HOST0=$HOST0 OUT=runs/look GRAB="30 60" STOP='assert' \
    devkit/session.sh 90 "host0:/app/eboot.bin -titleid TITLEID"
```

- Each `LAUNCH` argument is one app, run in order in the same boot, with its own
  `OUT/launch-N/`. An installed title launches by its ID: `devkit/session.sh 90 TITLEID`.
- `-titleid` names what to kill at the end (or set `KILL=TITLEID`).
- A launch ends early when its process exits, or when a console line matches `STOP`, which
  also forces the Vita off.
- `session.sh` prints the `LOADP reply` line: `result 0x0 (ok)` with a pid is a started
  process; anything else is a refused launch, with the reason in brackets.

For interactive work (look, poke, decide), run the pieces by hand:

```
RUN=$PWD/runs/manual; SOCK=${XDG_RUNTIME_DIR:-/tmp}/psp2.sock; mkdir -p "$RUN"
python3 devkit/devkit_console.py --log $RUN/cp-console.log --follow --timeout 86400 > /dev/null &
python3 devkit/deci4p_host.py --usb --host0 $HOST0 --control $SOCK --log-dir $RUN &
python3 devkit/psp2_input.py $SOCK launch host0:/app/eboot.bin -titleid TITLEID
python3 devkit/psp2_input.py $SOCK launchstatus      # ok loadp open ... last pid 0x... running
# ... input, profilers, screenshots ...
python3 devkit/psp2_input.py $SOCK kill TITLEID
kill %2 %1                                           # the stand-in, then the console
python3 devkit/devkit_console.py --power off --wait off --timeout 15 ||
    python3 devkit/devkit_console.py --power force-off --wait off --timeout 10
```

- `launch` goes through SceAppMgr, as the shell does. `spawn PATH` starts a bare process.
- `moduleload PID PATH`, `modulestart`, `modulestop` and `moduleunload` load a module into a
  running process.
- LOADP takes one request at a time; the stand-in queues the rest and sends them once LOADP
  is open, so a launch sent early waits instead of failing.
- With no command on its command line, `psp2_input.py` reads one command per line from
  stdin.
- **Retail:** leave out the `devkit_console.py --follow` line (the console arrives in
  `$RUN/tty.log`) and the power-off at the end; the Vita stays on.

### 4. Drive and watch

Input goes through `psp2_input.py SOCKET COMMAND`, or timed through `session.sh`'s
`PRESS="35=press circle;40=press cross"`:

| Command | Use |
|---|---|
| `press circle`, `press up 0.2` | Tap a button (seconds optional; default 0.5) |
| `buttons l+r` / `release` | Hold exactly these until changed / let everything go |
| `pad BUTTONS LX LY RX RY` | Buttons and both sticks, axes 0..255, 128 leaves an axis alone: `pad 0 128 0 128 128` holds the left stick up |
| `touch X Y` / `untouch` | One front-panel contact, 0..959 by 0..543 |
| `status` | What is held now |

- Button names are `select`, `start`, the D-pad's `up`, `right`, `down` and `left`, `l`,
  `r`, `l2`, `r2`, `l3`, `r3`, the face buttons `triangle`, `circle`, `cross` and `square`,
  and `ps`, `volup` and `voldown`. Join several with `+`.
- `pad` sends the axes in both halves of the record, so apps that sample in
  `SCE_CTRL_MODE_ANALOG_WIDE` see them too.
- A button held on the real pad can't be cleared from the host.
- Check with a grab that the input did what you expected before profiling on it.

Pictures and sound:

- `GRAB="T..."`: an HDMI frame `grab-T.png` T seconds after the launch (the capture's first
  frames are stale; `session.sh` keeps the 11th).
- `AUDIO="T SECS"`: HDMI audio `audio-T.wav`.
- `RUN='40=python3 $TOOLS/devkit/vcp_capture.py --socket $SOCK screen.png'`: VitaOS's own
  framebuffer, no capture card needed. `--selector 0` is the app's frame and `1` the shell's;
  by default it tries 0, then 1. Outside a session it opens its own link
  (`--transport vita` or `cp`).

Text:

- `OUT/console.log` (host timestamps) prefixes each line with its channel: `[CP]` the CP board
  and the Vita's UART, `[TTYn]` the OS's TTY channels, `[KTTY0]`..`[KTTY3]` the kernel's
  per-core consoles, `[POWER]` power events.
- `OUT/tty.log` has the kernel's console writes and each process's output, one
  `[TTYPn PID]` prefix per line: the app's own `printf` output is here.

### 5. Profile the CPU

| Question | Tools | Output |
|---|---|---|
| Where do the selected cores spend time across processes and kernel syscalls? | `psp2prof.py` (launch `PSP2PROF0` first in the same boot) | `HOST0/psp2prof/NAME.p2pf` |
| Where are a process's threads blocked, on which object, in which syscall? | `psp2prof.py --waits PID`, `waits.py` | `HOST0/psp2prof/NAME.p2pf` |
| Which phases incur cache refills or stalls? | `psp2prof.py --pmu l1d-refill,l1d-access,dcache-stall-cycles --pmu-pid PID` | PMU readings in `.p2pf` |
| Which callers appear on a selected core? | `psp2prof.py --stack 2048 --stack-hz 100 --stack-cores 0x4` | `STAK` records in `.p2pf` |
| Which functions of the app are hot, per thread? | `vita_prof.py` (Sony's DTrace; nothing to install) | `OUT.txt`, `OUT.samples` |
| Who calls them (inclusive cost)? | `vita_prof.py --registers --stack-bytes 2048` | `OUT.register-info.json`, `.registers.jsonl`, `.stack.bin` |

What each one misses:

- psp2prof defaults to sampling cores 0–2 from core 3. To study core 3, use
  `--sampler-core 0 --cores 0xE` in a separate run. Exclude the sampler's core.
  Stack snapshots halt the selected cores briefly and affect their timing.
- `--waits PID` tracks up to 32 threads observed running in that process. Its
  default 200 Hz reads are samples, so a short wait can be missed. PMU attribution
  estimates rates over valid intervals. Avoid running competing PMU users together.
- Watch for drops and `KiB written during the window` on the TTY. The sampler
  drains 75%-full rings and writes stack snapshots during capture. A 64 KiB
  `host0:` write held up application I/O for about 0.2 s in one measured setup.
- DTrace samples from each core's timer interrupt: a core with interrupts masked is never
  sampled, and kernel samples are bare PCs (`[kernel]` in the report). Use it for one
  process's code and its stacks.
- A stopped or exited process contributes no new running samples. Check the
  console and PID if the selected interval is empty.

Use `RUN="T=CMD"` to start the profiler T seconds after launch. Confirm the scene
in a separate pass or before the timed window. Use one profiler per launch and
keep input, clocks, warm-up and measurement length consistent between runs.

Whole system (`examples/cpu-profile.sh HOST0 TITLEID APP.elf VITASHELL_HEAD_BIN` builds and
installs psp2prof, then does this):

```
HOST0=$HOST0 OUT=runs/sys \
RUN='60=python3 $TOOLS/profile/psp2prof.py $HOST0 --seconds 4 --name sys' \
    devkit/session.sh 90 PSP2PROF0 TITLEID
```

- `PSP2PROF0` loads the kernel plugin and exits, then the app launches.
- The plugin stays loaded until the next boot, and a second load reports `0x8002D013`.
- It reports on the kernel TTY:
  - `[psp2prof] ready: waiting for host0:/psp2prof/request` after loading;
  - `capturing NAME: S s at H Hz, cores 0x7` when a capture starts;
  - `host0:/psp2prof/NAME.p2pf: N samples, M dropped, P processes; K KiB written during the
    window` when it ends, and with `--waits` a line of wait samples, watched threads and
    named wait objects.
- `--seconds` takes 1..600 and `--hz` 10..10000 (default 1000).

One process, flat:

```
ELF=$(realpath runs/APP.elf)
HOST0=$HOST0 OUT=runs/flat \
RUN="60=python3 \$TOOLS/profile/vita_prof.py --socket \$SOCK --deci-log \$DECI_LOG --elf $ELF --seconds 10 --out prof" \
    devkit/session.sh 90 TITLEID
```

Call stacks (`examples/call-stacks.sh HOST0 TITLEID APP.elf` does this and the analysis):

```
HOST0=$HOST0 OUT=runs/stacks \
RUN="60=python3 \$TOOLS/profile/vita_prof.py --socket \$SOCK --deci-log \$DECI_LOG --elf $ELF --seconds 10 --registers --stack-bytes 2048 --out snap" \
    devkit/session.sh 90 TITLEID
```

- `$SOCK`, `$DECI_LOG`, `$LAUNCH_DIR` and `$TOOLS` are set for `RUN` commands. Escape them
  (`\$`) inside double quotes.
- `vita_prof.py` needs a process:
  - `--deci-log` takes the pid and the text base from the last LOADP launch, and follows a
    launch that re-executes itself to the child;
  - `--pid` and `--base` override them;
  - `--all` samples every process.
- For call stacks, pass both `--elf` and `--deci-log`. The capture records the ELF's SHA-256
  and the text base, and `unwind_snapshots.py` refuses another ELF or a relocated base.
- Defaults are 997 Hz (199 Hz with `--registers`), with a 256 KiB buffer per CPU (512 KiB,
  the most, with `--registers`). Larger buffers exhaust the DTrace module's heap and panic
  the kernel, so the tool refuses them.
- `--stack-depth N` adds Sony's native USTACK walk instead (`OUT.stacks.jsonl`). Keep N at 8
  or below.

### 6. Profile the GPU (Razor)

The app records Razor data itself. Add `razor/recorder/razor.cpp`, link
`SceRazorCapture_stub_weak`, `ScePamgr_stub`, `ScePower_stub`, `SceGxm_stub`, `SceSysmodule_stub` and
`SceGpuEs4User_stub` (VitaSDK has none: build it from `razor/recorder/SceGpuEs4User.yml` with
`vita-libs-gen` and `make`), and call the hooks (`razor/recorder/razor.h` lists the options):

```
razor::initialize("live=host0:/gpu.rzlv,group=1,start=600,frames=120");
sceGxmInitialize(...);
for (;;) { draw(); sceGxmPadHeartbeat(...); razor::frame(); }
sceGxmFinish(ctx); razor::stop(); sceGxmTerminate(); razor::terminate();
```

Then `examples/razor.sh HOST0 TITLEID` runs the app for 60 s and decodes the result. The
recorder drives the Performance Analyzer through pamgr itself (no Razor HUD) and switches the
SGX's performance counters on, as the HUD does.

- `group=`: 0 parameter buffer, 1 USSE and texture activity, 2 primitive, vertex and pixel
  counts, 3 TA and ISP memory traffic.
- `trace-group=0..53` selects a full GPU trace group instead of `group=`;
  `sample-us=` sets the sampling period (default 3 for trace groups, 40 for live groups).
  `python3 razor/rzlv.py --list-groups` lists names. Full trace groups fill the buffer much
  faster; [GPU instrumentation](razor/README.md) documents rates and completeness.
- `start=` and `frames=` count `razor::frame()` calls: start past the loading.
- `capture=host0:/frame.sgx,capture-frame=N` saves one frame's snapshot (draws, programs,
  memory; call `register_buffer()` for every `sceGxmMapMemory` buffer). It pauses the GPU:
  never in a run you measure.
- Optional `cpu` and `scenes` records can write at every heartbeat. When using
  `host0:`, compare against a capture with those options disabled. On retail
  check [contiguous memory](RETAIL.md#memory) before increasing the trace buffer.
- The recorder prints its status to stderr, with the app's output:
  - `razor: <operation> = <status>` for each Razor call;
  - a full trace buffer ends the window early: raise `trace-mib=` (default 8, about 2 s of
    group 1) or shorten `frames=`.

### 7. Collect

| Where | What |
|---|---|
| `OUT/console.log` | The boot's console with host timestamps (`cp-console.log` without) |
| `OUT/tty.log` | The kernel's console writes and each process's output |
| `OUT/deci4p.log` | Every DECI4p packet decoded: LOADP replies and events (pids, exits, the main module's segments), host0: file requests |
| `OUT/launch-N/` | That launch's slice of `console.log` and `deci4p.log`, `actions.log` (when each grab, press and command ran, and their output), `grab-T.png`, `audio-T.wav`, `RUN` outputs |
| `OUT/cp-off.log`, `OUT/deci4p-off.log` | DevKit shutdown logs when present |
| `OUT/power-events.jsonl` | DevKit forced power-off fallback after unconfirmed graceful shutdown |
| `OUT/reset.log`, `OUT/reset.out` | Retail boot reset unless `NORESET=1` |
| `HOST0/psp2prof/NAME.p2pf` | psp2prof captures (`NAME.part` while streaming) |
| `HOST0/gpu.rzlv`, `HOST0/frame.sgx` | Razor metrics and snapshots |
| `HOST0/psp2core-*.psp2dmp` | Core dumps written with `pdump` (see Crashes) |
| `ux0:data/psp2core-*.psp2dmp` on the Vita | Core dumps written while no host served `host0:`; copy them off over FTP or VitaShell, or on retail with `devkit/retail_vita.sh get` |
| `ur0:data/retail-debug/cp.txt` on a retail Vita | retail-cp's report of the boot (`cp-prev.txt`: the boot before); `devkit/retail_vita.sh get` |

Name each `OUT` after what it measured and keep the ELF with it.

### 8. Analyze

psp2prof, whole system:

```
python3 profile/perf_data.py $HOST0/psp2prof/sys.p2pf --elf runs/APP.elf --out runs/sys/sys.perf.data
perf report -i runs/sys/sys.perf.data --sort comm,dso,sym --stdio | head -80
hotspot runs/sys/sys.perf.data
```

- `comm` is the thread name. `dso` separates the app's ELF, Sony's modules
  (`MODULE+OFFSET` blocks) and the kernel.
- A syscall's sample carries the user PC that made it as its callchain, so kernel time
  appears under its caller in hotspot's caller view.

psp2prof, blocked time (`--waits PID`):

```
vita-analyze waits "$HOST0/psp2prof/sys.p2pf" --elf runs/APP.elf
```

- Per thread of PID: the share of reads that found it running, ready or waiting, then its
  waits by object (wait type and name), syscall, the kernel calls below the syscall's frame
  and the user code that made the syscall. `--kelf` symbolizes a kernel module you have the
  ELF of (a plugin of yours).
- PID is the process that created the threads. Run without wait samples, `waits.py` lists
  each sampled thread's pid.
- If the app's samples stay hex, its module name on the Vita differs from the ELF's file
  name: pass `--module NAME`.

For the optional PMU and stack records, use the matching capture and the PID
from that run. Select only the commands that apply to your capture.

```sh
CAP="$HOST0/psp2prof/sys.p2pf"
vita-analyze pmu "$CAP" --elf runs/APP.elf --pid "$PID"
vita-analyze unwind --p2pf "$CAP" --pid "$PID" --elf runs/APP.elf --out runs/sys/cfi
vita-analyze flamegraph "$CAP" --elf runs/APP.elf --speedscope runs/sys/sys.speedscope.json
vita-analyze pftrace "$CAP" --elf runs/APP.elf -o runs/sys/sys.pftrace
```

For automated analysis, keep the [Perfetto export](razor/README.md#combining-captures-in-perfetto)
JSON summary with the trace. Check `sources` for losses and `alignment` for
warnings, matching labels and a common time window. RZLV and P2PF share
kernel time by default. `--align-starts` compares independent runs. Never
infer a dependency from coincident events in different launches.

DTrace, flat:

- `runs/flat/launch-1/prof.txt` already ranks the hottest functions overall and for the 8
  busiest threads. `[other module]` is a PC outside the ELF (Sony's modules).
- For perf or hotspot:

  ```
  python3 profile/perf_data.py runs/flat/launch-1/prof.samples --elf runs/APP.elf \
      --deci-log runs/flat/launch-1/deci4p.log
  ```

- DTrace samples have no thread names: `--threads FILE` takes lines of `TID NAME` (TID in
  hex).

Call stacks:

```
L=runs/stacks/launch-1
python3 profile/unwind_snapshots.py --info $L/snap.register-info.json --elf runs/APP.elf --out $L/cfi
python3 profile/perf_data.py $L/cfi.samples --elf runs/APP.elf --deci-log $L/deci4p.log
perf report -i $L/cfi.perf.data --children --sort sym --stdio | head -80    # inclusive
hotspot $L/cfi.perf.data                                                    # flame graph, callers
python3 profile/leaf_callers.py runs/APP.elf $L/snap                        # what CFI can't unwind
```

- The unwinder follows the ELF's DWARF CFI only, through elfutils' `libdw`. It stops where
  the captured bytes end, so deep stacks are cut short.
- `$L/cfi.cfi.jsonl` says why each snapshot stopped.
- Samples in Sony's modules, asm `memcpy`/`memset` and divisions don't unwind.
  `leaf_callers.py` finds their callers from the return addresses on the stack.

Razor:

```
python3 razor/rzlv.py $HOST0/gpu.rzlv --csv runs/gpu/jobs.csv --trace runs/gpu/gpu.json --json runs/gpu/counters.json
python3 razor/sgx_capture.py $HOST0/frame.sgx --json runs/gpu/frame.json --extract-programs runs/gpu/programs
```

- **The summary.** `rzlv.py` prints a JSON summary: frames, jobs, TA and 3D busy time
  (`busy_us`, the union of job intervals; `core_us` sums the cores) and `gpu_busy_us`.
- **Check it's complete.** `collection_state` must be `stopped` and `trace_complete` true.
  Otherwise the app never called `razor::stop()`, the start failed, or entries overflowed.
- **The timeline.** `gpu.json` opens in https://ui.perfetto.dev and shows each GPU core's
  TA and 3D jobs, counter metrics, native bookmarks and correlated draw/tile intervals on
  the kernel clock. `--counter-csv FILE` exports signals and metrics; `--event-csv FILE`
  exports native draw/tile correlation. Missing native identities remain unknown.
- **Reading it.** Compare TA/3D activity with submissions, waits, flips and
  VSync. Long idle gaps can also come from pacing, I/O or synchronization.
  A GPU job interval alone cannot prove which frame appeared on screen.

### 9. Power off

`session.sh` powers off by itself. After a manual session, or when it couldn't:

```
python3 devkit/devkit_console.py --state
python3 devkit/devkit_console.py --power force-off --wait off --timeout 10
```

**Retail:** the Vita stays on between sessions; `devkit/retail_vita.sh reset` gives the next
session a fresh boot. `power off` is a real power off that only the power button undoes.

## A typical workflow: a slow section

1. **Find it.** Grabs every 20 s show when the section is on screen. `PRESS=` drives the app
   there if it needs input:

   ```
   HOST0=$HOST0 OUT=runs/look GRAB="20 40 60 80" devkit/session.sh 90 TITLEID
   ```

2. **Whole system.** Which thread, which module, how much kernel time:
   `examples/cpu-profile.sh` (or step 5's psp2prof session) with T inside the section, then
   step 8.
3. **Callers.** For the hottest thread: `examples/call-stacks.sh` with its `RUN` time edited
   to the section. Read the inclusive tree from that thread's top function down.
4. **GPU.** If the render thread waits on the GPU: `examples/razor.sh` with `start=` past
   the loading, then `rzlv.py --trace` in Perfetto.
5. **Change, rebuild, rerun.** Keep the same `PRESS`, T and length, and stage the new
   `eboot.bin` with its ELF. Compare per-thread totals and the top functions against the
   previous `OUT`.

## Crashes

1. **Read the kernel's report.**
   - `grep -a 'KTTY' OUT/console.log`: the kernel prints a crashed process's waypoints and
     `Print Backtrace(User stack)` with `PC:0x... [MODULE + 0xOFFSET]` there.
   - Add the offset to the ELF's text address (VitaSDK links at `0x81000000`) and look it
     up with `$VITASDK/bin/arm-vita-eabi-addr2line -f -C -i -e APP.elf ADDRESS`.
2. **Get a core dump.** In development mode the kernel writes none by itself: the crashed
   process stays stopped (debug-suspended), and later launches fail (LOADP `0x3003b`, kernel
   `0x80802025`) until it is killed. Write its core file to `HOST0` over DBGP, as psp2ctrl's `pdump` does, then kill
   it:

   ```
   python3 devkit/psp2_input.py SOCK pdump PID          # PID from the launch's LOADP reply
   python3 devkit/psp2_input.py SOCK pdumpstatus        # "idle last pid ... core file host0:psp2core-..."
   python3 devkit/psp2_input.py SOCK kill PID
   ```

3. **Read the core dump** (`HOST0/psp2core-*.psp2dmp`, `.spsp2dmp`, `.psp2kerndmp`, `.caf`, or `ux0:data/` when no host served it):

   ```
   examples/core-dump.sh psp2core-X.psp2dmp APP.elf                                     # crash analysis with symbols
   uv run vita-analyze core analyze psp2core-X.psp2dmp --image APP.elf                  # full psp2-core-parse CLI
   uv run vita-analyze gpucrash analyze gpu_crash.psp2dmp --gpu-dump gpu_core_dump.bin  # GPU crash & sidecar analysis
   ```

   Both parsers live as git submodules under `third_party/psp2_core_parse` and
   `third_party/psp2_gpucrash_parse` (run `git submodule update --init --recursive` after a
   plain clone). Interactive GDB/Watch inspection of saved dumps is available via
   `uv run vita-coreview --elf APP.elf psp2core-X.psp2dmp`.
4. **Stop at asserts.** Set `STOP` to the assert's text. On a match the
   session tries to kill the process, then forces a DevKit off or requests a
   retail reset. A retail reset still needs the USB link and kernel.

## Retail Vita

The [retail setup](README.md#retail-vita) was tested on a PCH-2000 with
firmware 3.65, Ensō and taiHEN. The [ported services](RETAIL.md#how-the-usb-link-works)
run on VitaOS and use the standard USB connector.

- **Only the Vita's USB port.** There is no CP board, mini-USB console or HDMI: the console is
  the TTY text `deci4p_host.py` receives (`OUT/tty.log`, kernel lines prefixed `[kernel]`), and
  `GRAB`/`AUDIO` don't apply (`vcp_capture.py` takes screenshots).
- **`RETAIL=1` for `session.sh` and the examples.** Turn the Vita on and plug in its USB port
  first. A session starts with a Syscon cold reset through retail-cp (`NORESET=1` keeps the
  running boot), launches once LOADP is announced (retail-cp starts the Target Manager
  services after the shell, about 15 s into a boot), and leaves the Vita on at the end.
- **Power is retail-cp's.** `python3 devkit/psp2_input.py SOCK power reset` (a Syscon cold
  reset, which works with the shell hung) and `power reboot`; `devkit_console.py --retail
  --power reset --wait off --wait on` does the same without a running host. `power off` is a
  real power off: only the power button brings the Vita back, so don't use it in unattended
  runs.
- **Files and resets without a session:** `devkit/retail_vita.sh get PATH`, `put FILE PATH`,
  `list DIR`, `reset`, `word WORD...` (the USB link alone; no FTP or network server needed).
  `ur0:data/retail-debug/cp.txt` is retail-cp's report of the boot; `cp-prev.txt` the boot
  before.
- **Crashes stop, as on a DevKit in development mode** (see Crashes): `pdump PID`, then
  `kill PID`. A crashed shell freezes the screen with the link still up: `pdump` its process
  if you need it, then `retail_vita.sh reset`. A kernel exception restarts the Vita by itself
  and leaves a `crash=` line in the next boot's `cp.txt`.
- **Retail-only words** through `psp2_input.py SOCK power ...`: `threads` (every thread's
  state to `tty.log`), `memory` (free kernel memory), `hwbp`/`hwwp PID ADDRESS` (a hardware
  breakpoint or watchpoint in a process; ADDRESS may be `MODULE+OFFSET`).
- **Profiling.** The retail tests cover psp2prof on cores 0–2, DTrace register
  snapshots, GPU live metrics and frame snapshots. Install `PSP2PROF0` once for
  psp2prof. Only the frame snapshot path needs the additional compatible
  `librazorcapture_es4` fSELF in `ur0:data/`.
- **Uninstall** with `devkit/retail_vita.sh uninstall` (README): it is the only way to clear
  development mode and hardware debug from Syscon; never take retail-cp out of `config.txt` by
  hand.
- **One owner.** Run `vita-retail stop` to release the managed host before starting
  `session.sh` or standalone `devkit_console.py --retail`. When a session already
  owns the link, use its socket for commands.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| FPS looks steady but motion judders or input feels late | Pair game time and input timestamps with the frames that reached the display. [Check pacing and latency](docs/performance-cookbook.md#check-motion-and-input-latency). |
| A hitch occurs on the first visit or first draw | Compare cold and warm runs. Trace the first use back through the render queue, asset reads and shader creation. [Check first-use stalls](docs/performance-cookbook.md#catch-a-first-use-stall). |
| Networking, audio or display callbacks lag after a thread change | [Check core 3](docs/performance-cookbook.md#check-system-core-contention) for competing work. The default psp2prof mask omits it. |
| `waiting for 054c:0432` | The CP board's mini-USB isn't attached, Target Manager holds it, or permissions are missing. |
| Retail: `retail: no reset (is retail-cp loaded?)` | retail-cp isn't under `*KERNEL` in `ur0:tai/config.txt`, or another `deci4p_host.py` holds the port. |
| Retail: no DECI4p link (`no DECI4p link` from `retail_vita.sh`) | Another host holds the port, or the Vita hasn't finished booting (TTYP7 opens after the shell, about 30 s after a reset). |
| `launch refused` with `0x3003b` (kernel `0x80802025`) | A crashed process is still stopped: `pdump` it if you want its core file, then `kill` it. |
| `the Vita's USB (054c:04cd) did not appear` | The Vita didn't boot, or the cable or permissions are wrong. Check with `devkit_console.py --state`. |
| `launch refused` | The `LOADP reply` line names the result, for example `no such file, or the path is not allowed` or `no such process or title`. |
| A power request refused with `0x2014` | The Vita holds the power lock, often a running app. Start `deci4p_host.py`, `psp2_input.py SOCK kill TITLEID`, then `--power force-off --wait off`. |
| The console freezes during a profile | Check the last console messages. If stack capture was enabled, retry with `--stack-bytes 2048 --stack-depth 0`. On retail, reset if the link responds. A full kernel hang requires the power button. |
| `vita_prof.py`: `no pid` | Give `--deci-log` (with a successful launch in it), `--pid` or `--all`. |
| `unwind_snapshots.py`: `Recorded/local ELF SHA-256 mismatch` or `Relocated/unknown ET_EXEC load base` | A different ELF from the one given to `vita_prof.py`, or the capture had no `--elf` or `--deci-log`. |
| A profile without the app's samples | It crashed (see Crashes), the pid came from another launch, or psp2prof never printed `ready`. |
| Wrong or missing symbols | Not the ELF of this build. For psp2prof, the module name differs from the ELF's file name: pass `--module`. |
| `psp2prof.py`: `no ... after N s; the request was not taken` | `PSP2PROF0` wasn't launched this boot, or `HOST0` isn't the directory `deci4p_host.py` serves. With `was taken`, the capture failed: see the `[psp2prof]` lines. |
| A black or old HDMI grab | The app wasn't up at T, `CAPDEV` isn't the capture card, or the card can't deliver MJPEG 1280x720 at 60 fps. |
| Promotion fails with `0x8010111C` | Check `sce_sys/package/head.bin`. Use `vita-devkit promote` or `vita-retail promote` to generate a missing header. `--rebuild-head` replaces an existing header in the staged copy. |
