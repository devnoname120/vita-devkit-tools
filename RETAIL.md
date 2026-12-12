# vita-devkit-tools on a retail Vita

The [hardware results](#status) cover a **PCH-2000 running firmware 3.65,
Ensō and taiHEN**. This is the only supported retail configuration. The
[setup instructions](README.md#retail-vita) list the separately supplied
DevKit modules and [persistent changes](README.md#what-changes-on-the-vita).
Review [uninstall](README.md#uninstall) before installing.

**OLED PCH-1000 on 3.65 remains unverified.** The [display code](retail-cp/power.c)
accounts for OLED and LCD panels. This alone establishes neither USB
enumeration nor successful boot, recovery or profiling on the OLED model.
See [open hardware checks](TODO.md#retail-hardware-verification).

## How the USB link works

The PC runs `deci4p_host.py --usb`. It uses the vendor bulk interface on the
Vita's **normal USB port** (`054c:04cd`). On VitaOS, `dbgusb` and DfMgr carry
DECI4p to the [ported services](retail-cp/services.c). A DevKit also offers
a separate CP mini-USB route (`054c:0432`, `--cp-usb`) over debug SDIO.
Retail uses the direct route.

DECI4p uses the system core (core 3). The [power command thread](retail-cp/words.c)
and [crash recorder](retail-cp/crash.c) deliberately run recovery work on core 0.
USB control still needs a responsive kernel and USB stack. There is no independent
CP to power on a fully off console, recover a complete hang, collect the CP UART
or measure DevKit power rails.

## What it takes

The retail setup consists of two parts.

- `retail-cp.skprx`, a taiHEN `*KERNEL` plugin (`retail-cp/`; `cmake -S retail-cp -B
  build/retail-cp && cmake --build build/retail-cp`). It:
  - sets the debug switches through the kernel's own `ksceKernelSetDipsw`: 0xC2 (debug
    USB), 0xC7 (DECI console), and 0xD4 only while pamgr starts;
  - loads the ported modules over the Vita's own USB port, which takes the port from MTP;
  - shares that port with other kernel plugins' USB functions, such as udcd_uvc's webcam:
    a driver a plugin registers after retail-cp loads becomes part of the same USB device,
    ahead of the DECI4p interface, and the plugin's own later takeover of the port leaves
    it as it is;
  - stands in for the CP's power control: it reads `reset`, `reboot`, `off`, `suspend` or
    `wake` from TTYP7;
  - keeps the Vita out of idle standby, because standby drops the USB link;
  - patches AppMgr so the app keeps running when the screen turns off (the shell would have
    it suspended, which froze a profiled app mid-session);
  - lets pamgr accept the Razor recorder's PA trace buffer, a user block from the
    physically contiguous partition (a DevKit takes only its DevKit-only PA window);
  - records a kernel exception in Syscon's scratch pad and restarts the Vita (see below);
  - writes a report to `ur0:data/retail-debug/cp.txt`.
- The DevKit's DECI4p modules: dbgusb, dfmgr, syslibtrace, pamgr, ttyp, userp, ctrlp, loadp,
  drfp, rdrfp, dbgp, dtracep and vcp. `retail-cp/port_modules.py --modules <DevKit
  fs_dec/os0/kd> --out <dir>` makes the `*-retail.skprx` files from the decrypted 3.65 DevKit
  modules, which this repository does not provide (the README lists them). It moves
  allocations off the DevKit-only Tool memory partition and patches dfmgr to use USB in place
  of the CP's SDIO link, checking the bytes each patch replaces.

On the Vita, in `ur0:tai/`:

```
retail-cp.skprx  dbgusb-retail.skprx  dfmgr-retail.skprx  syslibtrace-retail.skprx
pamgr-retail.skprx  ttyp-retail.skprx  userp-retail.skprx  ctrlp-retail.skprx
loadp-retail.skprx  drfp-retail.skprx  rdrfp-retail.skprx  dbgp-retail.skprx
dtracep-retail.skprx  vcp-retail.skprx
```

and in `ur0:tai/config.txt`:

```
*KERNEL
ur0:tai/retail-cp.skprx
```

Recommended: drop `deci4p_unlock.skprx` (built from `deci4p-unlock/`, formerly `rdrfp-unlock`)
into `ur0:tai/` to lift host-facing DECI4p policy restrictions (all 16 RDRFP volumes including
`ur0:`/`os0:`/`vs0:`, non-debuggable DBGP/LOADP targets, and kernel DTrace). `retail-cp`
detects and loads it automatically after the ported services start (no extra `*KERNEL` entry
needed).

On a real Vita retail-cp keeps development mode (switch 0x9F) and hardware debug (0xE4) on in
Ernie's bootparam block, as a DevKit's CP does: a boot without either arms both and restarts
into them, and nothing clears them. The second loader then powers the Performance Analyzer, so
pamgr starts, and the kernel arms each process's hardware breakpoints and watchpoints. An OS
reboot in development mode, and the shell's death when AppMgr ends it in standby, come back in
one boot: retail-cp syncs the filesystems and cold-resets through Syscon, where Ernie would
otherwise leave the Vita off. A suspend turns the screen off with the system running; the power
key turns it on again.

With other USB plugins, such as udcd_uvc, retail-cp goes above them in the same `*KERNEL`
section. The Vita then shows up as one 054C:04CD device with their interfaces first, for
example a UVC camera at interfaces 0 and 1, and DECI4p's vendor interface after them. The
tools open the vendor interface. A plugin listed above retail-cp does not join: DECI4p
keeps the port and the plugin's takeover fails.

retail-cp also boots 3.65's shell straight to the home screen without the lock screen, as a
DevKit does. See [uninstall](README.md#uninstall) for the cleanup scope.

Connect only the Vita's USB port. There is no CP mini-USB, and a PCH-2000 has no HDMI, so
anything that grabs HDMI does not apply. MTP and USB charging-only mode are gone while
retail-cp holds the port.

### If a boot hangs

A kernel exception restarts the Vita by itself, and the next boot's
`ur0:data/retail-debug/cp.txt` (read it with `retail_vita.sh get`) has a `crash=` line with the
faulting module and offset. A crashed shell (a faulting `*main` plugin, say) stops, as on a
DevKit in development mode, with the DECI4p link up: `pdump` its process for the core file,
then `retail_vita.sh reset`. For anything else, hold the power button until the Vita turns off,
then turn it on;
`cp-prev.txt` is the report of the boot that hung, and it ends at the step that never finished.

An L-held boot skips taiHEN plugins for diagnosis. Removing the plugin or
its config line by hand leaves the boot settings in place. Once the link
works again, use the [uninstall procedure](README.md#uninstall) for a full
return to retail operation.

## Running the tools

Install the [host tools](README.md#quick-install). Choose a short local work
directory for the managed host. With the Vita powered on and no other USB owner,
run these commands in Bash.

```sh
vita-retail doctor --usb
WORK_DIR="${TMPDIR:-/tmp}/vita-check"
vita-retail --work "$WORK_DIR" doctor --device --json
vita-retail --work "$WORK_DIR" get ur0:data/retail-debug/cp.txt
vita-retail --work "$WORK_DIR" word memory
# Check the report at the printed download path and the reply in "$WORK_DIR/tty.log".
vita-retail --work "$WORK_DIR" stop
```

- `doctor --usb` checks dependencies and enumeration. The host needs permission
  to claim the vendor interface. The file and `word` commands start or reuse a
  managed host. `--work` selects its socket and logs, while `--host0` selects
  the served directory. Place these options before the managed command.
- `doctor --device` uses the managed host to read a temporary copy of the
  current boot report and query its current DECI4p registrations. Stop a
  managed host from an older installation before using this command.
  `vita-retail doctor --report /path/to/cp.txt --json` checks a saved report
  without opening USB. A null `registered` field means unchecked. A successful
  boot or registration check cannot establish that an actual capture works.
  Check the exit code and `issues` array for failures.
- Check `complete=0`, `service-failures`, `report-io-error` and the load/start
  records for the services you need in `cp.txt`. A completed setup can have
  optional service failures. `vita-retail reset` reports elapsed time even if
  its boot-report checks time out or find a nonzero completion value.
- A successful `word` send only confirms submission. Look for the reply in
  `tty.log`. The `memory` probe allocates and frees blocks, so use it outside
  a timed profile.
- Keep one owner on the USB link. Release the managed host with `stop` before
  a standalone connection or a [Linux session](AGENTS.md#how-a-session-runs).
  With a host already running, reuse its control socket for compatible tools.
  Keep the full Unix socket path under 100 characters.

| Tool | On retail |
|---|---|
| `vita-retail host --host0 DIR --control SOCKET` | Serve `host0:` over USB. Add `--log-dir DIR` for `deci4p.log` and `tty.log`. Kernel lines use the `[kernel]` prefix. |
| `vita-retail input SOCKET COMMAND` | Send input, launch titles and request dumps through the running host. |
| `vita-retail screenshot --socket SOCKET screen.png` | Capture the framebuffer over VCP. |
| `vita-retail promote APP.vpk` | Stage and install a VPK or unpacked directory. Add `--socket SOCKET` to reuse a host. The promoter can generate a missing package header. |
| `vita-retail prof` | Sample a process via DTrace. See [register snapshots](AGENTS.md#5-profile-the-cpu) for stack and buffer limits. |
| `vita-retail psp2prof` | Launch the installed `PSP2PROF0` once per boot. The default sampler runs on core 3 and observes cores 0–2. See [capture options](AGENTS.md#5-profile-the-cpu). |
| `devkit_console.py` | `--retail` (USB product 04CD): the TTY channels, `--power reset\|reboot\|off`, `--wait off\|on`, `--state`. `reset` is a Syscon cold reset and works with the shell wedged. `reboot` and `off` go through the shell. `deci4p_host.py`'s `power reset\|reboot\|off` does the same, and `power qaf\|scratch\|threads\|memory\|debugmem\|suspend\|wake`, `power copy SRC DST`, `power list DIR`, `power hwbp PID ADDRESS [CONTROL]` and `power hwwp PID ADDRESS [CONTROL]` pass retail-cp's other TTYP7 words (hardware breakpoint slot 2 and watchpoint slot 1 of a process, through ProcessMgr; ADDRESS may be MODULE+OFFSET; a hit with no debugger on the process stops it, and `pdump` writes its core file) (`threads` writes every thread's state to `tty.log`, `memory` KD's and PhyCont's free space). |
| `retail_vita.py` (`vita-retail`, `retail_vita.sh`) | `get PATH`, `put FILE PATH`, `list DIR`, `reset`, `word WORD...`, `uninstall`, `stop`: cross-platform (Linux, macOS, Windows) files and resets over the USB link alone, through host0: and retail-cp's `copy` (no FTP or network server on the Vita). `put` writes `PATH.new`, checks its size and renames it over `PATH`. |
| `session.sh` | `RETAIL=1`. Turn the Vita on yourself. `boot` and `force_off` reset it through retail-cp (a Syscon cold reset; it comes back in development mode), and `boot` launches once LOADP is announced: retail-cp loads the Target Manager services after the shell has started. `NORESET=1` skips the reset at `boot`. GRAB needs HDMI. |
| `vita-analyze core`, `vita-analyze gpucrash` | Use [offline dump analysis](README.md#core-dumps-and-controller-captures) after `pdump`. The retail result below covers a process dump. GPU sidecar capture has separate DevKit evidence. |
| [Linux session examples](examples/) | Use `RETAIL=1` for scripts that launch `session.sh`. Omit HDMI `GRAB` and `AUDIO` actions, including the hard-coded grab in `install-and-run.sh`. VCP can capture the framebuffer. |

## Building apps

- As on a DevKit, build an app you profile with `-g` and `vita-make-fself -na` (README,
  profile/).
- On a real Vita, use `launch` (SceAppMgr): a SELF from host0: (`launch host0:/app.bin`)
  or an installed title by its ID. `spawn` (a bare process) works too: retail-cp sets the QA
  flag host0 bit and keeps taiHEN's `*main` plugins out of spawned processes.
- A crash in development mode writes no core file and shows no dialog, as on a DevKit with
  Neighborhood's *Forced Dump on Devmode* Off (the default): the process stays stopped, and
  launches fail with 0x80802025 until it is gone. `psp2_input.py SOCKET pdump PID [full|mini]`
  writes its core file to host0: through DBGP, as psp2ctrl's `pdump` does (`pdumpstatus` names
  the file once it is written); then `kill PID`.
- Apps linked against VitaSDK's newlib and run over LOADP need `-D__DYNAMIC_REENT__`.
  Without it stdout and stderr are uninitialized FILEs and every printf fails (EBADF).
- DTrace register snapshots copy `--stack-bytes` above SP. A copy that runs past the
  thread's stack top drops the event, on a DevKit too, so keep the sampled code a few KiB
  below its stack top or take fewer bytes.

## Razor

Razor's capture module exists only in DevKit firmware, and retail's AuthMgr rejects the
DevKit's encrypted SELFs (0x800f0516). Make an fSELF of the decrypted `librazorcapture_es4` ELF
with `vita-make-fself -c`, then copy it to `ur0:data/`, where the recorder loads it from.

Live metrics need no Razor module: the recorder drives the Performance Analyzer through pamgr,
which runs in development mode, and switches the SGX counters on as the HUD does.

## Memory

The table records a PCH-2000 measurement with **12 DevKit modules**. The
[current service list](retail-cp/services.c) has **13**, including RDRFP.
The historical 8,320 KiB total excludes RDRFP and the optional plugin.
The measurement listed kernel blocks and used module heap sizes, with kernel
logs confirming DTrace's heap. All table values are in KiB.

| Module | Code + data (KD) | Buffers, thread stacks | Heap (PhyCont) | Total |
|---|---|---|---|---|
| dtracep | 156 | 80 (4 stacks) | 4100 | 4336 |
| vcp | 76 | 2048 screenshot frame (uncached) + 12 | 8 | 2144 |
| dbgp | 100 | 204 buffer + 20 stack | 64 | 388 |
| drfp | 28 | 272 (4 x 68 file buffers) | 4 | 304 |
| dbgusb | 12 | 216 USB buffers (uncached) + 40 stacks | | 268 |
| retail-cp | 136 | 76 (5 stacks) | | 212 |
| loadp | 28 | 20 stack | 128 | 176 |
| syslibtrace | 176 (100 of it its trace buffer) | | | 176 |
| dfmgr | 36 | 84 buffer + 40 stacks | | 160 |
| ttyp | 64 | | 4 | 68 |
| ctrlp | 48 | | | 48 |
| pamgr | 24 (plus 88 of register mappings, no RAM) | | | 24 |
| userp | 16 | | | 16 |
| **Total** | **900** | **3112** | **4308** | **8320** |

- **By partition in that run:** 976 KiB in KD (kernel RW, 1.6 MiB still free after boot); 5080 KiB cached
  and 2264 KiB uncached in PhyCont (18.7 MiB still free, 18 MiB of it in one block).
- Applications and profiler buffers share PhyCont. Check the current largest
  block before choosing a trace size. The [sampler](profile/sampler/psp2prof.c)
  allocates 2 MiB each for the PC, wait and PMU rings when requested, plus
  about 1 MiB for stack snapshots. Allocated rings persist until the module stops.
- **Allocated at boot even when unused.** DTrace's 4 MiB heap and VCP's
  2 MiB screenshot buffer account for about
  three quarters of the measured total. VCP uses this target-side buffer to
  hold framebuffer data for screenshots. It is separate from the application's
  render targets and from the Razor trace buffer. The retail-cp setup thread
  retains its 36 KiB stack after it ends.
- **Profiling** (`vita_prof.py`, the call-stacks settings): about 320 KiB more PhyCont while
  sampling (two more DTrace threads and threadmgr's 128-KiB DTrace heap, created on the first
  attach). The 128 KiB stays until the next boot; samples go to the 4-MiB heap. That heap
  filled during the call-stack profile: the kernel refused to grow it by 516 KiB, and the
  profile still finished without drops.
- **Razor:** nothing more in the kernel; everything is in the app's own memory. Live metrics
  take a `trace-mib` buffer (8 MiB by default) from PhyCont for the trace window only, so the
  recorder's 64-MiB maximum doesn't fit on retail. Capture loads `librazorcapture_es4` (284
  KiB in the app). Any short-lived buffers of the capture itself (about 8 ms) weren't seen.

## Status

The recorded tests used small homebrew SELFs on a real PCH-2000 in development
mode on firmware 3.65. They exercised a CPU spin loop with a named caller,
a crash in a named function and a GXM application with the Razor recorder.

The [CLI](vita_devkit_tools/cli.py) also exposes live GDB, process inspection
and DTrace scripts. The tests below do not establish every debugger operation,
sampler wait or PMU mode, full CPU PAMP/PTM tracing, all 54 GPU trace groups,
GPU replay or Sulpha on retail. The [SDK inventory](razor/parity/README.md)
tracks DevKit coverage separately.

| What | Result |
|---|---|
| DECI4p link over USB | works: DfMgr registers TTYP0-7 and the services |
| host0: (DRFP) | works |
| VCP screenshots | works |
| TTY output, input (CTRLP), launch by title ID, VPK install | work (CTRLP also drives system dialogs) |
| Launch a SELF from host0: through SceAppMgr (LOADP `launch`) | works |
| Spawn a SELF from host0: (LOADP `spawn`) | works: a spawned app runs and exits 0 |
| `vita_prof.py` sampling and `--registers` snapshots | work: six sessions in a row in one boot (about 3090 samples each, 0 drops), with retail-cp's DTrace fixes (dtracep's DTRACEP_PMEP thread hung the Vita after the first close) |
| `psp2prof` | works: 10812 samples of the whole system at 1000 Hz, 0 dropped |
| Core dumps + `psp2-core-parse` | work: a crashed app stays stopped, as on a DevKit in development mode; `pdump` writes its dump to host0: (75 KB, with DBGP's progress notices), `vita-analyze core analyze --image APP.elf` names the faulting function and its caller, and after `kill` the next launch runs. A crashed shell stops the same way; `pdump` wrote its 1.1 MB core file and `reset` brought the Vita back |
| Power reset/reboot/off | `reset` restarts the Vita in about 18 s and keeps development mode (retail-cp retries a load the secure loader refuses with 0x800F0029). An OS reboot (`reboot`, the shell's restart) comes back in one boot (about 10 s to USB): Ernie would leave a development-mode Vita off after ScePower's cold reset (on a DevKit the CP powers it back), so retail-cp syncs the filesystems and sends the Syscon reset instead. Development mode is always on: a boot without it re-arms 0x9F and reboots, and nothing clears it |
| `examples/install-and-run.sh` | Passed with the HDMI grab omitted. VPK installation and launch succeeded, and VCP returned 960×544. |
| `examples/cpu-profile.sh` | passes: PSP2PROF0 installed, the test app profiled, perf.data written |
| `examples/core-dump.sh` | passes |
| `examples/call-stacks.sh` | passes: 1998 snapshots, 1996 unwound from the spin loop to its caller, 0 capture errors or drops |
| Razor frame capture (`.sgx`) | works with the fSELF in `ur0:data/`: a 4.2 MB frame.sgx, 960x544, 4 programs, 9 draws |
| Razor live (`examples/razor.sh`, `.rzlv`) | works (development mode has SKBL power the PA): 944 GPU jobs (472 TA, 472 3D) over 119 frames, with the SGX counters on |
| udcd_uvc alongside | one USB device; UAC records (4 s, non-silent); UVC negotiates 960x544 NV12 and starts, but no frame arrives |
| Hardware breakpoints and watchpoints | `power hwbp`/`hwwp PID ADDRESS` (MODULE+OFFSET too) set breakpoint slot 2 and watchpoint slot 1 of a process through ProcessMgr, which the kernel loads into CP14 whenever one of its threads runs. A hit stopped the test app at the breakpoint (prefetch abort) and at the watched load (data abort, DFSR 0x2); with no debugger on the process it stops there, for `pdump` |

A kernel hang that also stops retail-cp's thread can't be reset over USB. It needs a long
press of the power button.
