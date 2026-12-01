# psp2-tooling

Host tools for working with a PS Vita DevKit from Linux: console and power, app installs and
launches, input, HDMI capture, CPU profiles (user and kernel space) and Sony Razor GPU data.
Each tool's `--help` (or its header) says how to use it; `examples/` has worked runs.

- Linux only.
- Tested on a DevKit with firmware 3.65, Ensō and taiHEN (unsafe homebrew enabled).
- The DevKit was connected on every port: the CP board's mini-USB, the Vita's own USB port
  (UDC), and HDMI into a USB capture card (MacroSilicon MS2109). Target Manager must not run.
- Python 3 with pyusb; VitaSDK (`$VITASDK`) for the on-device parts and the profilers'
  symbols; elfutils' libdw for unwinding; perf or [hotspot](https://github.com/KDAB/hotspot)
  to view profiles; ffmpeg and arecord for HDMI.

## Retail Vita

`retail-cp/` makes a retail Vita a DevKit for these tools: a taiHEN kernel plugin stands in for
the DevKit's CP board and loads the DevKit's own Target Manager modules, ported to retail. All
of it over the Vita's USB port:

- launch, spawn and kill apps from the PC, with `host0:` files, console output, input
  (buttons, sticks, touch), screenshots and VPK installs;
- CPU profiling: DTrace sampling with call stacks (backtraces through DWARF CFI), and psp2prof's
  whole-system profiles (every core, kernel and syscalls);
- GPU: Razor live metrics (GPU jobs and counters) and Razor frame captures (.sgx);
- hardware breakpoints and watchpoints in a process;
- core dumps of crashed processes on demand (`pdump`), with backtraces;
- resets, reboots and file copies without FTP or network.

Tested only on a PCH-2000 with firmware 3.65, Ensō and taiHEN: retail-cp patches 3.65 kernel
code at fixed offsets, so other firmware versions will most likely not work. No kernel modules
are provided, neither Sony's nor built plugins. [RETAIL.md](RETAIL.md) has per-tool details.

### What you need

Decrypted DevKit 3.65 (3.650.011) `os0:kd/` modules as ELF files, which you must obtain
yourself:

| File | What it is |
|---|---|
| `dbgusb.elf` | DECI4p over the Vita's USB port |
| `deci4p_dfmgr.elf` | DECI4p manager (DCMP) |
| `syslibtrace.elf` | library tracing, needed by pamgr and DTrace |
| `pamgr.elf` | Performance Analyzer (Razor live) |
| `deci4p_ttyp.elf` | TTY consoles |
| `deci4p_userp.elf` | process stdio |
| `deci4p_ctrlp.elf` | buttons, sticks and touch (CTRLP) |
| `deci4p_loadp.elf` | launch and kill (LOADP) |
| `deci4p_drfp.elf` | host0: (DRFP) |
| `deci4p_dbgp.elf` | debugger and core dumps (DBGP) |
| `deci4p_dtracep.elf` | DTrace |
| `deci4p_vcp.elf` | screenshots (VCP) |

Also VitaSDK (`$VITASDK`, with its taiHEN stubs) and Python 3.

### Build and install

```
cmake -S retail-cp -B build/retail-cp && cmake --build build/retail-cp
retail-cp/port_modules.py --modules DEVKIT_FS/os0/kd --out build/retail-modules
```

Copy `retail-cp.skprx` and the `*-retail.skprx` files to `ur0:tai/`, add
`ur0:tai/retail-cp.skprx` under `*KERNEL` in `ur0:tai/config.txt` (above other USB plugins) and
reboot. The first copy needs VitaShell or FTP; after that `devkit/retail_vita.sh put` works over
USB.

### What changes on the Vita

It behaves like a DevKit in development mode:

- Development mode (switch 0x9F) and hardware debug (0xE4) are set in Syscon's boot block and
  stay set until you uninstall (below): removing the plugin by hand does not clear them.
- No crash dialog and no automatic core dump: a crashed app (or the shell) stays stopped until
  `pdump`/`kill` or a reset; launches fail (LOADP 0x3003B) meanwhile.
- The USB port is the debug port (054C:04CD): no MTP or USB charging-only mode.
- No idle sleep; suspend only turns the screen off. Apps keep running with the screen off.
- OS reboots and kernel crashes restart through Syscon (a crash leaves a `crash=` line in
  `ur0:data/retail-debug/cp.txt`).
- Kernel `printf` output goes over TTY to the host (`devkit_console.py --retail`, deci4p_host's
  `tty.log`), as on a DevKit.
- The QA flag that lets processes open `host0:` is set, so apps can run straight from the host.
- No lock screen: the shell boots straight to the home screen.

### Uninstall

With the Vita connected and retail-cp running:

```
devkit/retail_vita.sh uninstall
```

It takes `retail-cp.skprx` out of `ux0:tai/config.txt` and `ur0:tai/config.txt`, then retail-cp
clears development mode and hardware debug in Syscon's boot block, deletes the files it was
installed with (`ur0:tai/retail-cp.skprx`, the `*-retail.skprx` files and
`ur0:data/retail-debug/`) and restarts the Vita, which comes back as a retail Vita with MTP.
Don't remove retail-cp from the config by hand first: without it nothing can clear the switches.

## devkit/

| Tool | What it does |
|---|---|
| `devkit_console.py` | CP console and the Vita's TTY channels over the mini-USB port; power on, off, cycle, reset and state |
| `deci4p_host.py` | Target Manager stand-in on the Vita's USB port: serves host0:, launches and kills apps (LOADP), buttons, sticks and touch (CTRLP), a control socket for the rest |
| `psp2_input.py` | Client for `deci4p_host.py`'s control socket: input, launch, kill, core dumps of stopped processes (`pdump`) |
| `controller_capture.py` | Record and replay SDK controller captures. Include screenshots and console output in a CTRL v3 session |
| `event_capture.py` | Record typed CP and host file-serving events, read and write native Event Viewer files, and decode provider properties |
| `tm_network.py`, `tm_relay.py` | Discover SDK network hosts, enumerate DevKit units, and relay a USB DevKit over TCP |
| `battery_monitor.py` | Read the CP's SDK battery, current, voltage, and thermal channels and control battery emulation |
| `psp2coreview.py` | Run Core Dump Viewer script commands against a saved dump, with GDB for stack and variable commands |
| `crash_server.py` | Store native dumps and ELF symbols locally, query and export reports, and unwind saved stacks |
| `sulpha.py` | Record Sulpha over DECI4p, inspect NGS routing and voice state, and export PCM to WAV |
| `power_probe/` | VitaSDK utility for periodic battery and clock measurements through ScePower |
| `session.sh` | One boot: power up, optional VPK install, launch apps with timed HDMI grabs, audio, input and commands, power off |
| `vcp_capture.py` | Screenshot of what VitaOS displays (VCP), standalone or through a running `deci4p_host.py` |
| `vpk_promoter/` | Installs a VPK through the Vita's own promoter, over host0: (`stage.py` prepares it) |
| `retail_vita.sh` | Retail Vita only: copy files on and off, list directories, reset, over the USB link alone |
| `parse_core.py` | Reads a Vita core dump (psp2core-*.psp2dmp), extracts saved screenshots and callback data, and writes an ARM core for GDB |
| `process_snapshot.py` | Lists running and suspended DevKit processes with their paths, PIDs and entry addresses |
| `gdb_bridge.py` | Attach GNU GDB to one debuggable DevKit process over the existing DBGP pipe |

For live debugging, get the process ID from the native process snapshot or
the LOADP log. The snapshot queries the process list without attaching.

```sh
python3 devkit/process_snapshot.py "$SOCK"
```

Start the bridge with the process ID and the control socket of the debug
host. It listens on loopback.

```sh
python3 devkit/gdb_bridge.py --socket "$SOCK" --pid "$PID" --port 35901
gdb-multiarch -ex 'target remote 127.0.0.1:35901'
```

The bridge supports thread and module lists, core and VFP register access,
memory reads and writes, software breakpoints, and hardware data watchpoints.
Ordinary GDB watchpoints fit within one aligned four-byte word.
`monitor set-watchpoint ADDRESS ATTRIBUTES` accepts the native byte and
access flags plus address-mask bits 6–10. A nonzero address mask requires
all four byte lanes, and ARM mask values 1 and 2 are reserved.
`monitor capabilities` reads the native
breakpoint and watchpoint limits. Firmware 3.65 reports zero hardware
instruction breakpoint slots through DBGP.
`monitor breakpoints` reads the attached process's native software
breakpoints and hardware watchpoints.
`monitor breakpoints --collections` also reports results for the two
remaining collections. On 3.65, software data watchpoints and hardware
instruction breakpoints return native result 8, which the SDK maps to
`TMAPI_COMMS_ERR_NOT_IMPLEMENTED` (`0x80040223`). A failed getter has a
null count and point list. A successful empty collection has count zero
and an empty point list.
`monitor clear-breakpoints` clears all native software breakpoints in the
attached process. `monitor clear-watchpoints` clears its hardware
watchpoints. Clear the corresponding entries in GDB's own breakpoint list
when using these commands.
`monitor registers [TID [REG...]]` reads the SDK's complete native register
bank or a subset by ID or name, including 128-bit NEON values.
Start the bridge with `--system-registers` to show ten read-only system
registers in GDB's `info registers`. For example, use
`info registers REG_FPEXC REG_TPIDRURO` to read the floating-point exception
control and thread-local storage registers. The bulk ARM/VFP register layout
is the same with either setting.
`--stop-on-prx-load` requests a stop before the initializer of a PRX
loaded by the application. `monitor stop-reason` shows the native stop
code and reported module ID.

To stop a SELF at its entry point, use the native LOADP create-only mode.
Take the PID from the result and pass it to the bridge.
The result includes the loaded entry address, main thread ID and
`process_info` from the native reply. This includes the executable path,
fingerprint, SDK version, segment mappings, thread defaults and unwind ranges.
With `title_lifecycle.py launch`, use `--priority` and `--stack-size`
to override the SELF's main-thread settings. `monitor thread-info`
shows the stopped thread's priority, stack region and PC.
Use `--working-directory host0:/PATH` before the SELF path to set the
title's `app0:` root.

```sh
python3 devkit/title_lifecycle.py "$SOCK" launch --suspended host0:/app.self
```

Use GDB's `detach` to release the initial stop and run the process.
`spawn --suspended` requests the same initial state for a bare process on
firmware configurations that allow bare spawning. The tested 3.65 unit
returns `0x30083` for that request.

While the process is stopped, `monitor suspend-thread TARGET_THREAD_ID`
holds one OS thread across `continue`. `monitor resume-thread TARGET_THREAD_ID`
releases that hold. Use the target ID shown in `info threads`. Detaching
releases the holds set by the bridge.

`monitor fibers` includes saved context and user-level threads, with
the ULT runtime's worker count and each ULThread's entry, argument, exit
code and associated fiber address when available. `monitor stop-reason`
reports the SDK stop code and attributes alongside the raw reason.
`monitor objects` lists live kernel and ULT
synchronization objects, including ownership, waiters, queue contents, and
the recorded timer and message-pipe event state. Event flags include the
native `reference_count` word, which firmware 3.65 reports as zero.
`monitor deadlock`
reports cycles among threads waiting on mutexes, lightweight mutexes
and read/write locks in the stopped process. `monitor files` lists open
descriptors for the stopped process, including both paths, the handle,
flags, file length and current position. `monitor memory-blocks` reports
exported process blocks. `monitor allocate-data SIZE` allocates native read/write
tool-memory block for the attached process. Size must be a positive multiple
of 1 MiB. The SDK exposes no separate release command for this allocation.
`monitor thread-info` gives native thread state,
priorities, affinity and wait details. It also exposes `sdk_thread_state`
and `inside_syscall` for the status before debug suspend, alongside the
raw status word. `sdk_wait_state` names the SDK `eWaitType` when it
recognizes the raw `wait_type`. `monitor stack-usage` gives current
and peak stack use for threads and fibers, with `null` for unavailable
values. Install Capstone on the
bridge host for software single-step. Stepping
handles ordinary ARM and Thumb instructions, including Thumb IT predicates
and supported PC-changing instructions.
Load the exact ELF and its runtime section addresses in GDB for symbols.
Use `detach` to remove debug points and resume the process.

While stopped, search memory with `monitor search-memory`. Search
patterns contain hexadecimal bytes or words. Use `-u b|w|d|q` for unit
size, `_` for any value in one unit, `-s N` for a byte stride, and
`-t` for elapsed search time.

```gdb
monitor search-memory -u w -s 2 -t 0x81010000 l0x4000 1234 _ abcd
monitor save-mem "range.bin" 0x81010000 l0x4000
monitor load-mem "range.bin" 0x81010000 l0x4000
```

`monitor load-mem FILE BEGIN` loads the whole file. An exclusive end
address or an `lSIZE` bounds the write to that range and the available
file bytes. File paths are on the bridge host. To use symbols or
expressions from the current GDB frame, source `devkit/gdb_memory_commands.py`
and use `vita-search-memory`, `vita-load-mem` or `vita-save-mem` with the same arguments.
Quote expressions that contain spaces.

`monitor nop-instructions [ADDRESS [COUNT]] [arm|thumb]` replaces
instructions while preserving their widths. The default is one
instruction at the stopped PC. Supply the ISA for a raw even
address away from the PC. Each request uses one ISA. Split any range
that crosses an ARM/Thumb boundary into separate requests.
`vita-nop-instructions` also resolves ARM and Thumb function symbols
in GDB.

Memory ranges accept a start and an exclusive end or a byte length
prefixed with `l`. For `save-mem`, a start alone reads 16 KiB. The
binary file is written on the bridge host. Pass `--replace` to replace
an existing file.

Start the bridge with `--follow-appmgr-exec` to stop at the entry of an
AppMgr replacement launched by the attached title. The bridge switches
to the new PID. `monitor stop-reason` shows the transition, and GDB can
query the replacement's loaded modules. Load symbols for the new
executable before stepping through its code.

Use `--follow-child-load` to request an entry stop for a debuggable child
started by the attached process. The bridge checks the native stop state
and entry PC before switching to the child, then detaches from the parent.
`monitor stop-reason` reports both PIDs. The bridge follows one process
at a time. Load the child's symbols after the switch.

`monitor stop-info` reports the last native stop record, the stock English
title when it can be determined from the reason code, and the GDB signal
used for that stop. Its `generic` flag identifies a fallback `SIGTRAP`.

`monitor suspend-info` shows the last native suspend result and an
`already_suspended` flag. Result `0x20056` means the process was already
stopped and the reply carries no snapshot. A successful stop includes the
process and thread snapshot, the count of threads that did not stop, and
the raw ID slots. Firmware 3.65 can return zero-filled slots for a nonzero
count. The separate `unsuspended_thread_ids` list shows only known IDs.

Start `deci4p_host.py` with `--events FILE` to record typed JSON Lines.
While a debugger is attached, the file includes DBGP thread and PRX
lifecycle notices and complete process and thread snapshots at stops.
DBGP and LOADP rows retain native timestamps when the firmware includes
them. Console records use separate event names in the same file.

GDB clients that advertise `multiprocess+` receive the full 32-bit native
process exit code in `$_exitcode`, including in a single-process session.
Older clients receive the traditional low byte. The typed DBGP exit event
records both the signed `exit_code` and the SDK's unsigned `sdk_exit_code`
regardless of the GDB client. The legacy eight-byte process-exit notice
has `ticks_us: 0` and `timestamp_recorded: false`.
The SDK supplies native stop codes and attributes. The bridge uses a
generic `SIGTRAP` for native codes without a dedicated GDB mapping.

Use the control socket for live lifecycle subscriptions.

```sh
python3 devkit/psp2_input.py "$SOCK" events loading
python3 devkit/psp2_input.py "$SOCK" events debug
```

The loading stream carries LOADP process and module notices. The debug
stream carries DBGP lifecycle, stop and core dump notices. Each command
receives new events as JSON Lines while other clients can continue to
launch or debug the title. Ctrl-C closes only that subscription.
`psp2_input.py "$SOCK" events performance-analysis` follows PAMP trace
notices seen by this host. Each observer has a separate subscription, so
it can close independently of the capture pipe and the other observers.
`psp2_input.py "$SOCK" events monitor` streams the typed events observed
by that debug host in receive order, including device and protocol state,
loader and debugger notices, console output, file operations and queue changes.
`events file-serving` receives native RDRFP mount and unmount notices,
plus changes to the host root and case sensitivity.
`tm_reports.py --socket "$SOCK" mount-fs ux0 [DEVKIT]` and `unmount-fs ux0 [DEVKIT]`
use the stock shared savedata mode on the current owner, also in its interactive prompt.
The shared `ux0:data/savedata` area requires native savedata metadata, such as the
metadata created when a title saves through AppUtil with that area as `savedata0:`.
Empty-area mounts return native RDRFP error `0x12002`.
`title_lifecycle.py SOCKET busy` queries the managed title queue.
Use `watch-busy` or `psp2_input.py SOCKET events operations` to follow its
busy and idle transitions through the same control socket. The `operations`
channel also publishes native progress, cancellation and completion by
operation ID. A cancelled host wait retains `target_pending` until the
native command finishes.

`monitor pipeline ADDRESS BYTES [arm|thumb]` reports static VFP and NEON
timing for a live code range. The built-in estimator uses Capstone. For
the ProDG model, install Unicorn on the bridge host and pass
`--sdk-debug-server FILE` with `PSP2DebugServer_x64.exe` version 3.60.1.2
from the Debugger installer. The report includes cycle totals, dependency
addresses, pipeline flushes, and ambiguous VFP/NEON modes. Capstone adds
instruction mnemonics when installed. You can also analyze saved code.

```sh
python3 devkit/a9_pipeline.py code.bin --address 0x81000000 --thumb \
    --sdk-debug-server /path/to/PSP2DebugServer_x64.exe
```

### Connect to a USB DevKit over the network

Connect the DevKit's data USB port to the machine running `tm_relay.py`.
The TCP endpoint is on that machine. From a workstation, the existing
DECI4p host and its control socket can use this link for file serving,
launches, and debug protocol requests. The separate CP cable can still
serve the console and power controls.

Start the relay on the machine with the DevKit's CP and Vita USB cables attached.

```sh
python3 devkit/tm_relay.py
```

The relay listens on loopback port 8540 by default. On the workstation,
forward the TCP port in one terminal and start the debug host in another.

```sh
ssh -N -L 8540:127.0.0.1:8540 memoryhunter
python3 devkit/tm_network.py units 127.0.0.1
python3 devkit/deci4p_host.py --network 127.0.0.1 --host0 "$HOST0" --control "$SOCK"
```

`tm_network.py discover ADDRESS` sends the SDK's UDP discovery request to
a host on the reachable network. For servers with several DevKit units,
use the ID reported by `units` with `deci4p_host.py --unit ID`.
Use `discover --range START END` to filter IPv4 replies. Add
`--subnet MASK` for directed broadcasts to the subnets covered by the range.
Repeat `--rule START END MASK` to combine SDK find rules. A mask of `0`
selects paced unicast discovery instead of directed broadcasts.
A masked rule sends three probes to the starting subnet's broadcast
address. Its end address is exclusive, with `0.0.0.0` allowing all replies.
Use `discover --inventory` to include each reachable host's units, names,
hardware IDs, power states and SDK and CP versions without claiming a unit.
Add `--progress` for JSONL updates on stderr as each discovered host's
inventory is read, or while each `--rule` scans.
To cancel a discovery from another terminal, start it with
`discover --control "$SCAN_SOCK"` and run
`python3 devkit/tm_network.py discover-cancel "$SCAN_SOCK"`.
Use a separate socket path for each concurrent search. Cancellation wakes
the UDP wait or takes effect after the current inventory query returns.
For a fresh boot, allow the same 25 seconds after attaching that
`session.sh` uses before launching a title.
Set `LAST_EVENT_TIMEOUT=SECONDS` to end a session launch after that long
without console or loader activity. `NO_PROGRESS=1` suppresses boot and
launch progress while preserving load replies and end reasons.
An ordered session shutdown records `target_forced_power_off` in
`OUT/power-events.jsonl` when its final state check leads to a force-off
attempt. The accompanying CP power output reports the resulting state.

Start `tm_relay.py --shared` to let multiple TCP clients select the same
USB DevKit. Each command protocol, such as DBGP, has one owner at a time.
Notification clients can subscribe without taking that ownership. The
relay uses exclusive unit selection by default.

To serve multiple DevKits from one relay, specify each board's CP and Vita
USB port paths explicitly. The paths use the Linux USB port notation
shown in `/sys/bus/usb/devices`, such as `1-2.3`.

```sh
python3 devkit/tm_relay.py --shared \
    --usb-unit 1 1-2.1 1-2.2 --usb-unit 2 1-2.3 1-2.4
```

Select a unit with `--unit ID`. Raw CP operations such as Battery Monitor
use the selected unit on multi-unit relays. `--cp-control-unit ID` binds
the optional local control socket to one of the listed IDs.

Use `tm_network.py target-events HOST --seconds SECONDS` with the shared
relay to follow target settings, IP changes, boot mode, power transitions
and system errors as JSON Lines. `--unit ID` selects the unit on the host.
Use `tm_network.py monitor "$SOCK"` to stream these CP notices alongside
the debug host's monitor events and console output. Start the debug host
with a registered `--target` through the shared relay. The monitor uses
the session's verified hardware ID and unit to open a CP observer. Press
a key in a terminal, use `--seconds SECONDS`, or press Ctrl-C to stop.
Each stream keeps its own event order. Closing the monitor leaves the
debug host's process and protocol ownership in place.
Where the registered owner's client label has an exclusive protocol in
the NETMP registration list, `target_connection_state` reports the
current connection and stock connection-info text at attach.
The control stream begins with a subscriber-local
`file_serving_root_state` snapshot of the current host0 root. Later
`file_serving_root_changed` rows report actual changes in that stream.
Both `monitor` and `target-events` begin their CP stream with a
`target_power_state` row when the native power-state query succeeds.
The row preserves the raw state and the SDK's completed operation
mapping. Subsequent native transitions appear as `target_power` rows.
The CP stream also reports `target_name_state` for the initial nickname.
Source `query` identifies the native setting. If that name is blank or
unavailable, a matching cached nickname from an explicit `--registry FILE`
is used first, followed by the verified hardware ID. Those sources are
`cached` and `hardware_id`. Attaching a monitor leaves the cache unchanged.
Add `--event-viewer` to include unsolicited provider XML and Event Viewer
records from the same CP observer. On the owned host's initial file-serving
snapshot, each subscriber also receives the local `_TMSERVER_` provider
definition before subsequent file-serving records. That row uses
`source=host` with the verified owner hardware ID and relay unit.
If the same owner already saw a native provider definition, the subscriber
also gets its latest copy with `source=cached_notification` before live CP
events. A cold startup or completed power-off clears that cache.
Use `--event-viewer-schema-events JSONL TARGET_ID` with an explicit
`event_capture.py record --schema-events` file to replay and follow its
accepted query callbacks. It starts at the first record and selects the
specified capture target ID, which can differ from the relay unit. Each
row keeps its query source, provider title, XML and capture timing fields.
Use `--event-viewer-query-errors JSONL TARGET_ID` to replay and follow
schema-query failures in an explicit `event_capture.py record --query-errors`
file. It selects one capture target ID and preserves the native result,
packet index and observation timestamp in journal order. Clock-query errors
stay in the recorder file. This source is local and read-only. Stock routes
its separate COM notification by SDK target ID.
Use `--event-viewer-callbacks JSONL TARGET_ID` with a recorder's
`--schema-callbacks` file to keep queried definitions, native schema
announcements and requester-side schema refusals in one ordered stream.
The rows keep their original capture identity and source fields.
Use `--loading-progress-events LIVE_JSONL LOADING_ID` with a launcher's
`--sdk-loading-live` file. The monitor replays the named launch from the
first row and follows complete appended rows. The output keeps the file's
initiating peer, unit, and operation metadata alongside the monitor's
independent CP and control streams.
Add `--registry-events` to follow local
registration changes committed after the monitor starts. To select a
different registry, set `--registry FILE` before the `monitor` command.
Add `--relay-presence-events JSONL` to follow USB attach and detach records
from one relay's existing `--events` journal. The monitor starts at the
current end of the source and preserves its unit, bus and address fields.
Add `--relay-session-events JSONL` to follow the relay's unit selection,
client connect, client disconnect and unit release records. It also starts
at the current end and preserves the relay-local unit, peer, client name
on connection records and UTC timestamp. Use the same journal for both
switches to see the relay's USB and session events alongside the native
monitor output.
These are host-level events for the supplied journal, including units
outside the selected debug socket set.
Add `--event-viewer-filter-events STATE TARGET_ID` to one owned socket's
monitor to follow filter revisions from an existing `event_capture.py
filter` SQLite state. Use the Event Viewer target ID associated with that
state. It can differ from the relay's unit number. The monitor reads the
state without writing it and publishes new revisions in commit order,
tagged with the verified DevKit identity. The native Event Viewer stream
keeps its existing raw records and layout.
Pass several already-owned control sockets to monitor several registered
DevKits together. Each target row includes its verified `hardware_id`
and `unit`, and registry events appear once. An unavailable socket is
reported and skipped when more than one socket is supplied. Repeated
hardware IDs share one observer.
Use `--follow-registered` to allow late advice for the supplied owner
sockets. The initial set is limited to owners listed in the selected
registry. Later registrations can add a matching observer when the named
socket already has an owned session with the verified hardware ID.
Registration, deletion and default changes retain their event records.
Deletion leaves a live observer attached until its owner socket closes or
the monitor ends. Set `--seconds` to bound the entire follow window. The
fixed-owner filter revision option uses the ordinary monitor mode.
`tm_network.py info HOST` combines native identity, expiry, power, software,
CP and USB fields in one report. `--connections` also queries protocol
owners using a temporary observer connection.
`power HOST reboot --async-request ID` returns after native acknowledgement.
The relay's `--events` log retains `target_power_progress` rows with the
same `request_tag` after the requesting connection closes. Ongoing boot
and resume rows also include the CP's native `percent` value. The
percentages are relay-local. TCP clients receive the power start and
completion notices.

Use `tm_network.py error-description 0x8004031f` to look up an SDK HRESULT
and its symbol aliases. Add `--sdk-dll PATH` with `psp2tmapi_x64.dll`
3.60.0.2 and install Unicorn to obtain the original SDK message.
`--language japanese` selects the SDK's Japanese text.
`tm_network.py sdk-info DLL --server EXE --expected-revision 18` reports
the audited automation DLL and server build, feature number and local
interface compatibility result from those stock files.

Use the relay's `--cp-control` socket to coordinate debugger ownership
for a particular process. Each debugger keeps its own session open.

```sh
python3 devkit/tm_network.py process-lock /tmp/tm-control.sock Debugger-A
```

Send one JSON object per line. These requests enable notifications and
request ownership of PID 339693.

```jsonl
{"id":1,"action":"advise"}
{"id":2,"action":"request","pid":339693}
```

Replies carry the request `id`. Notifications carry an `event` name.
Use `query` to read the current owner, `transfer` with `allow` and an
optional `message` to answer an ownership request, and `release` to offer
the lock back. Answer a `lock_release` offer with `reclaim` and an
`allow` boolean. Use `unadvise` to stop notifications. The relay releases
locks when the session disconnects or the target reports that the process
exited. NETMP protocol registrations keep their own ownership.

On the same relay socket, `tm_network.py protocol-use SOCKET NAME` opens
an application-description session. Send one JSON object per line with
`id`, `action` and the numeric `protocol`. Use `set` with an `application`
string to publish the description and get other applications already using
the protocol. Use `query` to list all descriptions or `clear` to remove
your own. Closing the session clears its descriptions.

`tm_network.py unregister TARGET [TARGET ...]` removes the selected saved
registrations in one transaction. Quote `'*'` to select every registration.
Run `tm_network.py find HOST [HOST ...]` to query DevKit inventories directly
over TCP. Without host arguments, `find` uses local UDP discovery first.
Use `--connections` to include the SDK ownership string in JSON, or
`--sdk-table` to display the same inventory in the SDK's columns.
Use `find --progress` to see scan, inventory and completion progress on stderr.
With `discover --inventory --progress`, the terminal 100-percent row
contains the full returned inventory and its success result.
Use `targets --sdk-table` for the headerless stock roster with a default
marker. `info --registered [PATTERN ...]` queries saved DevKits by hardware
ID or name. With no pattern it selects the default. Quote `'*'` or `'@'`
to query all registrations. Add `--control SOCKET` to include file-serving
and console settings from the verified matching host.
Add `info --sdk-text` to print portable fields using the SDK's report
labels. Expiry timestamps are shown in UTC when the CP supplies one.
Run `tm_network.py name NICKNAME [TARGET]` to set a registered DevKit's
nickname. The confirmed value updates its cache and the local alias still
selects the same hardware ID.

Run `tm_network.py protocol-register HOST PROTOCOL` to reserve one protocol
and print its status and inbound messages as JSON lines. Press a key to
release it, or use `--seconds` for a timed subscription.

For a packet capture, start the relay with `--cp-control /tmp/tm-control.sock`.
Run `pcap` on the relay host to start or stop logging. The capture contains
the SDK TCP and discovery UDP traffic in Sony's Ethernet PCAP format.
Provide a second file and a size in MiB to alternate between the files.
Use `netlog` to stop after a keypress or when stdin closes. The relay ends
that capture if the control connection closes.

```sh
python3 devkit/tm_network.py pcap /tmp/tm-control.sock sdk.pcap
python3 devkit/tm_network.py pcap /tmp/tm-control.sock
python3 devkit/tm_network.py netlog /tmp/tm-control.sock interactive.pcap
```

Use `tm_network.py cp-busy /tmp/tm-control.sock` to check the selected
unit's managed CP queue. The relay's `--events` stream emits `target_busy`
and `target_idle` when that queue starts or drains.

Run power operations over the SDK TCP port, including when VitaOS is off.
The relay completes the CP shutdown or standby handshake even if the TCP
client that started it disconnects.

```sh
python3 devkit/tm_network.py power 127.0.0.1 state
python3 devkit/tm_network.py power 127.0.0.1 on
python3 devkit/tm_network.py power 127.0.0.1 standby
python3 devkit/tm_network.py power 127.0.0.1 on
python3 devkit/tm_network.py power 127.0.0.1 reboot-lock-screen
python3 devkit/tm_network.py power 127.0.0.1 off
```

Boot and resume commands wait for the CP completion notice. The direct USB
link has its own state, visible through `usb-info`. When the DevKit is
already in standby, `off` uses the CP force-off command because the
firmware refuses a new VitaOS shutdown request in that state.

Use `tm_network.py force-disconnect NAME` to disconnect other SDK
clients from a locally registered DevKit. Omit the name to use the
default registration, or pass a hardware ID.

The relay reads the board ID, versions, power state, and target name from
the CP cable when Sony's Target Manager requests them. Keep that cable
attached and stop any CP console reader while the relay handles those
requests.
`tm_network.py properties 127.0.0.1 CPID` reads the board property, and
`tm_network.py properties 127.0.0.1 --runtime SdkVersion` reads the running
target's SDK version. `software-info HOST` lists the available runtime
software properties. Pass property names to select a subset, or add
`--versions` to show the SDK and SysCon versions in SDK display format.
The report includes system and VSH revision fields when the firmware
supplies them. It also retains the original property values.
`units HOST` and `discover --inventory` show the separate Network
Manager version advertised in the TCP greeting. The shared relay currently
advertises a zero version word.
`tm_network.py settings 127.0.0.1` lists the CP's cached settings. Use
`setting HOST KEY` to read one listed key. Both commands accept
`--at-boot` to read the values recorded at system start.
`settings-layout HOST FILE` saves the native settings-layout XML.
Pass `--unit 1` on the local relay to read it with VitaOS off while the
CP mini-USB cable is connected.
`set-setting HOST KEY --int VALUE` submits a typed setting write. Use
`--string` or `--binary HEX` for those value types. The write reply
acknowledges submission. `settings-events --seconds SECONDS` reads the CP
mini-USB stream and reports whether a change was applied, queued for a
reboot, or failed. Use `--cp-stream FILE` to read an existing raw capture.
With a shared relay, use `settings-events --host HOST --seconds SECONDS`
to receive those notifications over TCP. Use `--name KEY` to filter the
setting records.
`settings-resync HOST` requests a settings cache refresh on the next boot.

Start the relay with `--cp-control "$CP_SOCKET"` to queue cancellable CP
requests over a local Unix socket. Pass the socket in place of `HOST`
and use `--cp-client ID` to group property and settings requests.
For example, run the first command in one terminal and inspect or
cancel it from another.

```sh
python3 devkit/tm_network.py --cp-client audit settings-layout "$CP_SOCKET" layout.xml
python3 devkit/tm_network.py cp-commands "$CP_SOCKET"
python3 devkit/tm_network.py cp-cancel-client "$CP_SOCKET" audit
```

`cp-cancel-current` interrupts only the active managed CP wait.
`cp-cancel-client ID` also removes that client's queued requests.
The relay reports host result `0x80040280` for either operation.
A request already sent to the CP retains its native reply after the
host wait ends. Inspect it with `cp-status SOCKET ID --frames`.

`network-info HOST --interface lo0` reads the running DevKit's network
stack counters, DNS addresses, and selected interface. Repeat
`--interface` for more interfaces. `network-emulation HOST wlan0 --option 0`
reads the selected Wi-Fi emulation profile. These diagnostic commands hold
DBGP until the query completes. In exclusive mode they hold the unit's
direct link as well.
Pass `--save-parameters FILE` to save the native 512-byte record. Apply
a record with `network-emulation-set HOST wlan0 --parameters FILE` or
apply an SDK preset with `--preset 1` through `--preset 4`.
Use `--save-profile FILE` to save SDK-compatible YAML. Apply a profile
from `psp2ctrl get-network` with `network-emulation-set HOST wlan0
--sdk-profile FILE`. YAML import requires PyYAML.

To save a DevKit for later sessions, register it by its hardware ID through
the relay. The first registration becomes the default.

```sh
python3 devkit/tm_network.py register 127.0.0.1 --name RemoteDevKit
python3 devkit/tm_network.py targets
python3 devkit/tm_network.py default RemoteDevKit
python3 devkit/deci4p_host.py --target RemoteDevKit --host0 "$HOST0" --control "$SOCK"
```

Select discovered devices by hardware ID with
`tm_network.py register HARDWARE_ID... --inventory FILE`, where `FILE`
contains `discover --inventory` output. Registration rechecks each CPID
against its relay and resolves the current unit numbers before saving.
`tm_network.py cached-name TARGET --refresh` saves the CP's reported name
in a separate registry field. `cached-name TARGET` reads the saved name
offline, and the registration's local lookup name remains the selector.

Omit the value after `--target` to use the default. The host verifies the
CPID before connecting and can find the same board if its unit number
changes. `tm_network.py unregister RemoteDevKit` removes the saved entry.
The registry lives under `$XDG_CONFIG_HOME/psp2-tooling`, with
`~/.config/psp2-tooling` as the fallback. Use `--registry FILE` to select a
separate registry.

Use `tm_network.py targets --connection-state` to query the current
protocol owners of each registered DevKit. `first-available` returns the
first registered match in listing order, or `null` when none is available.
Use `first-connected --control SOCKET` or pass `--control SOCKET` to
`targets --connection-state` to include an active `deci4p_host.py --target`
session. The control reply reports the CPID verified during connection.
A console-only observer leaves a unit available. An exclusive protocol
registration marks it in use. The shared relay supports inspection while
the DevKit is powered off.

Use `targets --name 'qa*; lab*'` or `targets --hardware-id '0123*'` to
list registrations matching an SDK wildcard pattern. Matching is
case-insensitive and accepts semicolon-separated alternatives.

`tm_network.py events` reads registration and default changes as JSONL.
Pass `--after SEQUENCE` to resume from a saved position or `--seconds N` to
follow new changes while the command is running.

Sony's `psp2ctrl` can also use the relay. Run `find` and `pop` with the
address reachable from the SDK host, then use the reported hardware ID with
`connect`, `plist`, and `disconnect`. The relay learns the running DevKit's
protocol routes and aliases from its USB announcements. It also forwards
read-only CP requests for expiry, the CP clock, and CP event log XML.
`tm_network.py usb-info 127.0.0.1` and Sony's `psp2ctrl info` report the CP
and direct USB links, their negotiated speeds, and the DECI4p packets and
bytes handled since the relay started. The relay uses the SDK's unavailable
driver information flag with libusb.
`tm_network.py protocol-info HOST ID` reports the announced protocol node,
version, compatible limit and current registration.

### File serving and console cache

The running debug host exposes its `host0:` directory and filename lookup
through the control socket. A root change affects subsequent opens. Existing
descriptors continue to refer to their open files.

```sh
python3 devkit/psp2_input.py "$SOCK" file-serving-root
python3 devkit/psp2_input.py "$SOCK" file-serving-root /absolute/path/to/host0
python3 devkit/psp2_input.py "$SOCK" fscase off
python3 devkit/title_lifecycle.py "$SOCK" launch --mapping-file host0:/app/settings.psp2path host0:/app/fixture.self
```

Use `fscase on` for exact spelling or `fscase inherit` for the backing
filesystem's behavior. The host writes root and case changes to its `--events`
JSONL stream. AppMgr applies the native mapping file, including app0, overlays
and the savedata0 directory.

Enable the in-memory console cache with
`psp2_input.py "$SOCK" cache-size 256`. Use `console-cache-index` to read
the current packet index, `console-cache 0` to fetch retained packets after
index 0, and `console-cache-clear` to discard retained packets. The default
capacity is zero.
`console-cache-query '{"port":0,"pid":123,"match":"warning"}'` selects matching
records. `console-cache-clear '{"port":0}'` clears a single port.
Use `--console-log-dir DIR` with `--console-log-mib MIB` and
`--console-log-keep COUNT` to retain separate rotating logs per port.
Use `--console-log-mode process` or `both` for files named `pid-XXXXXXXX.log`.
Add `--console-processes known` to keep only PIDs with native process
metadata or `--console-processes games` for the SDK's game selection.
`--console-processes all` keeps every PID and adds resolved executable
names to typed console events when metadata is available. The host queries
the process list when DBGP is idle. It also uses native launch metadata.
Repeat `--console-log-map NAME=STREAM[,STREAM...]` to write grouped files
such as `--console-log-map stdio=stdout,stderr`.
Add `--console-log-lines` for the SDK's interleave behavior in grouped
files. Each packet releases all complete lines from its source stream, or
the full buffer at 255 UTF-8 bytes. Pending fragments are discarded on disconnect.
Cached records include the device's thread ID and PA timestamp.

Start the debug host with `--events EVENTS.jsonl` to retain typed console
packets. Use `python3 devkit/console_output.py EVENTS.jsonl --follow` for text,
or select `--format csv` or `--format xml` for the SDK report fields.
For a live subscription use `python3 devkit/console_output.py --socket "$SOCK"`.
Use `console_output.py --target [KIT]` for direct viewing through a shared
Target Manager relay. The viewer registers the selected console streams.
Use `--pid` to filter native target output by process ID.
Add `--from-index INDEX` to replay retained console packets before the live
stream. The host captures the cache boundary when you subscribe. Start at
index `0` to read all retained packets, or use the current `console-cache-index`
as a starting point for a later subscription.
`psp2_input.py SOCKET events console from INDEX` exposes the boundary,
cached packet indices and live events as JSONL.
When the host has `--console-processes` enabled, cached records retain the
process label assigned when they were received.
The cache also retains decoded CP and kernel packets. `console-cache-query`
can select CP with port `129` or the kernel lanes with ports `144` through
`147`.
Use `--match REGEX` to display matching packets and `--replace TEXT` to
replace the first match in each displayed packet. Replacement strings use
Python backreferences, for example `--replace 'frame \1'`.
Add `--literal`, `--ignore-case`, or `--whole-word` to change how the viewer
matches text.
`--channel user` selects stdout, stderr and user streams. `--channel stdonly`
selects stdout and stderr. Use `--pid PID` for one process and a stream
name or number for one stream. `psp2_input.py "$SOCK" events cache` follows
cache updates and clears.
Use `--process-name NAME` with metadata-enabled events to select a process
by its executable basename.

Send input to the DevKit console over a control socket whose host serves
TTYP0. Use `--usb --cp-console` to combine USB launch and debugging with
CP console I/O on one control socket. Use `--cp-usb` for a console-only
host. The CP link needs exclusive ownership in either configuration.

```sh
python3 devkit/console_input.py --socket "$CP_SOCK" --text "hello" --echo
python3 devkit/console_input.py --socket "$CP_SOCK" --file commands.txt
python3 devkit/console_input.py --socket "$CP_SOCK" --keys
```

The target reads the shared TTYP0 input queue through its standard input.
`--pid` and `--tid` populate the packet header. The acknowledgment
confirms receipt at TTYP0, while the application's reads consume that queue.

`launch_console.py` launches through the existing host, follows native
replacement notices, and returns the observed process's exit code. Put runner
options before the target path.

Use `launch_console.py --sdk-help full` or `--sdk-help compatibility` to
look up stock psp2run options and their Linux equivalents. `--sdk-help`
and the standalone SDK help spellings `'/?'`, `/help`, and `/h` show both
inventories without opening a target connection.

Start with `--psp2run-compat` to translate legacy `psp2run` options. Put
connection options before the SDK switches. Use `--` before an absolute
executable to distinguish it from slash options. Arguments after the
executable are passed through, including arguments that look like options.

```sh
python3 devkit/launch_console.py --psp2run-compat --socket "$SOCK" \
    /p -- "$HOST0/app/eboot.bin" /game-option -titleid VSDK00007

python3 devkit/launch_console.py --psp2run-compat --registry "$REGISTRY" --host0 "$HOST0" \
    /d /w /tMyKit -- "$HOST0/app/eboot.bin"
```

Compatibility mode defaults to no-wait and never-disconnect. Use a
caller-owned `--socket` for those modes or `/d` with `/w`, `/p`, `/c`
or a timeout for a scoped registered launch. That route accepts target
selection, reboot and force-connect switches. `/da` requests an acknowledged
disconnect after the run. To use `/da` on an existing socket, start the
registered debug host with `--allow-control-release`. The host checks the
local user's identity when opening a dedicated control connection for the
release and requires its other clients and pending operations to have
finished. The launcher waits for both native release replies. The host then
exits and stops serving its host0 directory.
The launcher rejects the ineffective stock `/a` switch and combinations
that need simultaneous input paths.
With `/c /i`, redirect stdin to use the supported line-input route.

```sh
python3 devkit/launch_console.py "$SOCK" --console stdonly --input commands.txt \
    --log run.xml host0:/app/eboot.bin -titleid VSDK00007
```

Use repeatable `--prx DEVICE_PATH` for the full-mode SDK `/prx` option.
The launcher asks LOADP to load each module in order, then starts each
module before releasing the application's main thread. `--debug` keeps
the debugger attached. A failed module request cleans up the PID created
for that launch.

```sh
python3 devkit/launch_console.py "$SOCK" --console stdonly \
    --prx host0:/plugins/first.suprx --prx host0:/plugins/second.suprx \
    host0:/app/eboot.bin -titleid VSDK00007
```

To run from the registry without a debug host already running, start the
command with `--target KIT --host0 DIRECTORY`. Omit `KIT` after `--target`
to use the saved default. `--registry` selects a registry file and `--reboot`
optionally restarts the selected DevKit before launch.
Add `--no-progress` to hide connection and reboot progress. Launch errors
and the title's selected console output still appear.

For a registered launch from off or standby over a relay that forwards
native power progress, add `--reboot --sdk-loading-progress - REPORT_JSONL`.
The dash selects the initiating TCP session. For a local loopback relay, its
`--events` JSONL file can serve as the source as well. Give a new output path.
The runner matches the power-on request and managed `host0:` launch, then
writes the SDK Loading progress sequence. A standby resume can report
`0, 2, 50, 100` when the CP sends only start and completion.

For live delivery, add `--sdk-loading-live LIVE_JSONL` to the TCP form.
The launcher flushes rows during power-on and while waiting for LOADP.
Each live row has a stable `loading_id`. The native title operation ID
appears on the LOADP rows after the launcher submits the title. The
completed report keeps its existing format. Use distinct paths for the
live and completed files.

```sh
python3 devkit/launch_console.py --target KIT --host0 "$HOST0" \
    --console process --log run.xml host0:/app/eboot.bin -titleid VSDK00007
```

The temporary host serves `host0:` for the foreground run. If you stop the
runner early, it requests termination of the PID it launched or its confirmed
replacement before closing the host. Use a persistent socket for `--spawn`
and `--suspended` so file serving continues after the command exits.
For a SELF path, pass `--priority 123` and/or `--stack-size 0x60000` before the
path to override its main thread's launch settings. Omit them to use the
SELF's own settings. Both can be combined with `--working-directory` and
`--mapping-file`.
Add `--legacy-target` to follow the older runner's target order. It uses
the explicit kit, then `PSP2TARGET`, then a sole registration, then the
connected kit identified by `SOCK`, and finally the first available kit.
Use `--force-connect` with a new registered launch to replace the current
owner of a kit on a shared relay. When the selected kit has an exclusive
protocol owner, the verified launch session asks the relay to disconnect
the other clients for that unit before starting the title.

If the DevKit console is routed through CP, start the relay with
`tm_relay.py --shared --cp-console`. The relay uses the unit's existing CP
reader for registered TTYP streams and returns input acknowledgments to
the client that sent each request. Without `--cp-console`, the relay uses
the direct Vita USB console route.

Use `--host-path` when the executable argument is a local path. It must
resolve inside the current `host0:` root. `--fsroot DIRECTORY` applies
a different root to the running host before the launch request.
`--device host0` also accepts that local executable form. `--device sd0`
selects an `sd0:` path and `--device raw` passes an explicit Vita path
as supplied. The XML transcript records the device and ownership mode.

Use `--console process` for the title's user streams, `user` for all
user streams, or `all` for every stream. `--tty-format csv` and `xml`
write structured output for every stream. A separate `--log` includes
the same events and selects its format by extension or `--log-format`.
Use `--input -` for piped stdin, `--keys` for terminal keystrokes, or
`--input-socket` for an existing separate CP input host. `--spawn` returns
after the launch reply, and `--suspended` returns after create-only LOADP.
`--timeout` bounds total observation time. `--last-event-timeout` stops
after a quiet interval on the native event stream, and `--exit-on-text`
stops on a stream match. With a persistent socket, these stop the watcher
and leave the title running.
By default the watcher observes debugger notices through its subscription.
Use `--debug` to reserve DBGP, create the title stopped, attach and resume the
main thread returned by LOADP. It follows confirmed AppMgr replacements and
releases its attachment when the runner ends. An existing DBGP owner causes
the runner to return before launching anything. With `--debug --kill`, a
matching native stop and fresh process snapshot authorize termination of the
runner's selected PID. The XML transcript retains the `StopNotification`
result. Add `--stop-report stopped.json` for the native process and thread
records, stop reason, wait details and available registers. Register values
are native 16-byte slots written as hex. Use this option with `--kill` to
capture the register state before the process terminates.
`--echo` publishes the acknowledged bytes to console subscribers and the
host cache, and prints them locally. The echo's PA timestamp is estimated
from the most recent device output.

The TCP relay accepts `tm_network.py get-logging-level SOCKET` and
`tm_network.py set-logging-level SOCKET LEVEL` through its local
`--cp-control` socket. Use levels 0 through 6, or names such as
`none`, `warning` and `max`.

### Native packages and managed target commands

Serve the package from `host0:` and start the USB host with both cables
attached. The Vita USB link sends LOADP requests. The CP mini-USB link
receives package progress and completion.

```sh
python3 devkit/deci4p_host.py --usb --cp-title-status --host0 "$HOST0" --control "$SOCK"
python3 devkit/title_lifecycle.py "$SOCK" install host0:/sample.pkg
python3 devkit/title_lifecycle.py "$SOCK" open NPXB01693
python3 devkit/title_lifecycle.py "$SOCK" uninstall NPXB01693
```

With an existing registered TCP session, a `tm_relay.py --shared` relay
forwards package progress and completion from its CP reader to the
client that owns LOADP for that unit. The managed title command uses the
same control socket and operation slot.

Repeat `--also-on SOCKET` on `install` or `uninstall` to run the operation
on additional managed targets. Each target resolves the package path
through its own host0 root. For uninstall, `--quiet` makes an absent title
nonfatal and preserves the native result in the report.

`package_targets.py` selects saved DevKits by name or hardware ID and
prints the plan by default. The package operand is a single local file
under the served root. The selectors after it accept SDK target patterns.
Omitting them selects the default DevKit. Use `'*'` or a sole `'@'` for
all saved registrations, with the default last.

```sh
python3 devkit/package_targets.py install --host0 "$HOST0" "$HOST0/sample.pkg" 'Lab-*'
python3 devkit/package_targets.py uninstall --quiet NPXB01693 'Lab-*'
```

To submit the plan, put `--execute` and an explicit `--socket PATH` for
each selected DevKit before the subcommand. All sockets must already be
connected to their selected registrations. Install also checks that each
socket serves the chosen root. Install reports each attempted target.
Uninstall stops at the first failed request or nonzero completion status,
and at a quiet absent-title result. It lists any unattempted targets.
When the request and completion status succeed, a nonzero raw tool result
stays in the target's report and the batch proceeds.

The interactive prompt also accepts `pkg-install PATH [DEVKIT ...]` and
`pkg-uninstall [--quiet] TITLE [DEVKIT ...]`. Use an existing `--socket`
or explicitly supplied registered `--target-socket` owners. The prompt
maps the local package file under each selected owner's current host0
root before starting the batch. It returns a JSON result with each full
native completion and any unattempted targets. A leading `--quiet`
tolerates an absent title, stops the uninstall batch and retains the
native failure code and message in the report.

`title_lifecycle.py` accepts `open`, `activate`, `close` and `reopen`
for LiveArea. The prompt exposes the stock `lopen [TITLE]`,
`lactivate [TITLE]`, `lclose [TITLE]` and `lreopen [TITLE]` forms on
the supplied owner. Omit the title to select APP_HOME. Successful calls
are quiet, and a failure preserves the native LOADP result.
The managed CLI can also submit `launch`, `spawn`, `kill`, and module
commands and wait for their LOADP replies. Use `pdump PID [full|mini]`
to write a stopped process's core to `host0:` through DBGP.
`status ID` reads the operation's progress or result. The host retains
the last 256 completed results for the current DevKit connection.
`title_lifecycle.py "$SOCK" pair` invokes the controller pairing tool
on a Dolce target.

The same `--cp-title-status` session receives save data progress and
completion. Use `title_lifecycle.py "$SOCK" sd-install host0:/save` to
import the `savedata` directory from a native Content Manager Assistant
backup. It contains `savedata.psvimg` and `savedata.psvmd`. Use
`sd-format TITLE_ID` to erase one title's save data.
The formatter accepts title IDs with four letters and five digits.
Both commands use the current user by default and take `--userid SLOT`
to select an explicit user slot. For format, `--all-users TITLE_ID`
erases that title across users, and `sd-format --raw` erases the entire
`ux0:data/savedata/` area. Import uses `sd-install --raw DIRECTORY`
for the native raw import mode.

Use `tm_reports.py --socket "$SOCK" sd-install --plan LOCAL_SAVEDATA_DIR`
to check the folder as served by the existing host. The JSON report gives
the native path and request mode, plus sizes and SHA-256 fingerprints for
the two ordinary archive members it can read. Supply an existing CMA export
for the selected title and user. Firmware performs the archive validation
when the ordinary import runs.

Use `title_lifecycle.py "$SOCK" psuspend PID_OR_NAME` and `presume PID_OR_NAME` for
native AppMgr suspension and resume. The title stays suspended across
debugger detach. The managed command completes after the detach reply.
The same case-insensitive process selector works with `pkill`, `pdump`
and `snapshot`. Use a PID when a name matches multiple processes.
Use `process_snapshot.py "$SOCK" --table` for the SDK's process list
columns and text alignment.

`tm_reports.py help` lists the public stock `psp2ctrl` commands and
their Linux equivalents. Use `help internal` to include hidden variants,
or `help COMMAND` to find a specific command or stock alias. Help works
without a DevKit connection. Run external routes with their own arguments.
For the reports that `tm_reports.py` executes directly, select a control
socket with `--socket` or the `SOCK` environment variable.

```sh
python3 devkit/tm_reports.py help internal
python3 devkit/tm_reports.py help find
python3 devkit/tm_reports.py --socket "$SOCK" pobjects 0x12345
python3 devkit/tm_reports.py --socket "$SOCK" interactive
```

The interactive prompt reads commands with shell quoting and exits on EOF.
Add `--sdk-quoting` before `interactive` for the stock Windows quoting
rules. Use a separate quoted operand for a path with spaces, such as
`/LS "ux0:/folder with spaces"`. Command names and stock aliases are
case-insensitive. Live target commands use the given socket. The read-only
`default` command shows the saved default hardware ID, name and host. Use
`--registry FILE` to choose the database. `find HOST [HOST ...]` reports
only the named SDK relay hosts over port 8540. For subnet discovery, use
`tm_network.py find --sdk-table`.
The process and thread reports also accept a trailing `DEVKIT` hardware
ID or saved name. It must match the registered owner on `--socket`.
Use the hardware ID when a saved name is shared by multiple DevKits.
The `devices`, `ls` and `stat` reports read native filesystem
fields as JSON by default. Add `--sdk-fs-text` before `interactive` or an
individual filesystem report for the stock layout with legacy en-US sizes
and timestamps in the host's local timezone. Set `TZ=UTC` for repeatable times.
Text `devices` uses a registered socket to read the selected DevKit's live name
and power state. Text `ls` and `stat` use the existing RDRFP route. The text
`stat` matches names by listing the parent directory, even for a literal name.

Use `mkdir PATH`, `mv SOURCE DESTINATION` and `rmdir PATH` for native
directory creation, rename and matching empty-directory removal.
`cp [-R] SOURCE DESTINATION` copies between one Linux path and one native
Vita path. The recursive form preserves the source basename and empty
directories. Quote paths containing spaces or wildcard patterns.
The prompt reports each completed transfer and replaces existing
destination files. An upload uses the staged RDRFP replacement path.
A download replaces the entire host file, including any old tail bytes.
The stock Windows downloader opens an existing host file without truncating
it, so a shorter copy can retain those bytes. The standalone
`app_data.py cp` requires the explicit `--replace` option to overwrite.

`cpio [-r] VITA_ROOT MANIFEST` takes literal relative file and directory
paths, one per line. The prompt uses its current directory as the host
root. Blank lines and lines beginning with `#` are ignored. The default
direction is upload. A leading `-r` selects download into the current
directory. Entries are processed in manifest order, including repeats,
and the prompt checks the manifest before copying.
`rm PATH` unlinks the named file or case-sensitive basename matches.
Quote a wildcard to keep it part of the native path. `rm -R PATH` removes
one concrete directory tree, reporting its descendants before the root.

Use `screenshot app FILE` or `screenshot system FILE` in the prompt to save
one image from the selected display plane. Quote filenames with spaces.
The filename is required. The writer creates missing parent directories
and uses PNG for `.png`, JPEG for `.jpeg` or `.jpg`, and BMP for other names.
An optional DevKit selector must match the owner of the supplied control socket.

Use `info` in the prompt for the connected owner's hardware ID, name,
power, firmware, CP, USB and active host settings. Commands with an owner
socket query the verified endpoint and unit for that owner. Repeat
`--target-socket SOCKET` to scope `info [DEVKIT ...]` to a supplied roster
of owners. With no owner sockets, an explicit `--registry FILE` selects the
saved roster. The stock selectors accept names, hardware IDs and wildcard
patterns, with a sole `@` acting like `*`. The selected default comes last.

Use `list` with no operands to print the saved registrations in registration
order, with the stock default marker and columns. A supplied registered
`--socket` or `--target-socket` fills live fields for its matching row.
The remaining rows show saved names and hosts, with unobserved status fields
marked `<unknown>`. Use `--registry FILE` to read a different roster.
Use `tm_network.py targets --sdk-table` to explicitly query the saved endpoints.

Use `battery [DEVKIT]` to print the nine stock battery fields from the
registered owner. The optional name or hardware ID must match the supplied
control socket. The report shows both temperatures in kelvin, capacity in
mAh, voltage in mV, current in mA, remaining time in minutes, and both
percentages. Use `battery_monitor.py battery` for the JSON form.

Use `ipconfig INTERFACE` or `netstat` in the prompt for stock network report
text. The interface is required for `ipconfig` and accepts a name such as
`lo0`, a decimal ID or a hexadecimal ID. `netstat` takes no operands and
prints the two DNS addresses followed by four network stack counters.
Both commands borrow the supplied owner's DBGP pipe for the query and release
it before returning to the prompt. For JSON use `tm_network.py network-info`.

Use `protocol-info PROTOCOL [DEVKIT]` in the prompt with a registered socket.
For example, `protocol-info 0x12000` reports the RDRFP route and registration.
The optional selector must match the supplied owner. The report reads from
the same relay and unit through a temporary observer connection.
Use `fsroot PATH [DEVKIT ...]` and `fscase MODE [DEVKIT ...]` in the
prompt to set the active host0 directory or filename matching mode.
The debug host validates that the root is an existing directory. A
relative root resolves from the prompt's current directory. `fscase`
accepts a case-insensitive prefix of `casesensitive` or `ignorecase`.
Both commands require an explicit value and are quiet on success.
With one `--socket` and no selector, the command uses that owner directly.
Repeat `--target-socket` to select from a supplied registered roster.
The existing selector rules apply the selected default last and a failed
write stops the batch. Use `info` to read the current values.

Use `console [all|user] [text|csv|xml] [DEVKIT]` in the prompt to follow the
owner's output. The defaults are `all` and `text`. An optional DevKit name
or hardware ID must match the supplied owner. Ctrl-C or closure of the
console subscription returns to the prompt. Use the direct `tm_reports.py
--socket SOCKET console` form for formatted output without prompt text.

For a saved dump, use `coredump-object-summary FILE` to print the
synchronization-object table and `extract-userdata PSP2DMP FILE` to save the
application's callback payload. Both commands work in `tm_reports.py
interactive` without a control socket. Quote paths with spaces. The
userdata command creates a new file and preserves any existing destination.

`snapshot COREFILE FILE` extracts the saved framebuffer locally. It uses
the stock extension rules for PNG and JPEG, with BMP for other filenames,
and creates a new output file.
`pdump PID_OR_NAME PATH mini|full [DEVKIT]` captures one process using the
supplied control socket. `PATH` is an existing local directory beneath
that owner's served host0 root. The optional DevKit selector must match
the owner. The command restores its own temporary suspension, preserves a
pre-existing stop, and returns the native destination and completion status.

`psuspend PID_OR_NAME [DEVKIT]`, `presume PID_OR_NAME [DEVKIT]` and
`pkill PID_OR_NAME [DEVKIT]` act on one process through the same owner.
They accept decimal and hexadecimal PIDs or a unique exact name matched
without case sensitivity. `kill` aliases `pkill`. Successful actions are
quiet, and a failed managed action retains its native result.

A registered owner also supports `settings` and `swinfo`
in the stock text format. These forms accept an optional matching
DevKit selector and report the one owned target. Stock `settings` and
`swinfo` reject `*`, `@`, and multiple operands. The `threadlist`,
`kernelthreads`, `psockets` and `breakpoints` commands print SDK text reports.
Use `process_snapshot.py "$SOCK"` with `--all-threads`,
`--kernel-threads` or `--sockets PID_OR_NAME` for JSON.
`fsinfo` prints SDK filesystem options through the socket's RDRFP route.
`pmemory PID_OR_NAME ADDRESS SIZE` reads a bounded process range and prints
the stock hex-dump layout through DBGP.
`heapdump [view|check] -p PID_OR_NAME [MSPACE]` reads one selected process
heap through its existing owned socket. The same command with
`-c COREFILE [MSPACE]` reads a saved heap locally. `view` prints the heap
information, `check` selects the check report, and omitting the mode
combines both. `heap` is the stock alias. An omitted address uses the
exported SceLibc malloc state. Specify a hexadecimal address with `0x`
when its digits could also be read as a decimal number.
For a saved dump, a supplied zero selects address zero. It produces the
SDK's full-dump hint if the allocator state is absent there. Saved
hexadecimal addresses also accept a leading `+`.
`get-setting SETTING [DEVKIT]` prints the boot and latest values in an SDK text
report. `get-swinfo KEY [DEVKIT]` prints the named software-info key and its
typed value. Both use the registered DevKit already selected by the control
socket. An optional hardware ID or name from the default target registry must
match that DevKit. Use `tm_network.py setting`, `setting --at-boot`, or
`software-info` for JSON.

To use stock `devices` target-list selection, supply each existing owned
control socket with `--devices-socket`.

```sh
python3 devkit/tm_reports.py --devices-socket "$FIRST_SOCK" --devices-socket "$SECOND_SOCK" devices '*'
```

Selectors use saved DevKit names, hardware IDs and wildcard patterns.
A sole `@` expands like `*`, and omitting the selectors chooses the saved
default. Stock traversal deduplicates hardware IDs and visits a selected
default last. Use `--registry FILE` for a different registration database.
This form emits an ordered JSON list with each selected DevKit's storage
rows or error. Add `--sdk-fs-text` for one combined table with the live names,
fallback hardware IDs, and placeholder rows for targets that are off or in
standby. Each target's metadata is checked against its existing owner first.
The report continues after unavailable owners and native refusals.
The same option works on `interactive`. The ordinary `--socket` continues
to select the owner for the prompt's other reports.

`title_lifecycle.py "$SOCK" snapshot PID [full|mini]` takes a native dump
of a running process with the mini level as the default. It suspends the
process and restores its prior run state after the task finishes. Both
`snapshot` and `pdump` accept `--directory host0:/DIRECTORY` to select an
existing directory under `host0:`. Alternatively, use `--destination system`
to let the DevKit choose, or `--destination media` to save to the
memory card. The result reports the native output path. Use `--submit-only` with `snapshot` to
start the task and query `status ID` for its native dump ID and progress.
`cancel-dump ID` sends a cancellation to the DevKit, and `status ID`
reports the native cancellation result and completion. The firmware can
leave a `.psp2dmp.tmp` file from the interrupted capture.

Use `--submit-only` to get an operation ID without waiting. Set
`--client ID` on commands you want to cancel as a group.

For managed `host0:` AppMgr launches, `psp2_input.py SOCKET events
operations` includes the stock `Loading` projection as
`target_operation_sdk_progress`. The operation's `id` joins these
events to its result. Progress starts at 0, reaches 50 on the ready
route, and incorporates matching native process-loading notices. The
existing `loading` stream retains the native notices. The managed
result supplies the launch outcome, which can arrive after progress 100.

```sh
python3 devkit/title_lifecycle.py "$SOCK" --client publisher --submit-only install host0:/sample.pkg
python3 devkit/title_lifecycle.py "$SOCK" cancel-client publisher
```

`cancel-client ID` interrupts that client's active managed target wait
and removes its queued commands. `cancel-current` interrupts only the
current managed wait. Cancelled commands report host result `0x80040280`.
If a request has reached the DevKit, its status shows `target_pending`
until the native result arrives. The host records that result separately
and then dispatches the next managed command. For `pdump` this includes
waiting for the debugger detach reply.

Use `app_data.py "$SOCK" mount TITLE_ID` and `unmount TITLE_ID` for the
SDK's RDRFP title-data mount. Supply `--passcode-file FILE` when the
title requires its package passcode. Use `stat PATH` or `get PATH OUTPUT`
with a native path such as `Memory Card:/game titles/TITLE_ID/app0/eboot.bin`.

The same client works through `deci4p_host.py --network`. `devices` lists
the available filesystem roots and capacities, and `ls PATH` lists a
directory with file metadata. On the tested 3.65 DevKit the native service
reports `ux0:` and the `Memory Card:` virtual view. It accepts `ux0:/data/`
and denies explicit `ur0:` requests. The CP mini-USB link provides power
and console access. RDRFP uses the DevKit's direct USB data link.

RDRFP does not need an application on the Vita, so it can be used while a
title runs. Listing, reading, creating, writing and deleting files under
`ux0:/data` did not suspend or close a running title on the tested DevKit,
and the title saw the new files on its next `sceIoOpen`. Use the control
socket of the `deci4p_host.py` that already owns the USB link (for example
the one serving `host0:` for the running title); a second host cannot claim
the same USB device. `app_data.py` and `pfs_mount.py` open their own RDRFP
pipe on that socket and leave the other clients alone.

```sh
python3 devkit/app_data.py "$SOCK" put flag.txt ux0:/data/mygame/flag.txt
python3 devkit/app_data.py "$SOCK" get ux0:/data/mygame/log.txt ./log.txt
python3 devkit/app_data.py "$SOCK" unlink ux0:/data/mygame/flag.txt
```

Use `put LOCAL PATH` to upload a new file.
It uses exclusive creation and removes a partial upload if the transfer
fails. The CLI also supports `mkdir`, `rename`, `truncate`, `chstat`,
`unlink`, and `rmdir`. For timestamp changes, `chstat` takes the same
native microsecond values shown by `stat`. Python clients can use
`AppData.async_write()` and `wait_write_complete()` on the same RDRFP pipe.
Use `touch PATH` to set access and modification times to the current host
time for existing paths. Quoted `*` and `?` match names in the same directory.
Use `stat --glob 'ux0:/data/*.bin'` to query metadata for matching names.
Each row includes the native result if the entry changes during the query.
Use `rm PATH` to unlink matching names or `rm -R DIRECTORY` to remove one
directory and its contents.

Use `cp SOURCE DEST` for one host path and one Vita path. Quote `*` or `?`
in the source filename to match files in its directory. Use `cp -R` to
copy a directory under its basename in the destination.

```sh
python3 devkit/app_data.py "$SOCK" cp -R ./bundle ux0:/data
python3 devkit/app_data.py "$SOCK" cp 'ux0:/data/bundle/*.bin' ./received
```

Use `cpio` to transfer a manifest of relative file and directory paths.
Blank lines and lines beginning with `#` are ignored. Directories transfer
recursively. The host root defaults to the working directory.

```sh
python3 devkit/app_data.py "$SOCK" cpio ux0:/data/bundle paths.txt --host-root ./source
python3 devkit/app_data.py "$SOCK" cpio -r ux0:/data/bundle paths.txt --host-root ./received
```

Existing files require `--replace`. For each target replacement, the new
file is uploaded first. The original is kept until the new file is in place.

Mount the filesystem on Linux with libfuse3 and `mfusepy` 3.x installed.
The mount exposes the devices reported by RDRFP. Use `--root` to mount
one directory and `--read-only` to open a read-only view. The same control
socket works through `deci4p_host.py --network`.

```sh
mkdir -p ./vita-data
python3 devkit/pfs_mount.py "$SOCK" ./vita-data --root ux0:/data
```

The command runs in the foreground. Use `fusermount3 -u ./vita-data` from
another shell to unmount and release the RDRFP connection.

On **macOS**, the same command automatically uses the built-in NFSv3 client.
It needs only Python and macOS's `mount_nfs`: there is no macFUSE/FUSE-T
installation or kernel extension. A small server runs on a random TCP
port on `127.0.0.1` and translates NFS requests into the same RDRFP file
operations. NFS stays on the Mac; the Vita connection remains USB or the
existing TCP relay. Use an empty mount directory:

```sh
mkdir -p "$HOME/vita-data"
python3 devkit/pfs_mount.py "$SOCK" "$HOME/vita-data" --backend nfs --root ux0:/data
# From another shell:
diskutil unmount "$HOME/vita-data"
```

`--backend auto` is the default: NFS on macOS and FUSE on Linux.
`--backend fuse` explicitly selects the existing FUSE frontend. The NFS
frontend supports `--root`, `--read-only`, `--host`, `--target` and
`--power-on` with the same connection handling as FUSE. Ctrl-C or SIGTERM
requests an unmount. If files are still open and unmounting is refused,
the server keeps running; close the files and retry Ctrl-C.

The NFS mount supports file/directory reads, writes, creation, removal,
renaming, truncation, owner permission bits and timestamps. It retains
native metadata from directory replies for READDIRPLUS. File handles
follow renames made through the mount; replacement and reconnects make
old handles stale. Reopen files after a DevKit power cycle. File locking
is local to applications on this Mac; Vita applications do not share
those locks. RDRFP has no symlink, hard-link, ownership or extended
attribute operations, so these requests remain unsupported.

Metadata caches expire within one second and negative-name caching is
disabled, so changes made by Vita applications can become visible without
remounting. There is no persistent file-content cache in this server.

**Write durability:** RDRFP acknowledges writes but has no durable-sync
command. The NFS server returns `UNSTABLE` for ordinary writes and
`NFS3ERR_NOTSUPP` for synchronous WRITE and COMMIT requests, preserving
that limitation. On the tested macOS client, ordinary writes and copies
work, and `fsync()` can return success despite COMMIT returning NOTSUPP.
An application reporting a successful save therefore does not establish
that the Vita has flushed its storage before a power loss. `--read-only`
is available for inspection-only mounts.

The NFS wire tests use a temporary local RDRFP-shaped fixture. The optional
native-client tests mount that fixture with macOS's real kernel client;
they do not connect to a DevKit:

```sh
PSP2_NFS_MOUNT_TEST=1 python3 -m unittest discover -s razor/tests -p test_pfs_nfs.py -v
```

Use `--host HOST` or `--target NAME` to mount directly through an SDK TCP
host. `--power-on` lets you mount while the DevKit is off. The first
directory listing or file access wakes the kit. Root metadata and capacity
queries leave a cold mount idle. The TCP host needs both the CP and Vita
USB links. After a wake, the mount waits for the CP's native power-on or
resume completion notice and for direct USB to appear. For TCP hosts that
omit the notice, the fallback wait is 25 seconds from USB enumeration.
`--boot-timeout` sets the boot wait limit, which defaults to 60 seconds.
If a power cycle closes the connection, the next listing or file access
opens a new session. Reopen any files held across the cycle.

Sony's PFS client starts a device-list request after its power and
connection checks, with a 15-second request timeout on the reconnect
path. On the tested DevKit the RDRFP service is available on direct USB,
so the Linux mount waits for that link explicitly.

```sh
python3 devkit/pfs_mount.py ./vita-data --target devkit --power-on --root ux0:/data
```

Use `devkit_console.py --power on-lock-screen` to start VitaOS with the
SDK's power-key pulse. The `reboot-lock-screen` and
`force-reboot-lock-screen` operations wait for the CP to report off before
starting VitaOS. Stop the direct debug host before rebooting the kit.

### Battery Monitor

`battery_monitor.py` queries the DevKit over its CP mini-USB cable or the
SDK TCP relay. Release the CP console reader for direct USB operations.
The CP can return data while the Vita is powered off.

```sh
python3 devkit/battery_monitor.py version
python3 devkit/battery_monitor.py battery
python3 devkit/battery_monitor.py power
python3 devkit/battery_monitor.py voltages
python3 devkit/battery_monitor.py watch --channels both --seconds 5
python3 devkit/battery_monitor.py ac
python3 devkit/battery_monitor.py record capture.psp2battery --seconds 30
python3 devkit/battery_monitor.py inspect capture.psp2battery
```

With the SDK relay and SSH tunnel described above, run
`python3 devkit/battery_monitor.py --host 127.0.0.1 power`. All live commands
accept `--host HOST` and `--port PORT`, with port 8540 as the default.

`power` applies the CP's channel scale factors to current and temperature
samples. `config` shows the channel table, and `voltages` reads the separate
voltage records.

`record` saves the SDK Battery Monitor version 1 XML format, which uses the
same layout for `.psp2battery` and `.xml` files. The default polling
interval is 500 ms. Use `--interval-ms` to change it.
The capture includes channel definitions, UTC timestamps, raw current and
temperature readings, and the four battery fields logged by the SDK. On
CP revisions that support voltage polling, it also saves rail voltages and
their validity flags. `inspect` reads these files offline and reports scaled
values and milliwatts for paired current and valid voltage readings.
Sony's Battery Monitor 3.60.1.12 rounds channel scales to six significant
digits when it saves the file.

Use `set-charge LEVEL` for the emulated charge percentage and
`set-ac connected` or `set-ac disconnected` for the reported AC state.
Both read the value back. `set-values FIELD=VALUE` uses the SDK's raw
battery field units. `BATTERY_RM` accepts 0–2212 mAh and `BATTERY_SOC`
accepts 0–100%. The other seven battery fields are telemetry.

### Core dumps and controller captures

The native reader accepts ARM ELF core files, including gzip-compressed
dumps and copies saved under a different filename. A cancelled dump can
have a complete gzip stream and incomplete ELF data. For a temporary file
with stale note offsets, run `parse_core.py FILE --salvage-incomplete --json
OUTPUT`. It keeps the notes before the first invalid offset, reports the
discarded tail, and records the boundary in the JSON `salvage` field.

For detailed dump analysis, install [psp2_core_parse](https://github.com/shoui520/psp2_core_parse)
or [psp2_gpucrash_parse](https://github.com/shoui520/psp2_gpucrash_parse) in the
same Python environment. `--details` selects the GPU parser for an ELF
core with a `GPU_INFO` note, including gzip-compressed and renamed dumps.
It also accepts the native `psp2core-*-GPUCRASH.psp2dmp` and
`psp2core-GPUCRASH-*.psp2dmp` names, `--gpu-dump FILE`, or an explicit
`--kind gpu`. A standalone DevKit `gpu_core_dump_*.bin` is recognized by
its file header. The ordinary `parse_core.py --gdb-core` workflow is also
available.

```sh
python3 devkit/parse_core.py dump.psp2dmp --details --json analysis.json
python3 devkit/parse_core.py gpu_core_dump_example.bin --details
python3 devkit/parse_core.py dump.psp2dmp --details --gpu-dump gpu_core_dump_example.bin
python3 devkit/parse_core.py dump.psp2dmp --details --gpu-dump-dir capture-folder
python3 devkit/psp2coreview.py -q --script commands.txt --elf APP.elf dump.psp2dmp
```

In Core View scripts, `corefile status --sdk-text` and
`process status --sdk-text` print the stock status columns.
`coredump memory-coverage` reports declared and available ELF memory bytes.
For dumps with version 17 `SUMMARY_INFO`, it also names the native mini
and full memory counters. Use the `pt_load` totals to measure the saved
memory payload. A full dump can report both native counters.
`ult fiber RUNTIME THREAD` reads the saved fiber associated with an ULThread.
`coredump event-log` lists the native records in the dump's diagnostic
event log, including the title, process, thread, system tick and raw
payload. Add `--schema FILE` with matching Event Viewer XML to decode
payloads such as process lifecycle and device events. The command
preserves the original buffer and reports the saved clock fields as recorded.

Use `--gpu-dump-dir` when a process dump contains a `GPU_INFO` note and
the capture directory contains one or more GPU sidecars. The analyzer
compares the note with the sidecars, counts byte-identical copies as one
candidate, and selects a sidecar only if it is the sole consistent
candidate and all other distinct candidates mismatch. Ambiguous or
inconclusive comparisons return an error with the candidate verdicts.

Core Dump Viewer scripts can use `corefile load`, `thread select id:TID`
or `thread select #` for the SDK's exception thread. The SDK scans saved
threads in order, skips ordinary suspends, and falls back to the first
saved thread if it finds no exception. `module info` accepts indexes,
IDs or wildcards. The active group can be omitted on subsequent
commands. `module list` shows the SDK load address. `module info` reports
that address, the SDK span including address gaps, and the sum of the
saved segment sizes. The entry module also reports the recorded `path`
and the SDK's display form as `sdk_path` when the saved entry is mapped.
`process analysis` prints the saved fault with its
SDK English title and description. It uses GDB with the matching ELF
for the stack and disassembly. `process tty` prints the
saved console tail. `process save-mem FILE BEGIN [END|lSIZE]` exports
captured bytes, with a default length of 16 KiB. Begin and end can be GDB
expressions. `-o FILE` mirrors the transcript to a new file.
With Capstone installed, use `process disassembly open ADDRESS arm` or
`process disassembly open ADDRESS thumb` to open a saved instruction
stream. Use `process disassembly backwards COUNT` and
`process disassembly forwards COUNT` to move by instruction boundaries.
`process disassembly read COUNT` prints instructions and advances the
cursor. `process disassembly open "$pc"` starts at a frame expression.
`process disassembly open --mapping-only ADDRESS` uses only the matching
ELF's local `$a`, `$t`, and `$d` mapping symbols. It follows ARM and Thumb
boundaries and rejects literal data, conflicting mappings, and addresses
without a mapping.
Use `coredump applications`, `process external`, `coredump budgets`
and `coredump devices` to inspect the corresponding saved Target Manager
notes.

`process deadlock` reads the saved wait targets and lock owners. It
reports cycles and the threads blocked behind them, with object IDs,
names and recorded timeouts. It also reports missing notes and older
read/write-lock records whose owner was unavailable.

`process search-memory [-s N] [-t] [-u b|w|d|q] BEGIN END|lSIZE PATTERN...`
matches hexadecimal values and `_` wildcards in the saved memory.
Each result includes up to 16 captured bytes. As in the SDK, the
search uses complete 4 KiB pages and skips gaps. Numeric addresses
work directly. GDB can resolve expressions such as `"$sp"` when
used as a range bound.

`stack frames` reports each reconstructed frame's module, debug-info
availability and source location. Its `sdk_index` counts annotation
rows as well as stack frames. `stack list --sdk-text` prints those
frames as a Core View table with their source locations and selected
frame. With `pyelftools` and the matching linked SDK ELF, the table uses
the recorded filename and the saved return PC's line. Inline callers
use their recorded call-site line when the ELF identifies it.
`stack frame sdk:INDEX` selects a frame or
prints its annotation. `stack frame LEVEL` uses GDB's frame level. Use
`stack context` to read the selected frame's source document and line
bounds. `stack source FIRST COUNT` also returns the requested lines.
Add `--sdk-text` to either command to include the SDK filename and line
in `sdk_source` when the matching ELF supplies them. `stack source
--sdk-text` uses that line to choose the default source window. Explicit
line windows and local source lookup still work with this option.
Use `process source ADDRESS` to look up a direct address in a matching
linked ELF with `pyelftools` and DWARF line-table version 2–4. It reports
the recorded filename and line, plus a local source file when available.
The lookup uses the requested PC, including addresses at inline entries.
For a linked SNC ELF, Core View checks whether the ARM debug relocations
are already applied. It gives GDB a temporary copy without those redundant
relocation headers. Module matching and source lookups use the original ELF.
`stack frames` can use `pyelftools` to show an inline source row from a
matching stock-linked ELF when GDB cannot read its linked debug sections.
`stack frame sdk:INDEX` prints the metadata for such a row and keeps
the current physical GDB frame for expression evaluation.

`locals info` lists the selected frame's variables with their types,
value previews and saved addresses where available. Use
`locals item INDEX`, `var info EXPRESSION`, and
`var children EXPRESSION FIRST COUNT` to inspect a variable or a page
of its children. `var child EXPRESSION INDEX` selects one child by its
zero-based position. Quote expressions that contain spaces when giving
child indices. `stack evaluate --sdk-text EXPRESSION` prints an
unformatted value and all its immediate children in the SDK command's
format. `stack evaluate "$sp"` and other ARM general-register expressions
use the selected stack frame. `var $sp` and `registers core` show the
values saved in the thread note. Use
`var info --radix 16 EXPRESSION` for hexadecimal values.
For an array of 16-, 32-, or 64-bit integers or a pointer to one, `stack evaluate --sdk-text`
and `var info --sdk-text` show the stock address and bounded array preview.
`var info --sdk-text --radix 16 EXPRESSION` selects the stock padded hex display.
Use `var info --sdk-text --no-auto-expand EXPRESSION` to display the
address alone for a pointer, array, function or `stackTrace` result.
The property still includes its name, type and available children.
For a one-byte C++ `bool`, SDK text prints `false` or `true` in either
radix. If the captured backing byte exceeds 1, it prints the decimal
byte in parentheses after `true`. `--no-auto-expand` shows that byte alone.
For small structs whose fields are those integers or integer arrays,
the SDK-text view prints the stock `{ field=value }` preview. This also
works for those structs selected as individual members of a larger object.
The preview includes named signed and unsigned integer bitfields that
fit inside their declared 32-bit storage word. Individual fields retain
their sign and full integer width in hexadecimal.
The SDK-text view also previews a fully captured C union with named
32- or 64-bit integers or structs of those integers. It shows every
member's interpretation of the same bytes.
The SDK-text view also previews `char`, `signed char`, and `unsigned char`
pointers from up to 200 contiguous captured bytes. It stops at a NUL,
replaces invalid UTF-8 with `�`, and fits record members to the stock
preview budget.
With `--sdk-text`, add `, su` to an unsigned 16-bit pointer or array
expression to display a UTF-16 string. The preview uses at most 200
captured code units and respects the declared array size. It stops at a
NUL and shows an ellipsis if the available text has no terminator.
An SDK `_Wchart` array keeps its numeric display when `, su` is omitted.
For a named C enum with a 16- or 32-bit unsigned value, `--sdk-text`
shows the matching enumerator, its numeric value, and any single-bit
names that compose a mask. `--radix 16` shows the stock 32-bit hex form.
The `, x`, `, i`, and `, u` suffixes preserve names in SDK-text mode.
If the C ELF declares an enum tag without a typedef, use the `enum`
keyword in a GDB cast, as in `var info --sdk-text "(enum SceIoMode)3"`.
`var "EXPRESSION, b"`, `stack evaluate` and `var info` accept Vita Watch
format suffixes. The local formats cover integers, half-precision display,
saved memory views, and Shift-JIS or EUC-JP strings. For example,
`var "0x12345678, b"` prints the 32-bit binary value.
Use `var "ADDRESS, m"` for up to 16 saved bytes with a CP1252 preview,
or `ma` for up to 64 bytes of CP1252 text. The `mw`, `md`, and `mq`
suffixes group up to 16 bytes into little-endian 16-, 32-, and 64-bit
hexadecimal values. `mu` shows the 16-bit values alongside UTF-16 text.
The view stops at the first missing saved byte and omits incomplete groups.
The `ssj` and `sej` suffixes decode saved string pointers. With an integer
expression, they display its low byte in the SDK character format.
`x` and `X` select lowercase and uppercase hexadecimal digits.
`hx`/`hX` and `lx`/`lX` display the low 16 and 32 bits.
`i` and `d` display signed decimal, `u` displays unsigned decimal, and
`o` displays octal. The `h` and `l` variants such as `hi`, `lu`, and
`ho` select 16-bit and 32-bit display widths.
`f`, `e`, and `g` display floating-point values in fixed, scientific,
and compact form. The `hf`, `he`, and `hg` variants use fewer digits.
For an integer input, these formats read its 16-, 32-, or 64-bit IEEE
floating-point bit pattern.
`c` displays the low byte as a number and its Windows CP1252 character.
`s` and `s8` display UTF-8 C strings. Pointer text ends at a saved NUL.
For an array, the declared extent bounds both the string and its children.
`var "ADDRESS, stackTrace"` prints an address and its module and function
when the saved ARM unwind tables identify them. With `pyelftools` and a
matching local ELF, it can show a typed function declaration and the
source line for an address inside the function.
`--sdk-error-table FILE` reads the SDK's `error_table.csv` for `hr`
formatting and exposes matching error symbols and display IDs.
`thread list --sdk-text` prints thread locations from local symbols,
saved ARM unwind ranges or the saved PC.
`module list --sdk-text` prints the SDK's decimal module IDs, load
addresses, address spans and resolved symbol paths.
`registers system` and shortcuts such as `$TPIDRURO` read saved ARM
control and fault registers. `module info SELECTOR` shows which local
symbol candidates were tried and the result of each attempt.
`process vmem` shows the captured byte count, recorded file and memory
extents, and header permission bits for each saved ELF load segment.
These are capture ranges. The dump does not provide the process's
resident map or establish that addresses in capture gaps were unmapped.

Use `coredump load --hardware-id ID FILE` to register a saved dump under
a 32-digit hexadecimal ID. `coredump target` lists the session's entries
and `coredump target ID` selects one after verifying its file digest.
`coredump delete ID` removes a registration. The startup option
`--progress` writes JSON Lines for loading progress and the saved stop
record, when present, to stderr. `--sdk-progress` reports the stock
`Loading` task with request ID 0. For complete plain ELF and single-member
gzip dumps within the SDK's 32-bit file-position range, it reconstructs the
buffered source-cursor events between 0 and 50, then reports the increasing
program-header percentages for the SDK's ELF core layout. Use `--progress`
for the viewer's byte-read updates and final load result.

`psp2coreview.py --version --sdk-corefile-api DLL` adds the version of a
local stock CoreFile API DLL to the viewer version output. It reads the
DLL's version resource using the optional `pefile` Python package.

`fiber list` lists the fibers saved in the dump. Select one by name,
index, or `id:ADDRESS` with `fiber info`, `fiber registers`, or
`fiber stack`. Running fibers use their saved OS worker context.
For a suspended fiber, GDB starts from the saved context and uses
captured ARM unwind tables where available. Pass the matching
`--elf` for function names and source lines.

For a native SceLibc heap, `parse_core.py FILE --heap [ADDRESS] --heap-check`
reads saved allocator state. Use `heapdump.py "$SOCK" PID --mspace ADDRESS
--check` to inspect a running debuggable process. Omit `--mspace` to
resolve the default SceLibc state from its native export table, or use
`--list` to show the known addresses. Live inspection takes a bounded
snapshot while the process is stopped and restores its prior execution
state.
Use `--heap-bins` on a saved dump or `--bins` on the live inspector for
free-list membership, size classes, reciprocal links, and tree parent,
bin index and branch placement checks. The live inspector checks the
captured bytes after the process state is restored. `stock_first_errors`
reports the first chunk finding in each segment in SDK check order
when the saved topology and metadata make that determination possible.

Use `--heap-sdk-text [view|check|both]` with `parse_core.py --heap` for
the stock text report. In Core View, the same mode is available as
`process heap --sdk-text [view|check|both] [ADDRESS]`. The live inspector
accepts `--sdk-text [view|check|both]`. With the mode omitted, the text
includes the state table, chunk list and check summary. For an incomplete
saved heap, SDK text can report each unavailable region in segment order
and retain the counts from regions cached before the first failed read.
It also reports an unreadable next segment descriptor when the preceding
layout is available. JSON leaves the total unavailable for these captures.
For a complete heap with supported findings, check mode counts through
the first failing chunk in each segment and includes the later segments
in the summary. The stock diagnostics cover missing size-class list
membership, a chunk below the allocator's lower bound, a clear
previous-in-use bit after an allocated chunk, and a set bit after a free
chunk. Use JSON for other incomplete inventories and detailed
chunk-check findings.

Use `process_snapshot.py "$SOCK" --modules PID` for module versions,
fingerprints, entry points, segment permissions and unwind ranges. Add
`--module-metadata ID` for the bytes of a selected module's metadata.
`--libraries PID` reads the named libraries, exported NIDs and addresses,
and importing modules for a debuggable process.
`--threads PID` lists native thread names and IDs for a process.
`--all-threads` combines user-process names and paths with their native
thread lists, and `--kernel-threads` reads the kernel list.
`--breakpoints PID_OR_NAME` lists the selected process's software
breakpoints.
`--objects PID_OR_NAME` takes a native synchronization snapshot with
object owners and waiters. Use `--objects-summary PID_OR_NAME` for the
SDK table of total, shared and exclusive objects. Both restore the
process's prior run state after the query.
`--sockets PID_OR_NAME` reads local and peer endpoints, socket state and
queue sizes. The TCP relay form is `tm_network.py psockets HOST PID_OR_NAME`.

For a paired GPU crash capture on a DevKit, use `tm_network.py setting` to
read `registry:/CONFIG/COREDUMP/force_dump_on_devmode` before the session.
Set it to `1` with `set-setting ... --int 1` and check for the applied
change with `settings-events`. The setting controls AppMgr's automatic
process dump. The GPU driver can write its sidecar with the setting off.
Both writers use the `dest_hostpath` setting as a directory under `host0:`
when it is configured. Serve that directory from the debug host and keep
both finalized files from the same incident. The process dump may use a
timestamp and PID in its filename. Restore the original setting after the
session.

For local crash reporting, set `PSP2_CRASH_TOKEN` in both terminals.
Start the crash service on the debug host and run the collector while
the selected process is running. The collector waits for a native
DBGP crash notice, saves a minidump in `host0:`, and submits it with
the title ID and version. The service returns a report ID and SHA-256.

```sh
python3 devkit/crash_server.py ./crash-reports
python3 devkit/collect_crash.py --socket "$SOCK" --pid "$PID" --host0 "$HOST0" \
    --title ABCD00001 --version 1.00
```

Use `GET /groups` for crash groups, `GET /reports` for individual
reports, and `GET /reports/ID/dump` to retrieve an original dump.
Authenticate with the same bearer token. Both lists accept filters such
as `title=ABCD00001&version=1.00&reason=0x30002`. Choose
`order=recent` for the newest groups or reports. Groups can also sort
by `frequency`, and reports by `oldest`. Use `limit` and `skip` for
pages or `format=csv` for export.

`POST /symbols/TITLE_ID/VERSION/MODULE` registers a matching ELF.
The service links embedded module fingerprints to the ones in the saved
reports. An ELF without an embedded fingerprint uses the explicit title,
version and module mapping. Run `python3 devkit/crash_server.py
./crash-reports --report-stack ID` to unwind a stored faulting thread
with local GDB and the registered symbols.

For larger full dumps, set `--max-upload-mib` and
`--max-expanded-mib` when starting the service. Uploads and decompressed
data are staged on disk during validation.

The DevKit's stock uploader can also send its native multipart POST to
this service. Set `PSP2_CRASH_SDK_TOKEN` to a separate, URL-safe upload key
and bind the server to an interface the DevKit can reach. Use this address
in the DevKit's **Uploader URL** setting.

```text
http://HOST_IP:8782/sdk-upload/SDK_TOKEN/TITLE_ID/VERSION
```

Set **Enable Uploader** and use **Auto Upload** for unattended collection.
The 3.650 shell reads **Enable Uploader** for the manual report control.
For an ordinary dump, **Auto Upload** queues submission independently.
Clear **Auto Upload** to disable automatic dispatch for new ordinary dumps.
The title and version in the URL assign the report to a build. The upload
key grants write access to this route. `GET /reports/ID` uses the bearer
token and returns the native filename and any UTF-8 comment. The service
preserves the dump bytes and returns the same report ID for a retried
upload with identical metadata.

```sh
python3 devkit/controller_capture.py record --socket "$SOCK" --seconds 5 input.ctrl
python3 devkit/controller_capture.py play --socket "$SOCK" input.ctrl other.ctrl --order shuffle --repeat 2 --seed 7
python3 devkit/controller_capture.py random --socket "$SOCK" --seconds 2 --rate 30 --seed 7 --button circle=0.25 --capture random.ctrl
```

Add `--screenshot-interval SECONDS` or `--console-log FILE` to write a
timestamped `.psp2ctrlp` file. The controller uses device timestamps and
the screenshots and console use times relative to the same recording start
on the host. `inspect --extract DIR` saves the native event payloads and index.
Use `--console-events FILE` with a debug host's `--events` JSONL from the
same host to align console output by the monotonic clock. Select a stream
with `--console-channel`, a PID with `--console-pid`, or an annotated process
name with `--console-process`.
Use `record --extended` to save controller port and device type information.
Playback uses the captured port and accepts the controller currently attached
to it.
Use `vcp_capture.py --metadata FILE` to save the native process ID,
vertical count, dimensions and pixel format beside a screenshot. Add
`--sdk-stream` to use the SDK's compressed streaming readback command.
Use `--view app` or `--view system` for the SDK's two named head-0 views.
Use `--sdk-output` for the stock `psp2ctrl screenshot` output rules. It
creates missing parent directories and writes the image at the requested path.
`.png`, `.jpg` and `.jpeg` select the encoder case-insensitively. Other
names use BMP. BMP and JPEG require Pillow. The default Linux mode also saves
the raw framebuffer beside the image.
To read a display plane directly, use `--selector 0` or `1` for head 0
and `--selector 2` or `3` for head 1. These select plane 0 or 1 of that
head, so the returned PID is the current owner of the selected plane.
A head with no readable frame on that plane returns `0x2b002`.
Pass `-` as the capture path to `record` to write binary CTRL to stdout.
Pass `-` to `play` to read a single native capture from stdin, including
forward-only version 2 and 3 streams.
Use `record --sdk-filters` for the stock 32-count dead zone and zero
noise threshold, or pass `--deadzone WIDTH` and `--filter THRESHOLD`.
The filters also reduce repeated inactive touch samples.

Use `controller_capture.py ports --socket "$SOCK"` for the live port and
device types. `panel-info --socket "$SOCK"` reports the front and rear
active and display bounds as `min_x, min_y, max_x, max_y`, along with the
force ranges. `set-pad BUTTONS --port PORT --socket "$SOCK"` uses the
native extended input command. `--axes LX LY RX RY` takes four values in
`0..255`, with `128` neutral. The default type filter accepts the pad on
that port. Firmware 3.65 reports the built-in pad as type 1 in `ports`
and matches it as type 2 in the input command's optional `--device-type`
filter.

Pass `--wide-axes LX LY RX RY` to set separate offsets for wide analog mode.
`inspect --record-fields` shows both axis sets and complete touch reports
from a saved capture. To send several contacts together, use `touch --panel
PANEL --contact ID FORCE X Y` and repeat `--contact` for each touch. The tool
holds them for `--seconds` before releasing them.

To pair a DualShock 3, connect it to the command host over USB and run
`python3 devkit/controller_capture.py pair-ds3 --socket "$SOCK"`.
The command registers the pad on that DevKit and verifies the address
written to the controller. Relay packet capture and text logs obscure the
Bluetooth link key in the registration response.

`set-rapid-fire INDEX --mask MASK --trigger TRIGGER --target BUTTONS
--delay N --make N --break N --socket "$SOCK"` sets a firmware rule on
port 0. The rule starts when `(buttons & mask) == trigger`. The delay,
press and release durations are controller sample counts. Use
`clear-rapid-fire INDEX --socket "$SOCK"` to remove the rule.

```sh
python3 devkit/event_capture.py record --seconds 5 capture.psp2event
python3 devkit/event_capture.py record --boot --seconds 35 startup.psp2event
python3 devkit/event_capture.py record --host 127.0.0.1 --seconds 10 network.psp2event
python3 devkit/event_capture.py record --host 127.0.0.1 --boot --seconds 42 startup.psp2event
python3 devkit/event_capture.py record --host-events host.jsonl files.psp2event
python3 devkit/event_capture.py inspect capture.psp2event --decode > events.json
python3 devkit/event_capture.py pack events.json copy.psp2event
python3 devkit/sulpha.py capture.sul --record "$SOCK" --seconds 5
python3 devkit/sulpha.py capture.sul --sink SINK_ID --wav audio.wav
```

Select Sulpha events and properties by their advertised names or numeric
IDs. When PCM `Data` is selected, the recorder retains the sink ID and
sequence needed to play it back. Use `--retain-seconds` to keep a trailing
interval. A native `.sulpha` archive stores the starting graph in a
separate snapshot.

```sh
python3 devkit/sulpha.py capture.sulpha --record "$SOCK" --seconds 5 \
    --record-datastore --retain-seconds 2 \
    --event 'NGS API Trace:SystemUpdate:ReturnCode' \
    --event 'NGS PCM Audio Capture:PCM Sink Data Update:Data'
```

Step to the next event of the current profile, or play a saved
Sulpha history from a selected cursor.

```sh
python3 devkit/sulpha.py capture.sul --step next --from-time 1.2 --step-kind current
python3 devkit/sulpha.py capture.sul --play --from-index 240 --play-control
```

Playback emits JSON Lines at capture-time pace. With `--play-control`,
send `pause`, `resume` or `quit` as individual lines on stdin.

Add `--format-calls` to `--call-log` to include the SDK's plain call signature
and return text alongside the captured argument values.

Repeat `--history NODE:PROPERTY` to select several Sulpha plot channels.
Use `--at-time SECONDS` or `--at-event INDEX` to read the values through a
shared capture cursor. Each channel reports the current value, whether its
node is present, and the history points through that cursor.

Add `--live-events events.jsonl` during recording to inspect selected typed
events as they arrive. Repeat `--agent` with a ticket or advertised name to
include whole agents. Where a finer selection is needed, use `--event` to
choose events and properties. `--cache-dir DIR` selects the staging directory for
the native capture. Use `--schema 'NGS API Trace:SystemUpdate:ReturnCode'`
on a saved capture to see its property description and numeric analysis bounds.
Use `--node-references` on a saved capture to resolve typed Node properties
at each event. Add `--handle ID` to inspect one node's references.

`--live-ngs` adds the current synthesizer graph and routes to capture progress.
Use repeatable `--live-pcm-sink ID` for signed 16-bit PCM packet extrema and
peak dB. These views read the events retained by your capture filters. Set
the reporting interval with `--progress SECONDS`.

Use `--analysis-progress SECONDS` when opening a capture or writing a native
datastore to report bytes read on stderr. Ctrl-C cancels the analysis and
unpublished export files are discarded.
Use `--output-log FILE` for typed Sulpha command messages. Repeat
`--output-type error`, `--output-type warning`, or `--output-type info`
to select message types.

For a separate Sulpha target list, point the Target Manager commands and
debug host at the same registry file. The `--target` flag without a name
uses the remembered selection from that registry.

```sh
python3 devkit/tm_network.py --registry "$SULPHA_TARGETS" find --include-registered
python3 devkit/tm_network.py --registry "$SULPHA_TARGETS" register "$DEVKIT_HOST" --unit "$UNIT" --name AudioKit
python3 devkit/tm_network.py --registry "$SULPHA_TARGETS" default AudioKit
python3 devkit/deci4p_host.py --registry "$SULPHA_TARGETS" --target --host0 "$HOST0" --control "$SOCK"
```

Run capture through that control socket. To remove an entry, use
`tm_network.py --registry "$SULPHA_TARGETS" unregister AudioKit`.

The recorder reads the board clock and provider definitions over the
DevKit's CP mini-USB cable. It can run alongside the direct USB debug host.
Release the CP console reader before starting it. Filters apply in order
and use the last matching rule. Pass `--filter '*:*=off'` followed by
`--filter '10001:*=on'` to capture only process events.
`record --cp-stream FILE` converts a raw CP stream from
`devkit_console.py --raw` and imports provider snapshots and inline schema
revisions. Multipart schema snapshots are assembled before the recorder
applies them. Each revision takes effect at the next retained event.
Use `record --query-errors errors.jsonl` to retain native clock and schema
query errors while the capture continues with the information available.
Use `record --schema-events schemas.jsonl` to stream accepted CP provider
definitions from completed schema replies and unsolicited notices. Each
row identifies its query or notification source. Repeated definitions
appear in the stream while the Event Viewer capture retains the same
deduplicated schema history. The sidecar can also be written from
`--cp-stream` without a DevKit connection.
Use `record --schema-callbacks callbacks.jsonl` to write the native schema
definitions and requester schema refusals together in receive order.
The original raw refusal code and packet index are retained. Clock errors
and host-generated definitions can still be recorded in their separate
sidecars.
With `--host-events`, it also includes the local `_TMSERVER_` file-serving
schema as `source=host`. That row describes the generated capture
schema and has no native packet index or observation timestamp.

To share an Event Viewer filter across commands, use the same local
state file and target ID. Set replaces the ordered list. The watcher
prints each matching change as one JSON line.

```sh
python3 devkit/event_capture.py filter set filters.sqlite --rule '*:*=off' --rule '10001:*=on'
python3 devkit/event_capture.py filter get filters.sqlite
python3 devkit/event_capture.py filter watch filters.sqlite --seconds 20
python3 devkit/event_capture.py record --seconds 20 --filter-state filters.sqlite capture.psp2event
```

Recordings apply the rule revision active when each event reached the
host. An extra `--filter` rule on the recording takes precedence.
Raw CP streams without arrival times use the current rule list.

`record --boot` starts with the DevKit powered off, requests the native
provider definitions during startup, and powers off the Vita at the end.
`record --host HOST` subscribes through an SDK network host. With
`tm_relay.py --shared`, `--host` and `--boot` can capture before the Vita's
direct USB link comes up. The recorder asks for the definition over CP
SDIO when VitaOS announces its TSMP service. The CP subscription stays
open while another client attaches or releases the USB debug link. Use
`--unit` to select a DevKit and `--port` to select a custom TCP port.

Start `deci4p_host.py` with `--events host.jsonl` to record completed
file operations, including paths, handles, offsets, transferred byte
counts, and DRFP results. Use `record --host-events host.jsonl` to write
those to the SDK's `_TMSERVER_` provider in a native capture. Combine
`--host-events` with `--seconds` to include CP events in the same file.
The merge retains the order and provider versions of each source.

`tm_relay.py --events server.jsonl` records local CP device presence
and network client connection and unit ownership changes. The SDK
reports these through server callbacks, separate from file events in
the Event Viewer capture.

Event decoding chooses the provider schema active for each title and event
index. It reports field values, enum and bit labels, and byte offsets while
preserving the raw payload for `pack`. Use `--schema provider.xml` to supply
a base definition when a capture omits it. Use `--ansi-codepage` to match
the source Windows ANSI code page for fields marked `cp_acp`.

Add `event_capture.py export --sdk-values` to use stock scalar display
formats in typed columns and Details substitutions. It supports `hex`,
padded `0hex`, `filetime`, `unixtime` and descending `set` labels.
Details uses the English field captions and resolves nested type
templates such as `{stat}`. A nested type's rendered text is also
available through a parent column such as `field.stat`.
Time fields use the exporter's local timezone. A schema field marked
`timezone="local"` already holds local time, so its stored calendar is
displayed directly.

Stock Event Viewer stores a separate binary bookmark value for each
displayed view. To import one saved value, pass its exact view order as a
JSON array of zero-based EVNT record indices.

```sh
python3 devkit/event_capture.py bookmarks run.psp2event selection.json \
    --view-order view.json --import-sdk-binary stock.bin
python3 devkit/event_capture.py export run.psp2event report.csv --bookmarks selection.json
```

To export the selection back into the same view's binary format, use
`bookmarks run.psp2event selection.json --view-order view.json --export-sdk-binary output.bin`.
The mapping keeps a filtered or sorted display position tied to the
correct saved event.

Run Sulpha against a title that has initialized Sony's Sulpha server.
VitaSDK titles can include [`devkit/sulpha_title.h`](devkit/sulpha_title.h)
and link `SceSulpha_stub_weak`. Load `SCE_SYSMODULE_SULPHA`, initialize
the native network service and call `sceSulphaGetDefaultConfig()`. Set an
optional connection notification callback and the per-update bookmark
capacity before querying the arena size with `sceSulphaGetNeededMemory()`.
Keep that arena alive from `sceSulphaInit()` to `sceSulphaShutdown()` and
call `sceSulphaUpdate()` while recording. The native Vita service uses
DECI4p protocol `0x2a000` for any value of the generic config `port` field.
Install `netfleece` for type information embedded in saved `.sulpha`
datastores. The raw capture contains its agent profiles.

Use `--write-sulpha` to convert a raw capture into a v1.0.3 datastore
that opens in Sony's Sulpha analyzer. The exporter writes the captured
agent definitions, event timestamps, node states and PCM. It uses the
raw recording's clock and preserves capture order for equal timestamps.

```sh
python3 devkit/sulpha.py capture.sul --write-sulpha capture.sulpha
```

Use `--ngs` on either capture format to inspect synthesizers, racks,
voices, modules, patch connections and PCM sinks. To inspect an earlier
state, pass `--at-event INDEX` using the zero-based `event_index` from the
event dump. The graph includes voice activation, pause and resume changes
through the selected event. Its `parent` fields connect each sink to its
output module and voice. Pass the sink's `SinkId` to `--sink` for WAV export.

## profile/

| Tool | What it does |
|---|---|
| `sampler/` | psp2prof: a taiHEN kernel plugin that samples every core's PC (CoreSight), its thread and process, a syscall's user caller, and optionally its PMU counters; `psp2prof.vpk` (PSP2PROF0) loads it |
| `psp2prof.py` | Asks the loaded plugin for a capture over host0: and waits for it; `--pmu` also counts up to six Cortex-A9 PMU events per core (cache refills, stall cycles, ...) next to each PC sample |
| `pmu_attr.py` | Credits a `--pmu` capture's counts to the functions its PC samples landed in: rates per phase of a thread (cache refills and stall cycles per 1000 cycles) |
| `vita_prof.py` | Sony's DTrace sampler over DECI4p: user and kernel PCs, or register and stack snapshots for call stacks |
| `dtrace_script.py` | Runs a compiled DTrace script on the DevKit and exports probe records and aggregates as JSON Lines |
| `unwind_snapshots.py` | Unwinds `vita_prof.py`'s snapshots with the ELF's DWARF CFI (libdw); `arm32_cfi.py` and `elf32.py` are its parts |
| `leaf_callers.py` | Callers of samples DWARF CFI cannot unwind (Sony's modules, asm memcpy/memset, divisions), from DTrace or psp2prof snapshots; moves psp2prof's to their callers for `unwind_snapshots.py` |
| `perf_data.py` | Turns psp2prof captures or DTrace samples (with stacks) into perf.data for hotspot and perf |

Build an app you profile with `-g` and its SELF with `vita-make-fself -na` (`NOASLR` in
`vita_create_self`). `unwind_snapshots.py` walks the ELF's `.debug_frame`, which only `-g`
emits: without it every snapshot stops at its first frame ("No DWARF information found").
`-na` turns ASLR off, so the app loads at its link address: the Vita loads an ASLR SELF
launched over LOADP at a new base each launch, and `unwind_snapshots.py` and
`leaf_callers.py` read the ELF at its link address.

Why psp2prof when the DevKit already has DTrace: DTrace's profile probe fires from each core's
own timer interrupt, so a core running with interrupts masked is never sampled, and a sample
taken in the kernel is a bare kernel PC with no module name and no link to the user code that
made the syscall. psp2prof reads each core's PC from the outside (the Cortex-A9's CoreSight
debug registers, from core 3), so every core is seen, and it records the kernel's and each
process's module lists, the thread names, and for a sample inside a syscall the user PC and LR
the SVC handler saved: kernel time shows up under its caller. DTrace stays for call stacks: its
register and stack snapshots of user-mode samples are what `unwind_snapshots.py` walks, which
psp2prof cannot take from another core.

### DTrace scripts

List probes on the connected DevKit as JSON with `--list` and an optional
DTrace selector. Add `--bulk --probe-info` to include native provider and
argument descriptors. Use `-l` for the SDK text table, or `-lv` to include
stability and argument types.

```sh
python3 profile/dtrace_script.py --socket "$SOCK" --list 'syscall::sceKernelDelayThread:*'
```

Use a Vita-compatible D compiler to turn a D script into an ILP32 DOF
object. On Linux, the compile-only adapter builds with DIF/DOF-producing
`libdtrace`, verified with Oracle DTrace 1.2.1 and its development headers.
Link `profile/dtrace_compile.c` with `-ldtrace -ldl` on Linux, using the library's include
and library paths. The adapter opens the compiler without a local DTrace
device. For the SDK's 32-bit `libdtrace10.dll`, build it with MinGW-w64.

```sh
i686-w64-mingw32-dlltool -d profile/libdtrace10.def -l libdtrace10.a
i686-w64-mingw32-gcc -O2 profile/dtrace_compile.c libdtrace10.a -o dtrace-compile.exe
```

Keep the SDK's `libdtrace10.dll` and `pthreadVC210.dll` available to the
adapter, with the x86 Visual C++ 2010 runtime. The adapter takes an input
script and an output path. For example, this script counts delays of
65,000 microseconds by process and thread.

```d
syscall::sceKernelDelayThread:entry
/ arg0 == 65000 /
{
    trace(pid);
    trace(arg0);
    printf("pid=%d delay=%u us\n", pid, (uint32_t)arg0);
    @[pid, tid] = count();
}
```

```sh
dtrace-compile.exe delay.d delay.dof
python3 profile/dtrace_script.py --socket "$SOCK" --dof delay.dof --seconds 5 --out delay.jsonl
```

The compiler can run on a separate machine from the DevKit host. To compile
and run in one command, pass `--script delay.d --compiler 'COMMAND'`.
Add `-x errtags` to include the SDK's diagnostic tags in source compiler errors.
Use `-x defaultargs` to let the compiler substitute `0` for omitted `$N`
arguments and an empty string for omitted `$$N` arguments.
Pass D source macro arguments after `--`, for example `-- 41 'vita phase'`.
Use `-x argref` to allow an unused trailing argument.
Use `-x amin=NAME/DATA/CLASS` to require minimum source stability. A source
`#pragma D option amin=...` can replace the command-line threshold.
Use `-x version=VERSION` to select the D language compatibility level. A
source `#pragma D option version=...` can lower that level.
Repeat `-x libdir=DIR` to add D library directories in order. The compiler
loads their definitions before parsing the script, so a pragma in the
script cannot add a library for that same compilation.
Use `-x syslibdir=DIR` to replace the system D library directory while
retaining any additional `libdir` entries.
The source runner passes compiler-only options in command-line order,
including repeated options.
Put C preprocessing flags in the compiler command prefix. Use `-C`, or
`-x cpp -x cpppath=/usr/bin/cpp` to select a preprocessor explicitly, and
include `-I`, `-D` and `-U` as needed. The compiler applies those options
in order and preprocesses the file before parsing its D pragmas. Supply
`cpppath` and macro definitions before compilation.
Add `--target-pid PID` to check the PID with DTRACEP and bind the standalone
`$target` macro when compiling with the native Linux adapter. The output
includes the selected process descriptor. This option uses the C preprocessor.
The PID stays bound for the capture. A title exit can appear as a
`proc:::exit` trace event while the capture continues to its normal stop.
Add `--stop-on-target-exit` to stop when the selected PID's native LOADP exit
or kill notice arrives. The runner drains END and records the notice in the
summary as `target_event`.
For an external user symbol, compile the D program with `-x linkmode=dynamic`
and `-x unodefs`, then pass `--user-symbol NAME=ADDRESS` with the runtime
address. The runner records the binding and applies it to the user relocation
in memory before enabling the program. It uses a staged upload for loaded
user relocations to meet the firmware's eight-byte address alignment.
The command receives the script path and a new output path. A Wine wrapper
can convert those paths with `winepath -w` before invoking the adapter.
The runner uses acknowledged DTRACEP chunks for programs above the SDK's
inline threshold. The DevKit accepts DOF load images smaller than 384 KiB.
Use `--diagnostics` to collect structured fault and drop records. The runner
also prints SDK-style fault diagnostics on stderr. `--fault-text` is an alias.

SIGINT and SIGTERM request a normal stop. The runner reads final target
status and drains pending records, including END. For a D `exit()`, the
runner also reads final status and drains END before returning the code.
Plain-text output includes the SDK's final display separator after draining,
including in quiet mode. The buffered output contains the formatter's
callback reports. SIGINT and SIGTERM return 130 and 143 respectively when
the program supplies no exit status.

Use `-x core` on `dtrace_script.py` to request a host core dump at CLI exit.
The runner drains and closes its capture before aborting the tracing process.
Core-file location and size follow the host's core-dump policy.
With the compatible Linux `dtrace-compile` adapter, an accepted
`#pragma D option core` also requests a core dump from the tracing process.

To preserve settings from `#pragma D option`, give the compiler
adapter a third path for its native options DOF and pass that file to the
runner with `--options-dof`. With `--script`, add `--compiler-options`
to have the runner request that output from the adapter.

With `--compiler-options`, the runner forwards `-b` and numeric `-x`
settings for `bufsize`, `dynvarsize`, `aggsize`, `strsize`, `specsize`,
`nspec`, `cpu` and `ustackframes` before compiling the source. It forwards
`cleanrate`, `aggrate`, `switchrate`, and `statusrate` as nanosecond intervals.
It also forwards `ring`, `fill`, and `switch` for `bufpolicy` and
`auto` and `manual` for `bufresize`. The formatter options `stackindent`,
`aggsortkey`, `aggsortrev`, `aggsortpos` and `aggsortkeypos` follow the same
source precedence, as do `quiet` (`-q`), `flowindent` (`-F`) and `rawbytes`.
The companion DOF supplies the effective values after source pragma
overrides. `=unset` clears a presentation setting or restores the target
default for `cpu` or `ustackframes`. A present numeric zero
enables `quiet`, `flowindent` or `rawbytes`. An explicit
`--options-dof` overrides compiler values for the options it contains.
A policy conflict involving `fill_hw` keeps the explicit command-line
policy. Other capture options and options for a precompiled `--dof`
apply at runtime.

The compiler uses `strsize` for the width of fixed string records.
An imported `strsize` changes the runtime default for records without
a fixed width. It leaves compiled widths intact. The capture summary
reports both the runtime setting and the compiled widths.

```sh
dtrace-compile delay.d delay.dof delay-options.dof
python3 profile/dtrace_script.py --socket "$SOCK" --dof delay.dof \
    --options-dof delay-options.dof -b 64k -x bufpolicy=fill --seconds 30 --out delay.jsonl
```

Inspect a saved ILP32 or LP64 options DOF with `--read-options FILE`.
Use `--option NAME` to check whether the file carries a specific setting.
`--read-program FILE` reports ordered option descriptors, including their
raw 64-bit value, string-table field, and known enum tokens. It also
reports descriptors embedded in a program. Device capture requires Vita
ILP32 DOF and the runner's supported options.

Use `dtrace-compile --statements -s delay.d` to report the native statement
sequence as JSONL, including selectors, predicates and action metadata.
`--program-info -s delay.d` reports record, aggregation, speculation and
probe counts plus minimum stability. Repeat `--getopt NAME` to query
numeric options, and use `--version` for the library API version.
`-e`, `-S` and the detached reports accept repeated `-s FILE` and inline
probe selectors. The compiler processes them in order on one handle, so
later inputs can use earlier declarations. Each file gets its own `$0`.
`--program-info` emits one row per input and `--getopt` reads the settings
after the final input. To save the programs and the final shared
settings, use `dtrace-compile --emit-programs NEW_DIR -s first.d -s second.d`.
The new directory contains `0001.dof`, `0002.dof`, and `options.dof`.
Pass the program files as repeated `--dof` arguments in their numbered order
and supply their shared `--options-dof NEW_DIR/options.dof`. If the Linux
compiler emits `host-options` for a core request, pass
`--host-options NEW_DIR/host-options` to apply it to the tracing process.
`dtrace-compile --error-dof error.dof` writes the built-in ERROR helper
image without requiring a target.

`dtrace-compile -64` selects LP64 for offline D program and report
generation. Use the default ILP32 model or `-32` for DevKit captures.
`--provider-modules` lists local modules opened by the compiler library.
Use `dtrace_script.py --list` for target probes. The SDK-linked compiler
adapter's `--check-environment` checks `SCE_PSP2_SDK_DIR` and the SDK
compiler and linker paths.

`dtrace_script.trace()` accepts `drop_handler`, `fault_handler`,
`option_handler` and `buffered_handler` callbacks. With a `Formatter`,
`buffered_handler` receives raw output bytes, native flags and the
associated probe, record and aggregation metadata. Boolean display option
updates include the SDK numeric `native_previous` and `native_value`
when known. The `previous` and `value` fields record logical settings
for rendering. Return the SDK's
`DTRACE_HANDLE_ABORT` value `-1` or the existing runner value `1` to abort
collection and clean up the trace. Enable `rawbytes` with
the native formatter to get the SDK byte-dump layout.
The capture command reports drops from its status and buffer samples to
stderr, including in quiet mode.

`-b` and `-x` override file settings. Run the script with `--help` for
the accepted option names. The runner supports `switch`, `fill`, `ring`
and the native PAMP-backed `fill_hw` policy. Use `--hardware-trace PATH`
with `-x bufpolicy=fill_hw` to keep the original PA blocks.
The runner drains fill and ring buffers
at stop and emits each ring in its recorded order. The DevKit can stop
the trace before `--seconds` when a fill buffer reaches capacity or a
script calls `exit()`. The runner drains `END` records, reports the
stop reason, and returns the script's exit status.
Trace events include the native probe name, record IDs and format strings.
The client keeps aggregation IDs and reports buffer errors and drops.

For a title's own USDT probes, generate the C header with
`dtrace-compile -h providers.d probes.h`. Compile the title's ARM and
Thumb call sites, then generate the patched objects and registration ELF
in a new directory:

```sh
python3 profile/dtrace_link.py -G -s providers.d generated-probes arm.o thumb.o
```

The native linker accepts multiple providers and up to ten supported 32-bit
argument declarations per probe. It accepts `short int` and
`unsigned short int` and emits the SDK's canonical CTF names. An explicit
`const` on the `char` or `void` base of a pointer also follows the SDK's
canonical `char *` or `void *` spelling.

Provider files can define local typedefs of supported single-word
integer types and named enums with optional signed decimal values.
Declare the types before the probes that use them. The generated
registration stores the typedef name or `enum NAME` in the native and
translated type lists. A separate D consumer supplies the CTF definitions
it needs for typed `args` expressions.

A probe can use a second prototype to select or reorder named arguments.
For example, `probe entry(unsigned int count, int state) : (int state);`
exposes native slot 1. Each output parameter keeps its original type.

Static scalar-to-struct translators can declare integer members and
initialize them from the named input or the input plus a 32-bit decimal
literal.

```d
struct probe_value { unsigned int amount; };
translator struct probe_value <unsigned int input> {
    amount = input + 1U;
};
provider example {
    probe emit(unsigned int value) : (struct probe_value value);
};
```

The static provider object stores type names and argument maps. A typed
D consumer supplies the matching struct and translator definition.
Use `-x late=dynamic` to export member DIF and provider-to-translator
links. For members that use integer arithmetic, bitwise operations,
integer casts or scalar conditionals, pass the detached D compiler to
the linker.

```sh
python3 profile/dtrace_link.py -G --compiler dtrace-compile -x late=dynamic \
    -s providers.d generated-probes arm.o thumb.o
```

The linker imports the compiler's integer member DIF, including
comparisons, tests, and forward branches within the same member.
It also imports compiler-declared `this->` scalar integer locals with
1-, 2-, or 4-byte CTF widths. Each member must assign a local on every
path before reading it.
Division and remainder require a literal divisor on every path to the
instruction. Unsigned divisors must be positive. Signed divisors must
be nonzero and different from `-1`. The linker follows literal
loads, register copies, and initialized scalar locals through forward
branches. Expressions that use arbitrary memory, globals, calls or
external relocations fall outside this path. Use `--read-program` to
inspect the export links, members and local slots in a raw DOF.

The DevKit 3.65 USDT runtime supplies R0–R3 and reports zero for the
remaining slots. The stock compiler accepts a by-value `uint64_t` probe
declaration and emits an eight-byte `args[]` result. That DIF expression
reads a single slot, and Fasttrap supplies one 32-bit register word per
slot. The native linker requires each declared value to fit in one word.
Probe calls can be in global or local ARM/Thumb functions.
Local functions keep their names in the trace and use hidden relocation aliases
in the linked objects. The SDK and native linker handle `R_ARM_PC24`,
`R_ARM_CALL` and `R_ARM_THM_CALL` probe sites. The SDK rejects ARM and
Thumb tail-branch relocations at probe sites. Disable sibling call
optimization for these objects to keep ordinary call relocations.
Link the patched objects and generated `probes.o` into the title and supply
the `sceDTraceAddHelperDof` import.
Use `--raw-dof` to write a provider DOF and patched objects. The raw DOF
retains its function relocations. Use `--lazyload` for a relocatable ELF
whose DOF is registered by your code.

The SDK-backed adapter also accepts
`dtrace-compile.exe -G providers.d generated-probes arm.o thumb.o`.
The Sony toolchain fixture registered and fired probes in both ARM and Thumb
functions on the DevKit. The native linker has been compared offline against
those same stock patched objects and registration sections. A separate ARM
comparison matched the stock native and translated type lists, argument
maps, call-site patches, and probe-address relocations for typedefs,
enums, and named argument selection and reordering.

Build the Linux formatter with the same libdtrace development headers to
render `printf()`, `printa()` and stack actions. Each rendered action adds a `text` field
to its first record in the JSONL output. Like Sony's DTrace consumer, the
runner collects the aggregation buffers before consuming the trace
records for that pass. The formatter applies `clear()`, `trunc()`,
`normalize()`, and `denormalize()` in record order. The final aggregation
rows retain raw values and include the normalization factor when present.
The formatter also applies `aggsortkey`, `aggsortkeypos`,
`aggsortpos`, and `aggsortrev` to the applicable snapshot and
`printa()` output.

Use `--stock-aggregation-refresh` to match the SDK's software consumer
cadence. It refreshes aggregates before processing each CPU's principal
buffer. This lets `printa()` pick up newer counts between CPU buffers of
the same drain. The runner reads the DevKit's effective aggregation
capacity and skips aggregate requests when that capacity is zero.

```sh
cc -O2 profile/dtrace_format.c -ldtrace -o dtrace-format
python3 profile/dtrace_script.py --socket "$SOCK" --dof delay.dof \
    --formatter ./dtrace-format --seconds 5 --out formatted.jsonl
```

Repeat `--elf FILE=TEXT_BASE` to resolve `%a` addresses using the exact
executables loaded on the target. An executable linked at its actual
load address can use `--elf FILE`. Addresses outside the supplied
function ranges render in hex.

`ustack()` adds the recorded PID and PCs to the event or aggregation
key. Use `--user-elf PID:FILE=TEXT_BASE` to resolve those PCs against
the executable loaded in that process. The formatter also annotates
user stack keys printed by `printa()`. `stack.frames` contains the frames
the DevKit wrote. A profile sample can have a PC and an empty native
stack. The tested 3.65 firmware returns `DTRACEFLT_KPRIV` for kernel
`stack()` actions, in line with the SDK support table.

For a D aggregation key recorded with `uaddr(address)`, use `%A` in
`printa()` to format the address using its recorded process ID. Supply
repeatable `--user-elf PID:FILE[=TEXT_BASE]` entries for that process's
executables. The runner checks their executable ranges against the live
DBGP module list before starting the capture. The JSON keys retain the
native tuple bytes and expose the PID and address as separate fields.

## razor/

| Tool | What it does |
|---|---|
| `recorder/` | Hooks for a GXM app: four live metric groups, all 54 GPU trace groups (.rzlv), and snapshots (.sgx) |
| `target.py` | Sends trace and next-frame requests to Sony's loaded Razor modules over DECI4p |
| `rzlv.py` | Decodes `.rzlv` and native `.pmon` counters, sampled signals and GPU process/frame/scene/draw/tile records |
| `sgx_capture.py` | Reads native `.sgx` and GPU `.rzr` snapshots and exports memory, shader programs, surfaces, uniforms and indices |
| `pamp.py`, `cpu_trace.py`, `pft.py` | Capture DevKit PA/PTM data, decode scheduling and syscalls, and reconstruct PTM ranges and matched calls with OpenCSD |
| `pc_samples.py`, `rzr.py`, `rzr_write.py`, `occam.py` | Decode native Function Sampling, read and write CPU RZR, and convert Razor exports between XML and SQLite |
| `rep.py`, `replay.py`, `player/` | Prepare native replay images, run the VitaSDK-built replay player on the DevKit and retrieve surfaces |

[Razor capture and analysis](razor/README.md) has commands and prerequisites.
[The Razor and Occam checklist](razor/PARITY.md) tracks host, capture and
DevKit verification.

## retail-cp/

| File | What it is |
|---|---|
| `main.c`, `retail-cp.h` | retail-cp.skprx, the CP board's part on a retail Vita: what it does, and its start |
| `services.c`, `usb.c`, `console.c` | Loading the ported modules over the Vita's USB port; the kernel console to the host |
| `switches.c`, `power.c`, `crash.c` | The debug switches, power and restarts without the CP, uninstall, crash records |
| `shell.c`, `dtrace.c` | Shell and AppMgr changes (no lock screen, apps run with the screen off), DTrace fixes |
| `words.c`, `report.c` | The host's commands over TTYP7; the boot report in `ur0:data/retail-debug/` |
| `port_modules.py` | Ports the decrypted DevKit modules (see [What you need](#what-you-need)) to `*-retail.skprx` |
| `CMakeLists.txt` | Builds retail-cp.skprx with VitaSDK |

## License

GPL-3.0 (LICENSE).
