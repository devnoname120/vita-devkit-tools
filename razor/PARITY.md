# Razor and Occam verification log

For current coverage, see the [DevKit SDK inventory](parity/README.md) and
[remaining work](parity/REMAINING.md). The [retail test results](../RETAIL.md#status)
cover a separate target. Use the [Razor guide](README.md) for current commands.

This log preserves the original tests, tool versions and evidence paths.
An unchecked entry records the state of that investigation at the time.
Later tests can resolve the same question elsewhere in this file.

Historical dump commands have [new entry points](../README.md#core-dumps-and-controller-captures).
Some evidence paths refer to local captures outside this checkout.

- [x] Verify two-DevKit target selectors (`*`/`@`/lists), multi-target `pkg-install`/`pkg-uninstall`, and simultaneous dual-DevKit GNU GDB debugging across two distinct physical PDEL-1000 units.
  Live Boot 7 ran simultaneously across the local USB DevKit (`b691be004512c804324731441501004d`)
  and `memoryhunter` (`8d388e004512540a324731441501004d`) through two `tm_relay.py --shared
  --cp-console` relays, one shared SQLite registry (with lexicographically smaller `RemoteKit`
  set as default so default-last ordering actively reverses `ORDER BY hardware_id`), and two
  owned `deci4p_host.py` instances serving a shared `host0:` root. Suite A verified
  `tm_network.py info --registered` (`*`, `@`, implicit default, deduplicated hardware-ID/name
  list, explicit non-default), `tm_reports.py info *`/`@`, combined two-DevKit `--sdk-fs-text
  devices` (`*`, `@`, deduplicated list, interactive `/DeViCeS @` byte-identical to
  `non_default + default`, versus default-only and single-target), and `tm_reports.py list`.
  Suite B verified `package_targets.py --execute install *`, `uninstall @`, `uninstall --quiet *`
  (stock quiet-stop traversal with `ignored_missing: true` and default unattempted), and
  `tm_reports.py pkg-install --progress LocalKit RemoteKit` / `pkg-uninstall --progress *`,
  with `dcmp_status=0, tool_result=0` and independent Promoter readback (`0x00000000` installed /
  `0x80101005` absent) on both physical units after every phase. Suite C attached two concurrent
  native GNU GDB 16.3 sessions through independent `gdb_bridge.py` ports (`28211`/`28212`) to
  suspended `frames.self` processes on both DevKits (`local pid=0x833f7` entry `0x8107f15c`,
  `remote pid=0xb3181` entry `0x8104615c`), stopped at `probe_anchor` independently and
  simultaneously (`0x8107f1ca`/`0x810461ca`), inspected 5 relocated DWARF frames, locals
  (`value=133`, `watch_value=133`, `score=63`, `subtotal=46`, `data.bias=7`), registers and
  `info threads`, verified zero-crosstalk interleaved single-stepping (`0x8107f1ca->0x8107f1cc`,
  `0x810461ca->0x810461cc`), and detached local to clean exit 0 (`frame witness result=150`)
  while remote stayed halted before detaching remote to clean exit 0. Both DevKits powered off
  cleanly (`power: state off`). Also fixed macOS `deci4p_host.UsbLink` unconfigured-device
  `set_configuration()` fallback + `is_kernel_driver_active()` guard (matching `devkit_console.py`)
  and aligned `pkg-uninstall`'s default timeout to 180 s with `pkg-install`/`sd-install`/`sd-format`.
  `live-boot7-two-devkit/verification.json`

- [x] Verify Occam stock-heuristic defaults, Core View 14 Easy+Medium Watch fixes, live GDB side-effecting ops & inferior calls, live Attach flag `0x2` child-entry hold, and live CMA savedata + `/raw` + `mount-fs ux0`/`unmount-fs ux0`/`sd-format /raw`.
  `razor/occam.py` SQLite/XML/CSV exports now default to Sony's stock Occam-schema-compliant
  projections (`--measured` rejected), while `razor/pft.py` stays strictly measured by default
  (378/378 unit tests, 6/6 stock parity checks with zero `--stock-*` flags). `devkit/coreview_gdb.py`
  and `devkit/psp2coreview.py` close all 14 Easy+Medium Watch items (`&::config` relocated `.data`
  resolution `0x810c0014`, all 34 offline Watch intrinsics, `!`/`!!`, `, t` RTTI, 1/2/4/8B enums,
  recursive `T***`/counted non-int, `long128`/`long256`/NEON, qualified overloads, DWARF 2–5, and
  Linux `MAX_ARG_STRLEN` scratch-file spill), passing 235/235 unit tests, 238 Unicorn stock probes,
  and 198 new + 217 baseline GNU GDB 15.1 checks (0 mismatches). `devkit/gdb_bridge.py` adds
  `qXfer:auxv:read+` (59/59 unit tests). Live Boot 6A on `memoryhunter` verified native DBGP attach
  flag `0x2` child-entry hold (`flag=0` vs `flag=0x2` + `gdb_bridge.py --follow-child-load` +
  GNU GDB 15.2 `monitor stop-reason`: `{"kind":"child_load","held_on_entry":true}`); live Boot
  6B-eval verified GDB side-effecting ops (`=`, `++`, `--`) and inferior function calls (`fn(args)`,
  `g_counter=44 g_calls=2 g_sum=344`). Live Boot 6C exported a genuine Vita-signed CMA savedata
  backup of `SDQA97372` (`savedata.psvimg` 550,976 B + `savedata.psvmd` 192 B + `savedata.psvinf`
  8 B) over the multi-use USB cable (`054c:04e4`) via headless ARM64 `qcma_cli`, verified `sd-install --plan`,
  erased (`sd-format`, `sd-format --userid 0`), restored under both current-user mode 2 and explicit
  `/userid:0` mode 0 (`--progress`) with independent 41-byte readbacks (`matched=1, result=41`), and
  cleanly uninstalled `SDQA97372` and `CHLD00001`. Live Boot 6D verified `tm_reports.py sd-install --progress /raw`
  installing Vita `sce_sys/{param.sfo,sdslot.dat}` + 42-byte `raw_witness.txt` into `ux0:data/savedata`,
  positive `mount-fs ux0` plaintext RDRFP witness readback (`sha256` match vs 32 KiB pre-mount PFS
  container), `unmount-fs ux0` post-unmount read refusal (`0x12002`), and `sd-format /raw` restoring
  `mount-fs ux0` back to `0x12002`.
  `cpu/occam-stock-default-parity/verification.json`
  `core/saved-watch-easy-medium-parity/verification.json`
  `live-boot6a-attach0x2-and-live-eval/verification-attach0x2.json`
  `live-boot6a-attach0x2-and-live-eval/verification-live-eval.json`
  `live-boot6c-cma-savedata/retrieved/verification-fpkg.json`
  `live-boot6c-cma-savedata/retrieved-raw/verification-raw.json`

- [x] Complete DTrace `-w` `system()` host execution, live mid-trace `ctypes`/`dtypes` `setopt`, Oracle `libdtrace` 1.2.1 `linkmode=primary` patch, generalized Vita 3.65 USDT translators, ShaderPerf MOE worklist + remaining decoders, and remaining Core View Watch parity.
  `profile/dtrace_script.py` implements stock `dtrace_system` host `/bin/sh -c` execution
  under destructive mode (`-w` / `-x destructive` / `#pragma D option destructive`) with
  `--formatter` (inert offline or without `-w`) and live mid-trace `setopt("ctypes"|"dtypes")`
  via `ActiveCtfFiles` (preserving `CaptureOptionUnresolved` for offline replay).
  `profile/patches/oracle-libdtrace-1.2.1-linkmode-primary.patch` adds `-x linkmode=primary`,
  `DT_DM_PRIMARY`/`DTRACE_OBJ_F_PRIMARY`/`DT_IDFLG_PRIM`, `-x primarymods=...` /
  `DTRACE_PRIMARY_MODULES`, `DTRACE_KALLMODSYMS`, and fixes ILP32 `dt_symbol_to_elfsym()`
  (48/48 Sony assembler controls + 22/22 user controls, plus `DOF_SECT_KRELHDR = 13` in
  `profile/dtrace_dof.py`). `profile/dtrace_link.py` is generalized directly against Vita 3.65
  `dtrace_difo_validate` (opcodes 1–77, 26 non-destructive Vita subroutines, strings, by-ref
  aggregates, 35-member ARM/Thumb translator). Live Boot 5 on `memoryhunter` verified `-w`
  `system()` writing `'vita-live-42:7'` and continuing past `exit 7` to `TRACE 99`, live
  `ctypes`/`dtypes` file creation + missing-dir `DTRACEFLT_LIBRARY` retaining `TRACE 77`, and
  both `usdt_general_static.self` and `usdt_general_dynamic.self` registering and firing ARM +
  Thumb probes with all 11 translated string/subroutine/ternary members (0 errors/drops/faults).
  `razor/usse.py`, `razor/shader_disassembly.py`, and `razor/shader_diagnostics.py` relax 11
  over-strict unused-bit masks, fix `BR` self-branch ordinals, and unify stock MOE/`SMLSI`/`SETFC`
  worklist propagation (214/214 stock controls, 58/58 worklist branch-join controls, 0 semantic
  mismatches across 1,365 GXPs & 27 captures). `devkit/coreview_gdb.py` and `devkit/psp2coreview.py`
  add `offsetof`, bare C tag casts, all 18 enum formats, recursive `int_format`, raw IEEE-754 /
  QNaN / noncanonical `bool` integer formats, stock suffix parser (100/100) + `na stackTrace` +
  `--path` with `en`/`naen`/`x`, and rich struct inline previews (`SceKernelThreadInfo`),
  matching 394/394 Unicorn checks and 215/215 GNU GDB 15.1 runnable cases.
  `cpu/dtrace-system-host-exec/verification.json`
  `cpu/dtrace-live-active-ctf-setopt/verification.json`
  `cpu/dtrace-linkmode-primary/verification.json`
  `cpu/dtrace-usdt-vita-difo-generalization/verification.json`
  `live-boot5-dtrace-parity/verification.json`
  `gpu/sgx543-remaining-decoders-and-moe-worklist/verification.json`
  `core/saved-watch-remaining-inventory/verification.json`

- [x] Implement and verify Target Manager HostExec (`EnableHostExec`, `hostexec`, TMCP `0x0002E000`).
  `devkit/tmcp_host_exec.py`, `devkit/tm_targets.py`, `devkit/tm_relay.py`,
  `devkit/tm_network.py`, `devkit/tm_reports.py`, `devkit/deci4p_host.py`, and
  `devkit/managed_target.py` implement server-wide persisted `EnableHostExec`
  (default `False`), the `psp2ctrl hostexec` CLI/prompt, CP-SDIO `0xA000`
  `0x0002E000` routing, and the TMCP host-process wire service (`0x10`/`0x11`/`0x81`,
  result codes `0`/`7`/`8`/`12`, cwd/traversal guards), passing 336 offline tests.
  Live `memoryhunter` checks verify CLI/registry toggle, `deci4p_host.py` sync,
  invalid-argument exit 255, and native `0x0002E000` announcement on `NODE_VITA_SDIO`
  with automatic `DCMP 0/4` connect. Target-originated `sceKernelDeci4pCreateHostProcess`
  execution remains offline-simulated.
  `network/host-exec-offline-parity/verification.json`
  `live-boot1-parity/verification.json`

- [x] Verify physical 222 MHz ARM clock PFT conversion, restart recovery, and generalized Occam carrier charts.
  Flanking-exception calibration, direct Thumb `BL` entry anchors, cross-schedule-in
  counted restarts, and 333 MHz 1-cycle slip bracketing recover Mirror's Edge seg 209
  to 25,501/25,501 timed returns (0 missing active clocks, +596), 12/12 `frequency.rzr`
  probe calls, direct `BL` anchors and both `wait_leaf` elapsed PA ticks (32, 15) in
  `wait.rzr`, and 8 exact edges in `migration/ults.rzr` (`exact_yields` 5/16→9/16,
  keeping 9 unprovable single-interval edges unresolved). A live physical 222 MHz
  DevKit trace (`PFTC22201`, unsafe authid `0x2808000000000000`, 13 exact mapped modules)
  passes `diagnose.py` (`rc=0`), resolves 6/6 `probe_222_driver` calls at `222000000` Hz
  with exact `ptm_endpoint_anchors`, and exports `InclusiveTime=ExclusiveTime=743,584` PA
  ticks in Occam SQLite. Generalized per-carrier stock charts across all 7 Fiber/ULT
  captures recover 162/162 stock bars (+137) and match 1,800/1,800 Unicorn `PSP2Razor.dll`
  cut-window checks (0 mismatches).
  `cpu/pft-clock-and-restart-recovery/verification.json`
  `cpu/occam-carrier-generalization/verification.json`
  `cpu/live-pft222-unsafe-authid/pft.rzr`

- [x] Verify DTrace USDT probe-context scalars and endian builtins offline and live.
  `profile/dtrace_link.py` supports all 5 Vita-verified probe-context scalars
  (`timestamp`, `vtimestamp`, `pid`, `tid`, `errno` via `ldgs`, `DOF_XLATOR` stability
  `0x06060500`) and all 6 endian subroutines (`htons`/`htonl`/`htonll`/`ntohs`/`ntohl`/`ntohll`
  via `flushts`/`pushtv`/`call`, `DOF_XLATOR` stability `0x05050500`) with sound
  tuple-stack and byte-swapped bit/interval proofs across 315 native-linked tests.
  Live `memoryhunter` runs verified both translators bit-exact across static (`--compiler`)
  and dynamic (`--translator-dof`) ARM and Thumb registrations with 0 errors/drops/faults.
  `cpu/dtrace-usdt-probe-context-scalars.F7TeyK/verification.json`
  `cpu/dtrace-usdt-endian-scalars.D2us0l/verification.json`
  `live-boot1-parity/verification.json`

- [x] Verify DTrace `dtrace_setopt` runtime refinements and safe inert `system()` command formatting offline and live.
  64-bit `stackindent` `[0, 2^63)` and `OPTION_UNSET (-2)`, `atoi` overflow to
  `CaptureOptionUnresolved`, unterminated `SETOPT` NUL guards, and `.isascii()` validation
  match 110/110 stock `libdtrace10.dll` comparisons (0 mismatches). `profile/dtrace_format.c`
  (`FORMAT_SYSTEM`, `0xfffffff6`) formats `system()` commands clamped to `strsize - 1` into
  `row['system']['command']`, flushing `text_output` before `system_handler` with 0 host
  commands executed by default (12/12 stock format comparisons, 2/2 `fflush` checks, 1/1
  `strsize` override; 322/322 native-linked tests). Live `memoryhunter` captures verify
  active `rawbytes`/`stackindent` (`previous: -2`), active `bufsize` `DTRACEFLT_LIBRARY`
  retaining `TRACE 41`, and live `DTRACEACT_SYSTEM` (`action: 515`) formatted to
  `'echo vita-live-42'`.
  `cpu/dtrace-setopt-runtime-refinements/verification.json`
  `cpu/dtrace-system-command-formatting/verification.json`
  `live-boot1-parity/verification.json`

- [x] Unlock live DevKit DTrace `proc:::exec-failure`, `proc_game`, and `breakpoint()` (`STOP_REASON_DTRACE_BRKPT`).
  On `memoryhunter`, `exec_oom.self` (512 MiB `.bss`) fired `proc:SceProcessmgr::exec-failure`
  (`probe_id: 7`, `pid: 0x10005`, loader error `0x80024302`) alongside `proc:::exec` with 0
  errors/drops. Building with `paid=0x2100000000000001` bypassed HENkaku's Unsafe Homebrew
  `0x2F→0x28` rewrite, returning native `proc_game: 1, proc_system: 0` (`pid=467787` plus
  two additional confirmations) and satisfying `DTRACEP` `0x8102114c` so
  `syscall:SceThreadmgr:sceKernelDelayThread:return` (`probe_id: 3768`, action `0x206`, `-w`)
  delivered live DBGP `0x10/0xc0` stop `reason=0x20007` (`STOP_REASON_DTRACE_BRKPT`) at
  `pc=0xe0013d54`, restored `0xe12fff1e` (`bx lr`), exited DTrace cleanly, and detached+resumed
  via DBGP `0x20/0x12` (`0x00000000`).
  `live-boot1-parity/verification.json`
  `live-boot4-unlocks/verification.json`

- [x] Verify GPU ShaderPerf zero-mismatch helper overrides and generalized listing-mode named-register diagnostics.
  Optional-helper overrides fix all 9 remaining mismatch sites (`VTST` zero-disabled 3,
  `VTST` named specials 2, `VBW` bank-1 4), passing 720 `VTST`/`VTSTMSK` sweep cases and
  19 special-bank controls with 0 remaining semantic mismatches across 1,365 unique GXPs
  and 27 captures. Generalized listing-mode named-register and unformatted-family diagnostics
  across opcode families `0x06`–`0x1f` match 2,080 single-issue checks (640 fatal), 66
  MOE/repeat checks (36 fatal), and 19 unformatted-family/CLI controls with 0 false
  positives across 705 named-special GXPs and 27 captures.
  `gpu/sgx543-vtst-condition-overrides.a9K2mX/verification.json`
  `gpu/sgx543-named-register-diagnostics.k7P4vQ/verification.json`

- [x] Capture and verify live same-crash GPU core correlation, live GPU salvage SGX, and 4/4 live later-frame replay vertex outputs.
  On `memoryhunter`, a live GPU fault produced same-crash `psp2core-1796142413-GPUCRASH.psp2dmp`
  (103,088 B) and three 17,504-byte `gpu_core_dump_*.bin` sidecars (`parse_core.py --details
  --gpu-dump`: `status: "consistent"`, `fault_signature_match`, `core_count_match`,
  `soc_revision_match` all true for PID `339071`/`NPXS10999`; single-sidecar directory exact,
  multi-sidecar ambiguity refused). A second GPU-fault boot with `sceRazorGpuCaptureEnableSalvage`
  captured a 19,985,140-byte loss-path `salvage.sgx` (stock `PSP2Razor.dll` parses all bytes,
  10 scenes, 109 draws; Linux matches 218/218 draw GXPs with 0 mismatches; `rep.py` refuses
  unmapped faulting depth `0x70ab8000`; `pmon.read_pmon` decodes the 1,027,600-byte crash PMON).
  Live later-frame replay verified all 4 standalone slot-0 vs `--base-replay` slot-1 pairs
  (`f137` draws 0 & 50; `f399` draws 0 & 41) bit-identical across every declared MTE varying
  lane with 0 GPU faults.
  `gpu/live-gpu-crash-and-salvage/verification.json`
  `live-boot1-parity/verification.json`
  `live-boot4-unlocks/verification.json`

- [x] Unlock live multi-process GDB coexistence and expand Core View saved expression parity.
  On `memoryhunter`, `MPDA00001` (game fSELF, `pid=0x52c83`) and `MPDB00001` (mini 16 MiB
  BG fSELF via SELF `controlinfo` type 6 `ebootParam`, `pid=0x62bd7`) coexisted simultaneously
  (`attributes=0x10003`, identical main TID `0x40010003`); real GNU GDB 15.2 attached both
  inferiors via `gdb_bridge.py`, read distinct memory (`0xaaaa1111` / `0xbbbb2222`), hit
  software breakpoints in both inferiors, and detached cleanly with both surviving. Offline
  Core View parity under GNU GDB 15.1 adds indirect `T**` parity (242 stock roots, 144 native
  children, 615 positive changes), extended `sizeof` operands (41 stock cases, 32 projected,
  87 corrected commands), and direct record `, na`, scalar record member previews and
  `wchar_t` `, na` (114/114 exact stock commands, 0 mismatches across 128 native stock rows).
  `live-boot4-unlocks/verification.json`
  `core/saved-watch-indirect-pointer-parity.k9v3m2x1/verification.json`
  `core/saved-watch-sizeof-extended.p4w8r6n2/verification.json`
  `core/saved-watch-record-scalar-members.r7m4c2n8/verification.json`

- [x] Identify the original Target Manager host-process boundary.
  The stock target controller persists `EnableHostExec`. The connected
  unit's TMCP host-process handler checks that same setting before
  calling Windows `CreateProcessW`. The two portable HostExec rows
  remain missing.
  `network/host-process-stock-boundary.DxhEUQ/verification.json`

- [x] Preserve DTrace `system()` record groups in portable JSONL.
  The original compiler emits action `0x203` plus format and argument
  descriptors. The portable decoder keeps those descriptors and arguments
  as inert data. Checked forms include the literal placeholder, grouped
  values, neighboring `printf` and `trace` records, and malformed groups.
  The stock host command execution path remains outside the implemented
  record path.
  `cpu/dtrace-system-action-audit.3HKYvB/stock-audit.json`
  `cpu/dtrace-system-action-audit.3HKYvB/verification.json`

- [x] Allocate native executable tool memory from the GDB bridge.
  IDA traces TMAPI through `psp2tm.exe` to the separate read/execute
  DBGP request. Host tests verify native refusals, reply validation and
  selected-inferior routing. A live suspended fixture requests 1 MiB,
  reads four bytes at the returned address, detaches and resumes. The
  fixture's contents and control flow are left intact. The CP confirms
  the DevKit is off.
  `debug/executable-page-offline.u6ena749/verification.json`
  `offline-missing-operation-audit.tgp51j/exec-allocation-live/verification-live.json`

- [x] Diagnose incomplete replay scenes by the missing SGX records.
  Across 94 retained inputs, both frame modes emit 136 byte-identical
  REP images accepted by the production C reader. All 52 refusals
  leave the output absent. The 22 missing-metadata cases now name
  the required records. The authored MSAA control still refuses
  depth backing that is too short.
  `gpu/replay-required-scene-metadata.lcfgr0/comparison.json`

- [x] Compare replay compilation from saved GPU RZR and extracted SGX.
  The 36 distinct RZR containers with snapshots contain eight unique
  SGXs. Default, aggregate and explicit frame selection give 76
  byte-identical pairs.
  `gpu/replay-expanded-retained.1SFcpg/rzr-replay-verification.json`

- [x] Verify every explicit frame in the retained GPU snapshot corpus.
  A census of 37 distinct RZR archives finds eight distinct SGX
  payloads across the archives containing a snapshot. Both archive
  and extracted-SGX inputs produce identical REP bytes for all ten
  captured frame choices. Twenty host C loader and relocation checks
  pass. Eight absent-frame pairs and the trace-only archive refuse
  before publishing a REP. IDA confirms one SGX record in the stock
  reader and writer. Selection uses the scene frame IDs inside that
  payload.
  `gpu/replay-snapshot-container-audit.IIEtGh/{container-census,explicit-frame-verification,trace-only-verification}.json`
  `gpu/replay-snapshot-container-audit.IIEtGh/stock-container-verification.json`

- [x] Verify vertex-output selection within later SGX frames.
  Two composed archives retain later frames with 51 and 42 draws.
  The first and last selected draws produce four byte-identical REP
  pairs across embedded RZR and extracted SGX inputs. All four select
  the same source draw and vertex-output layout as the equivalent
  aggregate replay draw. Twelve host loader and relocation checks
  pass. Draw indices past the selected frame refuse before publishing.
  Compiling those four later-frame vertex-output draws as slot-1
  alternates with `--base-replay` produces four more byte-identical
  RZR/SGX REP pairs whose shifted allocations, patches, jobs, draw
  tables and `vertex_output.handle` match the standalone builds,
  passing four host C loader payload, validation, simulated pool
  relocation and `rep_same_draw_layout` checks plus four mismatched
  or nonzero-base refusals.
  `gpu/replay-selected-frame-vertices.ceORuE/{verification,slot-layout-verification}.json`

- [x] Check the portable REP loader against retained replay files.
  Across 192 paths and 107 distinct files, the C reader loads and
  relocates all 103 supported images. Its allocation, target, scene,
  job and relocation totals match the Python inspector for each
  accepted file, including 58,615 relocations. The four known
  zero-capacity controls are readable for inspection and refused by
  the player validator.
  `gpu/retained-native-rep-reader.Z002Kp/{verification,reader-crosscheck}.json`

- [x] Match the original ARM replay relocation results.
  The portable C loader and the original dispatcher agree on
  117,230 destination byte windows across 103 retained REP images
  and two assigned address layouts. All 14 relocation types are
  present. The detached comparison uses the same allocation
  addresses on both paths and checks final bytes after the ordered
  patch list.
  `gpu/retained-rep-relocation-words.n5PjtN/verification.json`

- [x] Match detached DTrace option error handling. Twenty-four stock
  setter refusals match exit code 1 and the first diagnostic line
  after normalizing the executable label and Windows source annotation.
  Seven missing operands match usage and exit code 2. Four stock
  `cleanrate` failures show identical messages at different positions.
  `cpu/dtrace-detached-setopt-diagnostics.MmrXzk/verification.json`

- [x] Preserve files when setting detached DTrace CTF report paths.
  The Linux compiler uses the same one-new-path rule for command-line
  settings, source pragmas and preprocessed headers. It pins the newly
  created report descriptor. The 16 original setter controls establish
  the error boundary. Forty-two Linux cases and four nonroot permission
  controls verify exact new report bytes, unchanged existing files and
  retained diagnostics. Active host-file outcomes still need their own
  witness.
  `cpu/dtrace-detached-ctf-reports.UjVE0w/verification.json`

- [x] Recover due positive DTrace poll phases in original work order.
  Each work pass advances each eligible rate once. Status, aggregation
  and principal work retain their original order, with remaining phases
  carried to the next pass. Fifteen original clock cases match across
  278 passes and 452 visits, including backlogs through 64 phases.
  A one-nanosecond backlog exercises interrupt, deadline, and error
  cleanup. Negative rates and zero after a wrapped rate retain pacing.
  `cpu/dtrace-positive-catch-up.d55E3b/verification.json`
  `cpu/dtrace-bounded-multi-poll.PtlupA/verification.json`

- [x] Check what retained SDK data can say about active CTF setters.
  Sixteen original `ctypes` and `dtypes` attempts cover successful
  and refused opens in both action orders. Swapping the order
  preserves stderr, the final report descriptors and persisted
  numeric options. Error callbacks supply action and DIF offset
  `-1`. The retained artifacts therefore need a separate native
  outcome bound to the exact capture, CPU, event and action.
  `cpu/dtrace-active-ctf-correlation.DH9w2K/verification.json`

- [x] Preserve active display setter results in JSON-only traces.
  The original SETOPT action accepts valid `rawbytes` and `stackindent`
  requests independent of rendering. Twelve detached stock outcomes
  match all 48 portable comparisons across both action IDs and
  output modes. Eighteen formatter-free cases previously reported a
  false fault. The simulated capture runner preserves three option
  callbacks, one genuine invalid-operand fault and all four scalar
  records. Explicit startup display options still require a formatter.
  `cpu/dtrace-action-options-audit.Eq6sGX/verification.json`
  `offline-parity-native-comparison.PXuiPy/json-runtime-candidate.json`

- [x] Keep draining default DTrace captures after a host SETOPT fault.
  The original CLI registers its library fault handler in the normal
  capture path. Four detached stock callbacks verify the diagnostic
  and continue result. The portable CLI reports the fault once and
  preserves the following TRACE record. The simulated CLI comparison
  had two native enable requests in both runs. Target ERROR collection
  remains opt-in.
  `cpu/dtrace-active-setter-refinement.7tc222/verification.json`
  `offline-parity-replay-registration.7LnAVI/default-cli-candidate.json`

- [x] Match the SETOPT operand identity check.
  The original consumer checks the next descriptor's action kind and
  full 64-bit action argument. Retained native pairs share their opaque
  cookie. The detached compatibility control varies that cookie and
  verifies acceptance and the following TRACE. Missing operands,
  different action kinds and mismatches in either argument word still
  refuse. Both compiler action encodings pass.
  `cpu/dtrace-setopt-operand-identity.8B2SS7/verification.json`
  `offline-parity-vertex-and-dtrace.kb8qYF/setopt-cookie-candidate.json`

- [x] Audit primary module ownership for native DTrace assembly.
  The 1,164 retained DOF images include 459 user relocation images
  and zero kernel relocation headers. The original SDK attaches
  and rebases a retained executable in three synthetic module
  reply controls and reports kernel membership only. Forty-eight
  assembler cases reproduce the stock ownership policy. Primary and kernel-definition
  acceptance still require an authoritative typed Vita owner.
  `cpu/dtrace-primary-owner-audit.5um6za/verification.json`
  IDA also traces the original module refresh and CTF attachment
  paths. Both preserve membership information while the assembler
  requires a separate primary-owner flag. Its trusted source
  remains open.
  `cpu/dtrace-usdt-character-bounds.oJsJ7C/primary-boundary.json`

- [x] Resolve ambiguous PA endpoints from the same owned clock run.
  Additional counted 444 MHz stamps verify 244 distinct exact
  endpoints across three retained captures, yielding 163 exact call
  intervals and 21 tighter ranges. The public Occam timelines verify
  33 named exact calls. Measured cycle counts and the stock
  named hierarchy preserve their separate results. A return outside
  the first owned stamp keeps its measured range. In a five-run test
  on the repeat capture, default decode uses no phase index and its
  summary is byte-identical. The opt-in elapsed path reuses three
  stamp indexes for 166 queries and its median is 1.011 s versus
  0.997 s before the change.
  `cpu/pft-mixed-endpoint-scout.xkovp9/{verification,performance,refusal-controls}.json`

- [x] Audit the remaining PA timing evidence boundaries.
  The original timestamp estimator matches 2,143 updates across three
  captures and uses factors 1.0 and 0.75. Native CPU-clock requests for
  222, 444 and 222 MHz measure 333, 444 and 333 MHz in 331 owned
  intervals. The 11 still-bounded migrating ULT yields contain eight
  endpoints at a PTM discontinuity and nine whose corroborating stamp
  follows the end of the owning scheduler run. These endpoints retain
  bounded timing. In the saved WaitSema case, the SDK's projected return
  lands after the first measured post-return stamp. The portable report
  keeps the measured return range and the separate stock projection.
  `cpu/pft-timing-closure-audit.a8CDZL/closure-verification.json`

- [x] Decode 222 MHz timing from coherent PA and PTM intervals.
  The measured path requires consecutive complete intervals with one
  consistent fractional PA phase. The stock projection still uses the
  two factors verified in IDA. A 222 MHz title request or clock marker
  alone carries no measured rate. The offline matrix checks 144 valid
  quantization cases across 222, 333 and 444 MHz and rejects 16 drift,
  gap and mixed-rate controls. Occam exports the expected fixed-rate
  and mixed-rate totals and rejects invalid aggregates. Seven retained
  decode runs match their byte-for-byte baselines, including the title
  requests and their raw PAMP companion. The retained Occam SQLite
  export is byte-identical. A physical 222 MHz witness remains pending.
  `cpu/pft-effective-222-offline.nVmgng/{offline-verification,stock-clock-boundary}.json`

- [x] Match displayed named-register diagnostics for LIMM and LNK0.
  The standalone and legacy listings match 1,924 recorded original
  checks, including 384 undefined-name results. Native listings
  preserve the stored word. A separate reserved-field sweep agrees
  on 129,728 controls across all 32 opcode families. The sweep covers
  those tested combinations and the named-register guard covers the
  verified scalar routes.
  `gpu/sgx543-profile-diagnostic-sweep.0bhqkI/integration-verification.json`

- [x] Preserve literal table operands in floating-point VTST listings.
  The native decoder supplies the literal when it can verify the table
  entry, including when the optional disassembler is selected. Both
  retained occurrences of the stock `{0}` operand agree through the
  CLI. Eight directed controls match all 24 listing rows. Register
  operands retain the existing decoder choice.
  `gpu/sgx543-constant-bank-audit.VZNJ2e/verification.json`

- [x] Keep verified VPCK floating-table lanes in the disassembly.
  With or without the optional disassembler, 52 stock-accepted
  controls show their decoded source lanes. The controls cover both
  source operands, split F32 pairs and the F32 display of a supported
  FX10 input. Five GXP and SDB pairs retain the source-label text
  and identical placement across both portable paths.
  `gpu/sgx543-pack-constant-listings.NvdM97/verification.json`

- [x] Match the F32 vector-pack lanes through the optional decoder.
  The native operands supply the exact live lanes when the helper
  groups them as two vector reads. The comparison matches 243
  corrected standalone sites and 1,289 corrected appearances in
  captured draws. All 646 repaired control phases and three public
  SGX CLI witnesses agree with the original formatter.
  `gpu/sgx543-f32-pack-lanes.YMP6h4/verification.json`

- [x] Match resolved cube-sample operands with the optional decoder.
  The qualified helper route preserves the stock cube opcode,
  three coordinate lanes and destination shape. Both CLI routes
  match on 18 retained GXP instructions and 90 captured draw
  appearances. The native path matches 536 rows across 268
  Default, Bias, Replace and Gradient controls.
  `gpu/sgx543-cube-sample-operands.ipycDw/verification.json`

- [x] Preserve the resolved packed blend when the helper emits a generic row.
  Qualified SOP2M instructions retain their FX8 or FX10 format,
  destination lanes and blend terms. Both CLI routes match 29
  standalone sites, 690 SGX draw appearances and 40 appearances
  in the companion RZR. All 1,352 rows from 548 valid controls
  match the original formatter.
  `gpu/sgx543-packed-blend-helpers.w8nWX3/verification.json`

- [x] Preserve local load and store address operands in ShaderPerf.
  Resolved local instructions retain `ldl` or `stl`, the native
  addresses and the encoded update mode when the helper returns
  a generic row. The 1,197-GXP retained sweep verifies all eight
  corrected sites against stock. The directed controls match
  112 original rows across 32 qualified inputs.
  `gpu/sgx543-modifier-census.BlE65z/verification.json`

- [x] Recover the gradient operand in qualified 2D sample listings.
  The resolved native row supplies the stock gradient register
  when the helper returns its unresolved fourth operand. Both
  CLI routes agree at ten retained sites in four GXPs. The native
  path also matches 134 rows across 67 directed controls.
  `gpu/sgx543-2d-gradient-operands.LC3oaJ/verification.json`

- [x] Preserve whole-register destinations for default 2D samples.
  A resolved native sample supplies the original destination when
  the helper emits a scalar lane. Both public decoder routes
  match 1,201 corrected sites across 709 retained GXPs. The cases
  include 722 F32 and 479 F16 instructions.
  `gpu/sgx543-2d-default-operands.4lvuOw/verification.json`

- [x] Match qualified 2D Bias and Replace destinations and fourth operands.
  Both decoder routes agree with stock for one retained Replace
  GXP instruction, 273 saved SGX draw appearances and eight in the
  companion RZR. A valid mode-specific Bias control verifies the
  actual helper correction. The native control matrix matches
  268 rows across 134 valid inputs.
  `gpu/sgx543-2d-lod-operands.KVz0J3/verification.json`

- [x] Match scalar floating predicate tests with Y, Z and W source selectors.
  The renderer preserves the selected lane, source negation and the
  independent X broadcast when the helper pads a component.
  All 38 corrected sites across 32 retained GXPs match the original.
  Both decoder routes also match 96 phase listings from 48 controls.
  `gpu/sgx543-float-test-lanes.izvvYv/verification.json`

- [x] Match single-issue bitwise destinations in index registers.
  Both ShaderPerf routes use the whole `index1` or `index2` register
  name for verified direct destinations. Two instructions in a
  retained GXP match the original. Across 224 valid controls,
  all 448 phase listings match, including 384 helper corrections.
  Adjacent ordinary-bank and repeat controls keep their prior output.
  `gpu/sgx543-direct-index-destinations.2SdMXj/verification.json`

- [x] Match displayed ordinals for plain relative USSE branches.
  Both ShaderPerf routes now report the stock displayed target
  beside the raw stored-word target. The original formatter matches
  221 retained branches across 43 GXPs, including 209 forward and
  twelve backward targets. Self-targets, hidden targets and unproved
  phases still report the raw displacement.
  `gpu/sgx543-relative-branch-listings.981kiN/verification.json`

- [x] Match relative branch targets with SkipInv and NoSched.
  Both public routes match the original displayed target on the two
  retained SkipInv instructions. The original comparison matches
  all 128 listings across the four modifier combinations, eight
  predicates, both branch directions and both phases. Sixty-four
  direct decoder results verify the signed displacement and flags.
  The 221 previously verified plain branches also match.
  `gpu/sgx543-relative-branch-modifiers.dzGqqb/verification.json`

- [x] Match the original predicates for fragment discard.
  The native operand decoder keeps the negated predicate in both
  ShaderPerf routes. All 109 retained `!p1 kill` sites match the
  original. Forty-eight decoder and prefix comparisons cover the
  four ordinary predicate selectors, stage contexts and SkipInv.
  `gpu/sgx543-retained-pc-controls.Y46N87/verification.json`

- [x] Match the unsigned literal width and destination of LIMM.
  Both decoder routes print the original `mov.u32` form when the
  helper emits a generic immediate move for a resolved LIMM. Four
  retained instructions and 204 original control rows match. Explicit
  helper LIMM rows and unresolved register names keep their fallback.
  `gpu/sgx543-limm-literal-qualifiers.YVw70c/verification.json`

- [x] Match floating compare-mask vector operands.
  Both decoder routes show the original lane selection and
  table constants for resolved floating compare-mask instructions.
  The three retained vitaGL words match exactly. The expanded
  comparison covers 192 original rows across 84 controls, including
  F16 and F32, the three masks, broadcast and repeats.
  `gpu/sgx543-expanded-gxp-families.ZVUhqJ/verification.json`

- [x] Match the single source operand of DEPTHF.
  Both ShaderPerf routes show the original `depthf r0` for the
  retained instruction whose helper row lists three registers.
  The comparison matches 1,296 original DEPTHF rows and 336
  neighboring PCOEFF and PTOFF controls.
  `gpu/sgx543-depth-output-operands.IoRzgu/verification.json`

- [x] Display the encoded immediate in absolute USSE loads and stores.
  The original renders the encoded nonzero offset in resolved
  absolute addresses. Both ShaderPerf routes match all 34 retained
  sites. The original comparison covers 320 load and store rows
  over 112 controls, including multiple widths, fetches, repeats
  and address updates.
  `gpu/sgx543-absolute-immediate-offsets.PGkpJL/verification.json`

- [x] Render both resolved RGB and alpha rows of native USSE SOP2.
  Both disassembly routes preserve the resolved rows with the optional
  helper enabled. An embedded Adrenaline vflux GXP supplies the retained
  witness. The helper model matches 10,512 original rows from 2,106
  valid controls and keeps the placeholders for 486 unqualified controls
  in each phase.
  `gpu/sgx543-embedded-shader-audit.YruYbj/verification.json`

- [x] Recover repeat operands after a direct SMLSI in the same block.
  The portable disassembler resolves previously unknown repeat offsets
  for the verified VMOV, I32MAD and local load/store encodings. Both
  public routes agree with all 46 original rows at 13 retained BioShock
  shader sites. The 1,365-GXP census finds no other changed sites and all
  27 retained capture reports match. Branch entries and unresolved MOE
  controls reset the local state.
  `gpu/sgx543-retained-unresolved-sweep.EIECiu/verification.json`

- [x] Resolve branch labels in the retained inline discard phases.
  Six raw-only branch rows and ten generic-displacement rows match
  the original stored targets and visible labels in both decoder
  routes. A hidden SMLSI block entry retains its stored target. The
  resolved label requires a qualified phase and an unambiguous next
  visible instruction. All 51,038 words across 1,365 retained GXPs
  now have native operand rows apart from 1,480 intentional raw PHAS
  controls. The 27 retained capture reports remain byte-identical.
  `gpu/sgx543-discard-stage-branch-labels.3dT4ph/verification.json`

- [x] Match stock move aliases for equal-format VPCK.
  The listing uses the original MOV alias when both formats agree.
  Both public routes verify the retained U8, F16 and F32 witnesses
  with the optional helper active. The corpus corrects 167 placements
  in 99 retained shaders and matches 170 original rows. The diagonal
  opcode table and scale flag also match 128 fresh controls. All 27
  retained capture reports agree with their baselines.
  `gpu/sgx543-pack-move-aliases.7WDbnt/verification.json`

- [x] Keep verified VDUAL pairs when the optional disassembler is enabled.
  Both operations retain their precision and lane modifiers.
  Comparison covers 98 retained VDUAL words across 27 GXPs.
  Sixty words across 22 GXPs previously used the helper's combined
  row. Unqualified words retain the existing fallback.
  `gpu/replayed-source-placement-audit.zKT8vr/listing-verification.json`

- [x] Keep verified bitwise register lanes and index expressions.
  Both decoder paths match stock for four retained paired-lane
  instructions and one full-width indexed instruction. The
  difference audit covers 78 GXPs. All 604 listing rows from 302
  positive controls agree, including 36 indexed destination and
  source cases.
  `gpu/sgx543-helper-retained-fields.vF9mfF/verification.json`

- [x] Audit source-map placement across retained compiled shaders.
  Of 114 distinct bounded capture inputs, 106 parse and yield 866
  exact contiguous nonempty stage pairs. All six divergent pairs
  are authored branch controls without a bound embedded source
  map. The original formatter looks up the stored instruction ordinal
  in the source map chosen by its caller. A genuine source
  binding for a divergent captured span remains unverified.
  `gpu/replayed-source-placement-audit.zKT8vr/{census,ordinal-control}.json`

- [x] Match stored instruction counts in GXP and captured draw reports.
  The native analyzer reports the stored counts in `--stats` and keeps
  reachable counts in `instruction_statistics`. The original getters
  agree on all eight count categories in 78 GXPs and 158 distinct
  captured stages from a survey of 94 SGX files. Seven captured stages
  have different stored and reachable counts. The same 158 stages match
  the original cycle costs, loop starts and costs, register counts,
  instance mode and dependent texture counts.
  `gpu/captured-timing-expanded.TIisBC/{stats-verification,before,fields}.json`

- [x] Render verified I32MAD secondary and index destinations. The
  native renderer matches 5,652 stock rows across 1,867 cases, plus all
  28 I32MAD rows in 15 retained GXPs and 38 indexed capture draws.
  Twelve original refusals and three explicit guards preserve their
  unsupported behavior. Another 38 raw capture controls preserve the
  original undefined operand behavior.
  `gpu/sgx543-native-i32mad-alternates.bGkIOy/verification.json`

- [x] Register verified DTrace translator members with complemented
  divisors. Four emitted DIF programs match the original SDK serializer
  and ARM and Thumb registration bytes. All 576 scalar comparisons
  agree. The signed interval proof retains zero divisor and signed
  overflow checks.
  `cpu/dtrace-usdt-not-divisors.7McY9I/verification.json`

- [x] Verify compiler-generated zero-guarded DTrace divisors.
  Four emitted translator members match original DIF and INTTAB
  serialization and both fresh and saved ARM and Thumb registration.
  The proof follows the same raw argument through its zero and
  nonzero branches, including materialized boolean guards. All
  576 arithmetic comparisons agree. Possible zero divisors and
  signed overflow retain their refusal checks.
  `cpu/dtrace-usdt-guarded-divisors.MFrfAw/verification.json`

- [x] Verify ordered-branch guards in DTrace translator programs.
  Eight compiler-generated members cover all four signed and four
  unsigned ordered branch forms. Signed branch decisions require a
  representable subtraction. Unsigned decisions follow the native
  borrow flag. The original serialization and ARM and Thumb
  registration match. A reachable zero divisor, a wrapped signed
  comparison and possible signed overflow retain refusal controls.
  `cpu/dtrace-usdt-ordered-divisors.xTQ1Gg/verification.json`

- [x] Verify unsigned quotient and remainder bounds in DTrace translators.
  Four compiler-generated members use an unsigned quotient or
  remainder to prove a later divisor. The original serializer and
  fresh and saved ARM and Thumb registration agree. The 1,068
  arithmetic checks include every remainder from 0 through 256.
  Reachable zero divisors and unsafe signed ranges retain refusal
  coverage.
  `cpu/dtrace-usdt-divisor-quotients.SgGPNA/verification.json`

- [x] Verify signed quotient and remainder bounds in DTrace translators.
  Four native members cover positive and negative quotient bounds,
  a negative remainder and an inclusive remainder guard. The SDK
  serializer and ARM and Thumb registration agree. The comparison
  covers 1,072 emitted-instruction evaluations plus 38,398 arithmetic
  checks across 900 operand-range pairs. Reachable zero and possible
  signed overflow retain refusal coverage.
  `cpu/dtrace-usdt-signed-divisor-results.frlFaC/verification.json`

- [x] Verify variable-count shifts that feed a DTrace translator divisor.
  Four compiler-generated members exercise logical and arithmetic
  right shifts and representable left shifts. Counts are proved
  within 0 through 63. The original serializer and ARM and Thumb
  registration agree. The comparison covers 1,072 emitted-DIF
  evaluations and 411,138 concrete shift checks. Reachable zero,
  invalid counts and possible signed overflow retain refusals.
  `cpu/dtrace-usdt-variable-shift-divisors.PM8Der/verification.json`

- [x] Verify signed-width casts that feed DTrace translator divisors.
  Four emitted members narrow one raw argument to a signed byte,
  halfword or word using the compiler's shift pair. Original
  serialization and ARM and Thumb registration agree. Evidence
  includes 1,080 emitted-DIF evaluations and 131,600 cast checks.
  Reachable zero and possible signed overflow retain refusal coverage.
  `cpu/dtrace-usdt-signed-width-divisors.tF3PEL/verification.json`

- [x] Verify known mask bits in DTrace translator divisors.
  Four emitted members carry guaranteed set and clear bits through
  bitwise expressions, copies and locals. Incoming branches retain
  only shared facts. The original serializer and ARM and Thumb
  registration agree across 2,092 emitted-DIF checks and 196,864
  independent bit operations. Unsafe zero and all-ones cases
  retain refusal coverage.
  `cpu/dtrace-usdt-known-mask-divisors.EKlXRK/verification.json`

- [x] Preserve proved divisor bits through logical and arithmetic right shifts.
  Four compiler-generated members cover fixed and bounded variable
  counts. The proof intersects the bits guaranteed across every
  permitted count and applies the native zero or sign fill.
  The original serializer and ARM and Thumb registration agree,
  together with 2,092 emitted-DIF and 10,240 independent checks.
  `cpu/dtrace-usdt-right-shift-bits.qxypNW/verification.json`

- [x] Preserve proved divisor bits through fixed and bounded variable left shifts.
  The proof accounts for the zero-filled low bits and discards bits
  shifted out of the register. Four compiler-generated members match
  original serialization and ARM and Thumb registration. Verification
  covers 2,092 emitted-DIF evaluations and 15,360 independent shift checks.
  `cpu/dtrace-usdt-left-shift-bits.2cqpRQ/verification.json`

- [x] Link USDT providers that declare inline enum types.
  The linker preserves named and anonymous enum typedefs, tagged
  enum types and constants from standalone anonymous declarations.
  Two by-value enum members retain CTF kind 8 and width four.
  The original serializer matches those members and the companion
  integer member. Source and saved-DOF registration produce identical
  ARM and Thumb objects and provider data. Original parser and
  enumerator controls agree on trailing commas, implicit signed
  32-bit wrap and explicit limits. The native compiler also checks
  duplicate names.
  `cpu/dtrace-usdt-inline-enums.Kev1Vv/verification.json`

- [x] Link inline enum fields in USDT translator structs and unions.
  The verified declaration forms each define one named scalar field.
  Four CTF enum fields keep their four-byte width and original offsets.
  The original CTF checks reproduce the struct's 14-byte extent and
  the union's four-byte extent. Fresh and saved-DOF registration
  agree for the two layouts, including six ARM and Thumb patch sites.
  All 144 emitted-DIF evaluations match.
  `cpu/dtrace-usdt-inline-enum-members.fLEEen/verification.json`

- [x] Preserve forward enum pointer types in USDT registration.
  The verified explicit declarations retain their enum identity under
  the stock `struct tag *` spelling. Tag-first and typedef-first
  declarations reproduce the original pointer names. A redundant
  declaration after a completed enum keeps its four-byte scalar
  layout. Forward completion and ambiguous spelling shared with a
  real struct retain explicit refusals. Four ARM and Thumb patch sites
  match across the three tested registration routes.
  `cpu/dtrace-usdt-forward-enums.CaXoHO/verification.json`

- [x] Link grouped struct and union members in USDT translators.
  Members can share a base declaration and keep their own pointer,
  fixed-array or bit-field layers. Original CTF checks match 12
  offsets and the tested struct and union layouts. The original
  serializer matches ten compiled translator members. Fresh and
  saved DOF registration match six real ARM and Thumb sites.
  `cpu/dtrace-usdt-grouped-declarations.5Xb7Ph/verification.json`

- [x] Match ordinary reordered DTrace integer specifiers.
  Fifty-two ordinary source spellings retain the original canonical
  CTF names and widths. The four-byte typedef and the three verified
  member offsets in an eight-byte struct agree with stock. Three
  serialized translator members and four real ARM and Thumb patch
  sites match through fresh and saved DOF registration.
  `cpu/dtrace-usdt-integer-specifiers.pK5pXL/verification.json`

- [x] Link grouped typedefs from native DTrace source and saved DOF.
  Aliases share the declared base and keep their individual scalar,
  pointer and array layers. An earlier alias is available in a later
  bound in the same declaration. The original compiler and CTF
  checks verify eight aliases, two array shapes and four struct offsets.
  Three serialized translator members and six real ARM and Thumb
  registration sites match.
  `cpu/dtrace-usdt-grouped-typedefs.IL85qa/verification.json`

- [x] Link grouped typedefs with inline CTF definitions.
  Named and anonymous structs, unions and enums share their own
  nominal type across grouped aliases. Stock checks verify six
  definitions and 18 aliases, including independent pointer types
  whose raw displayed names coincide. The linker still refuses
  ambiguous raw bindings. Six translator members and ten real ARM
  and Thumb call sites match fresh and saved DOF registration.
  `cpu/dtrace-usdt-inline-typedef-groups.ILmKjj/verification.json`
  Both native registration modes also run on `memoryhunter`. Each
  exposes all ten expected ARM and Thumb descriptors, including the
  anonymous pointer spellings and array bounds. A separately compiled
  D consumer evaluates both `xlate` members at each of six fired sites.
  Its 12 rows per variant match the expected raw arguments and
  translated values, with zero errors and drops. CP confirms power off.
  `live-inline-typedef-usdt.xamYaS/verification-live.json`
  Re-linking the same inputs with the current linker reproduces all
  six retained ARM, Thumb and registration objects byte for byte.
  `offline-parity-legacy-pft.AYRzU1/prior-live-link-reproduction.json`

- [x] Link named nested struct and union members in USDT aggregates.
  The linker publishes completed inner tags and preserves nested
  array and pointer declarators. Original CTF verifies four layouts
  and 12 member offsets. Five translator members and six live-capable
  ARM and Thumb call sites match fresh and saved DOF registration.
  `cpu/dtrace-usdt-nested-named-aggregates.ZLcLhl/verification.json`

- [x] Link anonymous inline struct and union member groups.
  Mixed objects, pointers and fixed arrays retain their own member
  layout and anonymous CTF identity. The original checks match five
  layouts, 18 offsets and five serialized translator members. Fresh
  and saved DOF registration match four real ARM and Thumb sites.
  `cpu/dtrace-usdt-anonymous-member-groups.rTQ9Zl/verification.json`

- [x] Link inline enum definitions shared by aggregate members.
  Named and anonymous enum groups support scalar, pointer and fixed
  array declarators with their native CTF identities. Original checks
  cover four identities, 17 offsets and four array shapes. Nine
  serialized translator members and six real ARM and Thumb sites
  match fresh and saved DOF registration.
  `cpu/dtrace-usdt-inline-enum-member-groups.IjX1VR/verification.json`

- [x] Link qualified inline definitions and single derived typedefs.
  Prefix and suffix qualifiers on inline struct, union and enum
  definitions preserve CTF type identity. A single pointer or fixed
  array typedef retains its native name and size. Nineteen detached
  positive controls, two invalid controls and five original translator
  members agree. Fresh source and saved DOF yield identical registration
  and object patches at four ARM and Thumb sites.
  `cpu/dtrace-usdt-qualified-derived-types.siaz4h/verification.json`
  A single DevKit boot verifies the fresh-source static and saved-DOF
  dynamic fixtures. Each launch registers 22 matching argument descriptors
  across four ARM and Thumb sites and emits eight expected PID-bound events.
  The diagnostic runs report zero errors, drops or library faults. The CP
  confirms the kit is off.
  `offline-parity-native-export.oHhkT7/qualified-live/verification-diagnostics.json`

- [x] Link named function typedefs used by callback probes.
  The compiler and native linker preserve callback aliases, pointer
  chains, fixed pointer arrays and aggregate layout. The original
  comparison covers six alias identities, eleven detached header cases
  and three serialized translator members. Fresh source and saved DOF
  agree at four ARM and Thumb sites.
  `cpu/dtrace-usdt-layout-scout.foCKri/verification.json`
  On the DevKit, the fresh-source static and saved-DOF dynamic
  fixtures each register 22 matching descriptors and emit eight
  expected events. Both ARM and Thumb sites deliver the exact callback
  address printed by their own fixture. Both launches report zero
  errors, drops and library faults. The CP confirms power off.
  `live-manual-crash-report.TbHIfN/callback-live/verification-live.json`

- [x] Link translators with abstract callback inputs.
  A trailing translator parameter name can follow a complete single or
  double function-pointer declarator. Five native compiler translator
  members match the original serializer and pass 45 detached scalar
  checks. Fresh and saved DOF registrations match at six real ARM and
  Thumb probe sites. The single-word native probe ABI still applies.
  `cpu/dtrace-usdt-source-controls.YuizqD/verification.json`
  Fresh-source static and saved-DOF dynamic registrations each deliver
  twelve expected DevKit events across six sites. The independently
  compiled consumer matches all five translated members against the
  callback and chain addresses logged by the fixture. No errors,
  drops or library faults occur. The CP confirms power off.
  `event/firmware-schema-revisions.VNYkX9/abstract-translator-live/verification-live.json`

- [x] Link DTrace character constants in provider declarations.
  Quoted delimiters, comment-like bytes, escapes and multibyte
  literals use the original lexer and integer-packing rules before
  structural parsing. Twenty-five original escape cases, five enum
  values and four member offsets agree. Both serialized translator
  members and 18 scalar checks match. Fresh source and saved DOF
  produce byte-identical output at four ARM and Thumb probe sites.
  An independent raw-DOF CLI check matches both patched objects and
  their registration against the fresh and saved artifacts.
  `cpu/dtrace-usdt-character-bounds.oJsJ7C/verification.json`
  `offline-parity-native-comparison.PXuiPy/character-link-after.sha256`

- [x] Link pointers to implicitly declared forward enums.
  An ordinary pointer use or typedef can establish the incomplete
  enum. The original CTF lookup controls verify pointer-first and
  typedef-first naming, nested pointers, pointer arrays and the
  refusal of a later definition. Four translator members and six
  actual ARM and Thumb sites match. The raw registration and patched
  objects are byte-identical between fresh source and saved DOF.
  `cpu/dtrace-usdt-implicit-enum.J07aXj/stock-implicit.json`
  `offline-parity-replay-registration.7LnAVI/implicit-enum-cli/verification.json`

- [x] Apply the ELF-mapped mixed-ISA NOP command on `memoryhunter`.
  The readback matches the ten-byte stock ARM, Thumb16 and Thumb32
  plan. The mismatched ELF and a start inside Thumb-2 both leave the
  selected bytes and their guards intact. The fixture restores the
  original code, resumes and reports its expected result.
  `debug/live-mixed-nop-and-pfs.3BB5Ep/verification.json`

- [x] Verify macOS Target Manager map and independent unmap on
  `memoryhunter`. The detached native mount reads the exact 16,128-byte
  seed, rejects a duplicate map, and accepts argument-free unmap from
  another process. The lease releases, the scratch directory is removed
  and CP confirms power off.
  `debug/live-mixed-nop-and-pfs.3BB5Ep/verification.json`

- [x] Mount a remote DevKit directory with the macOS NFSv3 kernel client.
  The regular and read-only mounts read the 69,376-byte seed. The writable
  mount verifies a 138,496-byte write, exclusive create, removal, rename
  and truncation. Independent native RDRFP retrieval matches the final
  8,193 bytes. Both mounts release, the scratch directory is removed and
  CP confirms graceful power-off on `memoryhunter`.
  `network/macos-native-nfs.PKQIR2/verification.json`

- [x] Verify native system-destination core dump fallback on
  `memoryhunter`. For the same disposable PID, a selector-0 control
  writes to `host0:`. After the scratch host refuses the output create
  with `0x11002`, the same selector completes on `ux0:data/`. VitaOS
  reads back the file signature and size. Linux retrieves and parses all
  73,216 bytes, matches the process note and filename, and removes the file.
  The public Target Manager command exports the 4,875-line report.
  Graceful shutdown completes and CP confirms power is off.
  `core/native-system-dump-fallback.LHHyF7/verification.json`

- [x] Verify active DTrace compile-option callbacks and diagnostics.
  The native saved consumer matches 174 reference controls across 19
  additional option names. Both saved action encodings preserve the
  runtime slots and consume the next record in all 348 comparisons.
  The file-opening, allocation and unknown starting-version cases
  remain separately bounded.
  `cpu/dtrace-active-compiler-options.VxUA3r/verification.json`

- [x] Verify active `setopt` version and preallocation outcomes. Twelve
  stock starting versions and 25 operands match 600 record replays across
  both action encodings. The initial version flag is applied through the
  capture CLI. Sixteen preallocation controls match, including stock
  halving on allocation failure, up to the portable 512 KiB bound.
  Unsupported host CTF opens, unknown legacy state and unproved allocation
  operands carry explicit compatibility metadata and preserve consumption.
  `cpu/dtrace-active-stateful-options.psIHZo/verification.json`

- [x] Count return-started function windows across a verified native wait.
  Forty crossing windows over ten physical activations match the
  original callback. The same-owner resume and recorded SVC continuation
  prove the child and its syscall count. Ten checks use the public chart
  command. Trace loss, missing resume ownership and scheduler-gap
  cutoffs retain their refusals.
  `cpu/occam-return-started-wait.Jvo9rG/verification.json`

- [x] Resolve operands in all 2,639 retained instructions from 158
  captured shader stages. The raw SGX and embedded RZR agree. The
  native report resolves WDF and immediate EMITVERTEX, verifies
  phase-specific LDR word spans and identifies the remaining blend
  and explicit-LOD sample operands. The independent standalone matrix
  now places all 3,256 instructions from 85 GXP programs as well.
  Unsupported-pattern controls still preserve unresolved output.
  `gpu/native-shader-final-operands.hH35Kk/verification.json`
  `gpu/uniform-descriptor-corpus.rp4x129_/disassembly-final-coverage.json`

- [x] Run current host tools and the rebuilt hardfp replay player on
  `memoryhunter`. The drawless third scene returned all 2,088,960 reference
  bytes. A live GDB command matched the exact ELF bytes and all four
  pipeline rows, including the VFP-to-NEON flush. The snapshot produced a
  native mini dump and a 4,892-line Target Manager report. Both launches
  preserved the quoted space, empty argument, literal quote and UTF-8
  argument. `host0:/RZRAW2123` loaded as RAW and the bare name returned
  `0x3000a`. The wildcard touch set both timestamps to the host clock,
  preserved creation time, and removed its scratch directory.
  `network/remote-native-parity.Dvpah0/verification.json`

- [x] Single-step a returning user-mode ARM SVC on `memoryhunter`. The
  VitaSDK fixture's resolved delay import returns zero and stops at the
  following instruction. After detach, the fixture exits normally.
  `network/remote-native-parity.Dvpah0/step/verification.json`

- [x] Render native shader statistics in English and Japanese. The CLI
  matches 88 retained text reports and 704 numeric fields. It also
  localizes modeled warning summaries and GXP version refusals.
  `gpu/native-shader-locales.ZQgkXa/verification.json`

- [x] Model direct nested shader loops and conditional derivative warnings.
  Compare 1,364 independently enumerated graph cases and preserve the
  nine retained loop estimates. Five derivative controls cover both
  encodings, conditional width, a self-edge and an unresolved target.
  `gpu/native-shader-flow-warnings.aYmmpk/verification.json`

- [x] Count selected function windows that begin with a return. The
  original reference callback agrees on 23 public chart comparisons,
  including 399 increment calls and one recovered enclosing caller.
  `cpu/occam-return-started-chart.6xxS1K/verification.json`

- [x] Run the stock `touch PATH` operation through Target Manager and
  its prompt. Eight original SDK controls verify basename matching,
  directory order, quiet empty results, native refusal and the default
  target power check. The simulated RDRFP route verifies all six timestamp
  writes use only flags `0x30`. The standalone operation has prior live
  evidence. `network/interactive-file-touch.pMffjw/verification.json`

- [x] Verify the current hardfp replay player build and native REP reader.
  The binary advertises VFP register arguments. The rebuilt C reader
  accepts 62 REP outputs from the retained capture corpus, including
  both compilations of the footerless capture, and two compilations of
  the empty capture return the expected refusal.
  `gpu/current-replay-offline.5J0C1a/replay-hardfp-build.log`
  `gpu/current-replay-offline.5J0C1a/replay-corpus.json`

- [x] Extend the verified selected Occam range through a following
  marker's counted body and exact return. All 28 stock cutoffs and
  168 function rows match. The accepted leaf accounts for 1,893 PA
  ticks through 17 paired mapped descendants.
  `cpu/occam-terminal-leaf-range.YHkGT0/verification.json`

- [x] Inspect a saved integer pointer as a counted array with
  `POINTER, N` in Core View. Eight stock comparisons verify signed and
  unsigned 16-, 32-, and 64-bit views, a 120-element range, child
  access, and the captured-memory boundary.
  `core/saved-watch-counted-range.JMcckp/verification.json`

- [x] Resolve relocated local source for saved Core View and GDB.
  Two exact native dumps and ELFs verify seven frame documents, five
  direct address results and four local source windows across Windows
  and POSIX build paths.
  `core/saved-local-source-map.4uqztn/verification.json`

- [x] Resolve Core View errors with the bundled name data and optional
  user-provided CSV. All 2,324 original `error_table.csv` rows keep their
  numeric code, symbolic name and display ID. The native CLI verifies
  default aliases, unknown numeric values, CSV precedence and version.
  `core/saved-local-source-map.4uqztn/error-table-verification.json`

- [x] Build and run DTrace with a native DIF/DOF library. Verify the
  compiler and formatter together, including source and saved-DOF
  linking of VitaSDK ARM and Thumb probe objects. The combined option
  work matches 29 reference setter controls and all 27 forwarded
  profiling options. The fresh linked suite passes 210 tests.
  `cpu/dtrace-option-phases.X43R4a/verification.json`

- [x] Analyze Cortex-A9 pipeline timing with the native decoder.
  Compare 132 retained annotations, 3,020 isolated instruction cases,
  and 6,796 mixed-program annotations. The standalone command and
  simulated GDB read route share the timing model.
  `debug/native-a9-pipeline.5wy4sK/verification.json`

- [x] Match wide histogram rounding in saved and linked output.
  Verify 256 saved tables and 1,024 linked comparisons in plain,
  buffered and per-CPU modes.
  `cpu/dtrace-x87-histograms.ULk148/verification.json`

- [x] Add collapsed function and marker charts and bound six ULT yields
  plus 12 related returns from proved scheduler and hardware stamps.
  Exact and masked maps preserve all other history fields.
  `cpu/pft-ult-owned-prefix-bounds.hSmH4l/verification.json`
  `cpu/occam-collapsed-chart.GH7Q6n/verification.json`

- [x] Verify returning user-mode ARM and Thumb SVC steps and read-only
  mixed-ISA plans. Native faults and exits remain visible. Saved code
  and exact ELF yield the verified 4-, 6- and 10-byte plans.
  `debug/arm-thumb-returning-svc.JTmoOp/verification.json`
  `debug/captured-mixed-nop-plan.vNAr6c/verification.json`

- [x] Verify composable saved Watch formats, frame-local bounds,
  explicit C++ overload signatures, and secondary and virtual bases.
  `core/saved-watch-composable.dFRI8w/verification.json`
  `core/saved-watch-cpp-bases.dD99hk/verification.json`

- [x] Group an unqualified C++ function name when GDB finds unambiguous
  candidates in one saved ELF. The detached stock formatter verifies two
  group labels, six provider-order permutations and 12 indexed child-model
  cases. Real GDB verifies both typed children in the saved C++ fixture.
  Cross-ELF enumeration, native symbol-reader ordering and aggregate type
  text still need paired stock results.
  `core/saved-watch-overload-group.iqTSzQ/{stock-detached,gnu-gdb}.json`

- [x] Match saved heap diagnostics in each mode. Three command paths
  produce 180 exact results over 60 retained outputs. Saved and simulated
  live mspace selections share parsing and available memory bounds.
  `core/saved-heap-first-error-batch.vUTQbz/verification.json`

- [x] Verify Target Manager connection and owner lifecycle callbacks.
  Three simulated units check ordered connect records, scoped
  disconnects and forced-off events, independently released observers,
  and continued CP delivery to another subscriber.
  `network/monitor-owner-lifecycle.OmE2Mq/verification.json`
  `network/monitor-owner-lifecycle.OmE2Mq/prompt-verification.json`

- [x] Analyze shaders without a host binary engine. Match ten GXP
  source profiles, 78 standalone metric tuples, 704 instruction fields
  and nine observed loop pairs. Resolve 158 stages across matching
  SGX and RZR captures. The inventory tracks model and text limits.
  `gpu/native-shader-analysis.0ReSlf/verification.json`

- [x] Correct linked DTrace `lquantize` labels for repeated and padded
  NUL-separated tables. The ordered typed callback stream identifies
  which tables were printed by `printa()`. All 64 actual tables in 32
  saved plain outputs match stock bytes.
  `cpu/dtrace-lquantize-complete-stream.S3K4OS/verification.json`

- [x] Dispatch `update`, `recover-cp`, and `update-cp` from the Target
  Manager CLI and prompt. Ten original SDK controls verify input files,
  target selection, busy refusal and dispatch. Two portable prompt
  controls and simulated backends verify selection and CPID checks.
  Firmware installation still needs a DevKit run.
  `network/interactive-firmware-update.lSwmok/verification.json`

- [x] Report saved thread stack usage and export the recorded active stack.
  The SDK reader agrees on usage and stack bounds in three native dumps.
  Independent ELF memory extraction matches all 23 exports.
  `core/saved-native-stack-export.Rx9uhh/verification.json`

- [x] Import a saved, successfully compiled translator DOF when linking
  native USDT objects. Two SDK fixtures reproduce 18 and 20 loadable
  sections byte for byte, plus the patched ARM/Thumb section data and
  probe-address relocations. The normal native source-to-link CLI
  produces the same objects for the scalar arithmetic fixture.
  `cpu/dtrace-usdt-saved-translator-dof.avnw3E/verification.json`
  `cpu/dtrace-usdt-saved-translator-dof.avnw3E/source-to-link.json`

- [x] Resolve DTrace address records inside known module ranges when
  the supplied map has no covering function. Six original SDK kernel
  printer controls and retained process maps verify module names and
  process scoping. Raw addresses remain in the JSON records.
  `cpu/dtrace-json-address-display.sPwca2/verification.json`

- [x] Allow the stock argument-free `unmap` across separate Target
  Manager invocations. A real inherited POSIX lease survives the
  starting CLI and prevents a duplicate map. Separate CLI invocations
  test simulated host unmount, busy retry and mount identity checks.
  `network/pfs-map-cross-process.JLxi2D/verification.json`

- [x] Preserve stock syscall and interrupt counters in verified
  selected Occam ranges. Fifty-one cutoffs and 299 function rows
  match the original SDK consumer, including pending syscall
  entries and the stock handling of nested IRQs.
  `cpu/occam-range-native-counters.8AylsR/verification.json`
  Repeated and terminal ranges match 57 additional cutoffs and 286
  function rows, including the final clock getter's syscall entry and
  the following marker entry.
  `cpu/occam-repeated-range-counters.LBkPHj/verification.json`

- [x] Resolve saved coredump device owners to recorded process,
  application and budget rows. Eight originals match the SDK note
  reader, with 96 resolved owners, 40 unresolved entries and
  separate application and process budget IDs.
  `core/saved-device-owner-report.FaLvb5/verification.json`

- [x] Rank wide saved DTrace histograms when native keys, layouts
  or exact raw ties determine the order. The original SDK and
  linked replay match singleton `printa()`, final ordering and
  ranked truncation. The linked signed-hash difference is recorded
  independently.
  `cpu/dtrace-key-hash-rank-replay.pBxZnz/verification.json`

- [x] Preserve eight-byte scalar locals in validated compiler-imported
  USDT translator members. The SDK writer matches the local variable
  tables and instructions in the signed and unsigned fixtures.
  The installed Oracle backend sometimes exits during cleanup after
  writing temporary DOF. The linker rejects failed compiler runs.
  `cpu/dtrace-usdt-wide-locals.Rr9c1k/verification.json`

- [x] Start and release PFS mounts through Target Manager. Nine original
  managed controls verify map and unmap dispatch, including the default
  wake flag and case-insensitive `nopoweron`. Simulated host helpers
  verify background readiness, prompt cleanup and retry after a busy
  unmount on the portable mountpoint route.
  `network/interactive-pfs-map.9s36a2/verification.json`

- [x] Reproduce stock Occam function ranges in the three-rate transition.
  Twenty-one cutoffs and 179 function rows match the SDK consumer. The
  exact enclosing return reports 70 calls, 4,934,991 active PA ticks and
  5,299,446 scheduled ticks.
  `cpu/occam-three-rate-range.5XzT3s/verification.json`

- [x] Report saved waits with SDK typed detail and recorded object
  membership. Three native snapshots match the stock mechanisms for
  23 threads and 19 memberships across ten object-note families.
  `core/saved-thread-wait-report.1NLtkT/verification.json`

- [x] Merge formatter-free DTrace compound numeric keys from their
  physical offsets and widths. Ten original SDK controls and two
  compiled trace replays verify raw padding and alias decisions.
  The linked byte hash differs from stock in two signed-padding cases.
  `cpu/dtrace-agg-compound-keys.DjqmRv/verification.json`

- [x] Import eight-byte integer USDT translator member results from a
  validated compiler DOF. The original SDK import and export writers,
  ARM/Thumb link fixtures, and detached consumers agree on the two
  wide result types, member instructions, and preserved constants.
  Native by-value probe arguments retain the one-word ABI boundary.
  `cpu/dtrace-usdt-wide-results.1Br2Ug/verification.json`

- [x] Register a custom protocol through Target Manager. Original SDK
  controls verify decimal and hexadecimal IDs, target selection and the
  callback text. Real local owner hosts and a simulated relay verify
  default and named prompt routes, keypress release and refusal when
  another session already owns the protocol. `protocol-info` reads that
  owner's registration from the saved registry route.
  `network/interactive-protocol-register.k1AhiO/verification.json`

- [x] Correct linked `lquantize()` labels in plain output containing an
  embedded NUL when the complete typed table has one exact byte match.
  Sixteen before-and-after contexts and all prior non-NUL controls
  verify label-only changes, raw counts, and per-CPU results.
  `cpu/dtrace-lquantize-nul.zfZN85/verification.json`

- [x] Link stock pointer and aliased translator outputs for one-word
  native USDT inputs. Three ARM/Thumb provider cases share one underlying
  translator and preserve their declared result types. Static and
  dynamic consumer compilation verifies both member access forms.
  `cpu/dtrace-usdt-pointer-translator.kwdIAl/verification.json`

- [x] Reconstruct the complete stock clock-phase parent hierarchy
  when captured register links, child returns and syscall timers
  account for every scheduler gap. Original PAMP and SDK XML/SQLite
  agree on 70 calls, 15 syscalls, five IRQs and 4,934,991 inclusive
  PA ticks for `probe_transition`.
  `cpu/pft-parent-phase-scout.ziNSBQ/verification.json`

- [x] Report saved process and thread stop reasons using the stock
  SDK note readers and getters. Eleven original processes, 23
  original threads and 26 controlled saved thread records verify
  numeric codes, GPU normalization, detail and default attributes.
  `core/saved-native-stop-properties.HDlbO2/verification.json`

- [x] Dispatch stock `record`, `recordex`, and `playback` through Target
  Manager. Nine original property and selector controls match. A
  two-owner production loopback records and plays a legacy standard
  stream and an extended prompt file with the original pad and touch
  records. Both record modes acknowledge native STOP on Ctrl-C.
  `controller/target-manager-stream-commands.M4Dx1c/verification.json`

- [x] Correct the linked formatter's normalized `lquantize()` underflow
  labels. Twenty-three tables match the SDK, including keyless, joined,
  formatted, final and per-CPU output. The plain stream preserves its
  bytes when an embedded NUL prevents callback alignment. Buffered
  labels are still corrected in that case.
  `cpu/dtrace-linked-lquantize-underflow.zoBU62/verification.json`

- [x] Apply the SDK `, su` format to wide scalars and signed or
  intrinsic `wchar_t` pointers and arrays. Original saved bytes
  verify 24 scalar and 36 pointer/array configurations, with
  indexed and paged reads.
  `core/saved-watch-explicit-wchar.lzhfBN/verification.json`

- [x] Match stock USDT translator binding for single-word integer and
  enum inputs. Resolve source typedefs, respect first compatible
  declaration order and allow a later translator to serve an earlier
  provider. Nine original SDK lookups and three ARM/Thumb fixtures
  verify selections and emitted member DIF.
  `cpu/dtrace-usdt-translator-binding.6wwYD6/verification.json`

- [x] Attribute the 48 captured leaf invocations through a Thumb
  register link in the three-rate workload. Three stock XML and SQLite
  totals match the optional PFT projection. One counted IRQ is verified
  against hardware endpoints separately from measured active cycles.
  `cpu/pft-logical-active-scout.PsEx8U/register-verification.json`

- [x] Stream native progress for `pkg-install`, `pkg-uninstall`, and
  `sd-install` while preserving their JSON completion reports.
  A two-owner production loopback verifies four native LOADP requests
  and sees progress before completion. Three original SDK handlers
  reproduce the console progress, including repeated phases and the
  quiet uninstall stop.
  `network/title-progress-stream.5yuoN9/verification.json`

- [x] Decode SDK distribution bars from saved DTrace histograms.
  The original DLL and linked renderer match 78 stable bar and count
  rows across 21 tables. Two precision-dependent bars retain their raw
  counts and an unresolved display value. Linked normalized
  `lquantize()` underflow labels still differ from the SDK.
  `cpu/dtrace-next-stored-output.zTijii/verification.json`

- [x] Emit the five SDK USDT provider stability attributes in raw
  DOF and registration ELF. Two distinct providers match all ten
  words in the original SDK memory and detached compiler output.
  ARM and Thumb fixtures match the call patches and relocations.
  `cpu/dtrace-usdt-provider-attributes.6F2pX9/verification.json`

- [x] Apply the selected saved frame context to explicit SDK Watch
  formats. Six numeric and six memory results match stock on the
  original dump and ELF. The decoded Thumb PC also agrees with the
  literal-address source lookup.
  `core/saved-watch-explicit-expression-context.i0Uc8S/verification.json`

- [x] Infer active PA time at witnessed syscall boundaries when
  hardware intervals independently calibrate the owning slices.
  Two original captures verify six active fragments and 33
  calibration comparisons. The stock hierarchy projections are
  checked separately against the SDK tables.
  `cpu/pft-independent-interruption.lG9lC0/verification.json`

- [x] Route stock `sd-format` through the Target Manager prompt.
  Fourteen original managed cases and two production loopback owners
  verify scope flags, default and named selection, native LOADP bytes,
  progress output, and errors. The firmware endpoint is simulated.
  `network/interactive-sd-format.KeAZzk/verification.json`

- [x] Preserve the two native title-tool completion words separately
  and use the first for command success, as the stock package, save-data
  and pairing paths do. The shared CP relay also forwards DualShock 4
  progress and completion to the selected LOADP owner.
  `network/interactive-sd-format.KeAZzk/verification.json`
  and `network/package-batch-completion.iR6AbM/stock-package-batch-completion.md`

- [x] Preserve repeated and retyped views of a native USDT argument.
  The original SDK CTF path and Linux compiler match the named map
  `[0,2,0,1]` across ARM and Thumb link fixtures. Explicit empty and
  `void` output prototypes retain zero typed outputs.
  `cpu/dtrace-usdt-argument-views.Y2qngP/verification.json`

- [x] Preserve structured joined DTrace output when the sort order is
  already determined by the key, record offsets or an earlier column.
  Forty-five stable joins match the original SDK across two x87
  precision modes and the linked formatter. Keep raw output when a
  required histogram comparison depends on precision.
  `cpu/dtrace-json-join-rank-boundaries.eUhJ2f/verification.json`

- [x] Format named Watch enums with the stock `, en` suffix. Twenty-eight
  saved results match the native formatter for names, composite aliases,
  residual mask bits and unknown values.
  `core/saved-watch-enum-names.4UAfy2/verification.json`

- [x] Bound elapsed PA time across captured ULT waits and migrations
  when both endpoints have native hardware stamps inside their own
  scheduler runs. Two independent archives verify 38 new ranges and
  retain the measured active cycles and existing dual-ULT output.
  `cpu/pft-cross-epoch-scout.qLs2cZ/verification.json`

- [x] Route stock `pair`, `pair-ds3`, and `pair-ds4` commands to the
  selected registered DevKit. Seven compiled stock controls compare
  selection, power refusal, progress text, and both completion words.
  Two production loopback owners verify native LOADP/DCMP dispatch and
  the prompt. Successful physical pairing remains pending.
  `controller/target-manager-pairing.TgZDCz/verification.json`

- [x] Join compatible variable-width DTrace aggregation keys in
  formatter-free `printa()`. Ninety-one original SDK joins and
  sixteen captured descriptor replays verify the structured rows.
  Keep raw output when a native sort rotation gives a synthesized cell
  a different variable ID.
  `cpu/dtrace-json-mixed-width-joins.g6ipEq/verification.json`

- [x] Link opaque USDT handles, pointer typedef chains, and indirect
  pointers as single ILP32 slots. Stock CTF names, named argument maps,
  ARM/Thumb call patches, and two registration relocations match the
  fixtures.
  `cpu/dtrace-usdt-opaque-handles.cp9dT2/verification.json`

- [x] Validate USDT pointer compatibility and registration for one-word
  pointer views, including pointers to floating-point types. The detached
  stock checks cover eight accepted and five refused pairs. Four ARM/Thumb
  registrations and all loadable sections in the two retained translator
  fixtures match their references.
  `cpu/dtrace-usdt-pointer-views.HJlTyk/{stock-pointer-compatibility,registration-verification,retained-translator-verification}.json`

- [x] Run typed USDT pointer views on `memoryhunter` using an independently
  built VitaSDK fixture and native Linux capture DOF. Both linker modes
  produce the same registration and ELF. Separate launches emit 16
  ARM and Thumb probe events with 48 pointers matching the fixture's
  logged addresses. All four native probe reports reproduce the three
  declared type pairs and both captures report zero errors and drops.
  The CP confirms off after the graceful request times out and force-off
  succeeds.
  `cpu/dtrace-native-pointer-live.4A053c/verification.json`

- [x] Verify qualified pointers, literal array declarations and callback
  pointers through the native USDT linker. Ten stock CTF and resolver
  controls and eight registrations agree offline. On memoryhunter the
  VitaSDK fixture emits 24 ARM and Thumb events. Its 78 declared pointer
  values and all 26 native argument descriptors match, with zero errors
  and drops. The capture also shows that an undeclared raw slot in an
  identity map can report a register value. Both fixture cleanup and CP
  off are confirmed.
  `cpu/dtrace-usdt-declarators.Jts34V/combined-witness-verification.json`
  `cpu/dtrace-declarators-live.lfNTiE/verification.json`

- [x] Match return-started Occam counter charts across two closed waits
  and a complete inline syscall. The original callbacks match 80 saved
  controls and eight public CLI results. A wait that resumed before the
  left cutoff contributes its selected return and leaves its syscall
  outside the count. Missing scheduler ownership, trace loss and an
  unfinished inline timer preserve the explicit unsupported result.
  `cpu/occam-return-started-multiwait.wTQsYS/{verification,single-wait-regression}.json`

- [x] Match return-started Occam counter charts over verified IRQ
  handlers. Sixteen original callback comparisons and eight CLI checks
  cover two retained traces, including a counted I-sync restart within
  an inline handler and an IRQ crossing a scheduler boundary. Trace
  loss, a mismatched continuation and missing resume ownership are refused.
  `cpu/occam-return-started-irq.hGKx44/verification.json`

- [x] Compare English and Japanese shader diagnostics with the original
  executable and buffer API. Forty CLI outcomes and all 18 buffer outcomes
  match. The reference accepts GXP 1.4 and 1.5 and rejects the tested wrong
  magic, versions and reserved USSE fields. Both locales match emitted
  warning text and the nonfatal SDB load and parse paths. The original
  analysis detects a conditional derivative in an authored GXP control.
  Two additional comparisons record the Linux tool's existing acceptance
  of multiple inputs.
  `gpu/native-shader-diagnostics.91zs1M/{cli,dll}-verification.json`

- [x] Match ShaderPerf loop starts, alternate costs and total cycles
  across 128 additional direct-branch controls, including crossing and
  interior-entry loops, and seven standalone relative linked-leaf calls.
  No-terminal controls retain their matching loop output and report an
  unknown total. Unmapped absolute targets remain unresolved.
  `gpu/native-shader-general-flow.uXepDa/{flow-verification,small-corpus}.json`

- [x] Match the empty aggregate type name in saved C++ overload groups.
  The original type-only view displays the same group with zero children.
  GNU GDB verifies the portable `var` and `stack evaluate` routes. A
  dual-ELF control establishes that GDB and the original symbol reader
  can visit candidates in different orders. Cross-ELF comparisons
  still need a paired native dump and exact C++ executables.
  `core/saved-watch-overload-type.fNjiN3/verification.json`

- [x] Verify the portable Target Manager error catalog. Empty-environment
  CLI checks cover 406 known results and the signed and unknown controls
  in each locale. Preserve 411 aliases. The catalog has independent
  English and Japanese descriptions for 405 results and a labeled symbol
  for the one original identifier-only result. A Core View test retains
  support for an explicitly supplied error table.
  `network/tm-local-error-descriptions.7MSQLF/{verification,stock-ida}.json`

- [x] Pair freshly authored Mirror's Edge PFT archives with the original
  PAMP bytes. All 1,412 slices in three native captures match, including
  one unknown-stop run and three slices that begin at an in-run I-sync.
  Both readers use the recorded scheduler bounds. The analyzer completes
  430 of 431 calls at the audited RenderNode comparison site and matches
  18 masked leaf returns against the exact code, including parent,
  return offset and measured cycles. Unproved parent handoffs retain
  their incomplete state. Confirm fixture exit and CP off.
  `cpu/mirror-pft-ancestry-repeat.soTtSE/verification.json`

- [x] Match nested ShaderPerf relative-call timing and loop fields. All
  26 original comparisons agree at depths two through four, including
  a loop reached only in a deeper callee. Exact saved/restored link
  registers witness the nested return path. Unknown targets and other
  register-save layouts still report an unresolved result.
  `gpu/native-shader-nested-links.ZinLnv/verification.json`

- [x] Report the running portable Target Manager relay's identity and
  the client identity separately. A native protocol greeting stays in
  a separate field. IDA confirms that the stock build tuples come from
  the automation DLL and local daemon. The portable report uses the
  component names and entry-point digests for this unversioned checkout.
  `network/tm-portable-interface-metadata.Y5Gkqy/verification.json`

- [x] Expose four-word versions for the portable Target Manager client and
  running relay. The two original getters and the server response codec
  verify major, minor, patch and build, including full-width word controls.
  Eight original null-output calls and one server failure leave output
  words intact. Version queries over localhost retain the relay's own
  build and the separate TCP greeting. The portable component starts at
  0.1.0.0.
  `network/tm-product-version.damVLO/verification.json`

- [x] Verify the portable core dump path from a simulated `sd0:` completion.
  Two original destination selector cases fall back from the configured
  host directory or host root to `sd0:`. The portable file client copies
  all 70,960 retained core bytes in two reads, preserves the saved process
  identity, and leaves no file if the target refuses the open. Native
  acceptance still requires readable mounted media. The guide's onboard
  Settings copy applies to PTEL-2000 TestKit hardware.
  `core/sd0-dump-readback.rUib2K/verification.json`

- [x] Link USDT constant-expression array bounds and nested callback
  declarators. The stock checks cover 28 folding outcomes, 26 compiler
  bounds and 14 canonical type cases. The native VitaSDK fixture
  registers ten ARM and Thumb sites on memoryhunter. All 30 probe
  events, 96 declared pointer values and 32 argument descriptors match.
  `cpu/dtrace-usdt-declarator-bounds.OGaByh/combined-witness-verification.json`
  `cpu/dtrace-native-bounds-and-options.kfcjyE/retrieved/verification.json`

- [x] Capture active DTrace version and preallocation records on the
  remote DevKit. The known initial version accepts a lowering. The
  legacy capture reports that same action as indeterminate. Both runs
  diagnose the next conflicting increase, accept 4 KiB of preallocation,
  and consume the following trace record and exit with zero native
  capture errors or drops. Diagnostics preserve the one host library
  fault in each result. Confirm power off.
  `cpu/dtrace-native-bounds-and-options.kfcjyE/retry/retrieved/verification.json`

- [x] Capture three native C++ Watch fixtures on memoryhunter. The
  main-only and two opposite peer registration orders retain the exact
  loaded fingerprints and all expected parked threads in the mini dumps.
  Each dump matches the launch PID, and all snapshots resume and clean
  up their fixture. The capture kit is off.
  `cpu/dtrace-native-bounds-and-options.kfcjyE/cpp/verification.json`

- [x] Load relocated peer symbols from the two genuine C++ mini dumps.
  The viewer now emits one valid GDB `add-symbol-file` command per
  relocated ELF. GDB 15.1 resolves four explicit peer signatures into
  the expected executable segments across the opposing load orders.
  `cpu/dtrace-native-bounds-and-options.kfcjyE/cpp/relocated-symbol-verification.json`

- [x] Recover saved C++ frames through the recorded wait wrappers. The
  viewer checks captured ARM unwind descriptors and stack bounds before
  supplying the exact frame transitions to GNU GDB. Seven anchor
  frames and all seven typed locals match across the three native dumps.
  The controls leave captured registers and memory intact. Bare
  multi-module overload queries still encounter uncaptured code.
  `core/saved-watch-overload-device-fixture.iQG7ee/capture-gnu-{m,ab,ba}.json`

- [x] Preserve non-default ARM trace periods during RZR authorship.
  Original DevKit PAMP replies establish the settings. The capture with
  timestamp period 16,383 preserves all 448 PFT segments and decodes
  15,773 timestamps. The 1,200-counter-period capture preserves all
  85 sampled addresses and 81,631 hits. Manifest, footer and explicit
  input routes preserve the recorded fields and reject a conflict.
  `cpu/pamp-period-archive.bZUmtW/verification.json`

- [x] Generate a Vita USDT header with the native Linux compiler. The
  retained header matches the reference after line-ending normalization.
  Four ARM and Thumb caller controls match their stock instructions and
  relocations. `NDTRACE` removes the probe references and argument evaluation.
  `cpu/dtrace-primary-and-vita-header.QAlHo5/vita-header-verification.json`

- [x] Recover saved Watch function addresses and types from symbol
  metadata. The three genuine C++ mini dumps verify 76 explicit-signature
  queries with absent instruction bytes, in application and kernel frames.
  The six bare multi-module lookups now report GDB's concrete selection.
  The detached original ordering controls use supplied symbol candidates
  and registration completions.
  `core/saved-watch-overload-device-fixture.iQG7ee/function-metadata-{m,ab,ba}.json`

- [x] Verify timing in relocated captured shader stages. A real vertex
  phase chain at GPU address `0x3c001000` now reports 12 cycles, matching
  the original. All eight unique captured stages agree. The published
  draw inspector matches 38 stage-local linked calls for both relative
  and captured absolute encodings against the original relative form.
  The timing model leaves targets in a different stage unresolved.
  `gpu/native-shader-captured-relocation.3cUnAb/{comparison,cli-verification}.json`

- [x] Analyze captured absolute calls with recorded scheduling flags.
  NOSCHED and SKIPINV preserve the local target and match 96 original
  equivalent relative-call timing controls. The captured CLI reports
  matching costs and loops for 152 draws. Another 152 draws retain
  their out-of-stage refusal. Four native ARM relocator comparisons
  preserve both flags and the matching relocated address.
  `gpu/captured-call-scheduling.6Xz7LE/{timing-after,capture-verification}.json`

- [x] Preserve observed active prefixes when a PFT invocation loses its
  continuation after an IRQ. Four original packet and scheduler controls
  measure 51, 624, 97 and 240 cycles. The fresh Mirror's Edge comparator
  remains incomplete. Its expected game resume is absent before the trace
  reaches the independently paired wrapper syscall. All prior fields in
  169,162 compared records agree.
  `cpu/mirror-normal-handoff.p4Ee2B/verification.json`

- [x] Compare native C++ candidate visibility on the three genuine
  dumps. The original DWARF parser and registry use the exact fixture
  symbol images in 37 detached lookup cases. All six signatures are
  visible across the three registered providers. The original selects
  the active provider first, then follows provider registration order.
  The detached tests supply registration order. The original Core View
  COM launch and symbol completion events still determine its default.
  `core/saved-watch-overload-device-fixture.iQG7ee/native-dwarf-final-verification.json`

- [x] Match ShaderPerf conditional derivative and memory warnings on
  crossing graphs, interior entries and linked blocks. All 44 original
  comparisons agree across standalone and captured modes. The saved SGX
  control also matches warning presence and instruction counts on 40
  draw reports. The memory test counts stored primary instructions.
  The derivative result stays unresolved when a reachable target is unknown.
  `gpu/native-shader-cfg-warnings.z7rKhB/{comparison,capture-cli}.json`

- [x] Verify wide integer USDT metadata and register delivery. The
  explicit raw-word link mode preserves native declaration metadata.
  Four ARM/Thumb sites on memoryhunter match 16 events, 64 defined raw
  observations and ten formal descriptors. A leading 64-bit formal
  occupies R0/R1 and the following scalar occupies R2. With one leading
  word the 64-bit halves occupy R2/R3 and the following stack argument
  is unavailable. Both layouts return zero for `arg4`. Confirm power off.
  `cpu/dtrace-usdt-register-abi.pt8P0p/abi-boundary-verification.json`
  `cpu/dtrace-wide-register-live.z5nRSz/verification.json`

- [x] Match dependent texture counts on resolved shader graphs. All
  30 original standalone and captured comparisons agree. Seven published
  draw reports match the authored crossing control. On an accepted
  absolute branch with a destination outside the recorded stage, the
  original counts the lexical SAMPLE as unconditional and the portable
  counts remain unknown. That comparison established the difference
  between the original static result and the address-aware result.
  `gpu/native-shader-texture-cfg.1VfNkc/{comparison,capture-cli}.json`

- [x] Report the native SDK's static texture counts alongside the
  address-aware shader analysis. The ordinary reports reproduce the
  original lexical result for out-of-stage BA and the original raw
  captured nondependent default. The standalone entry field uses an
  instruction index. The reference matches 78 retained GXP reports,
  eight captured stages and 35 draw reports, plus directed branch and
  label cases.
  `gpu/native-shader-stock-texture.eKU1L5/scope.json`

- [x] Match the original static loop and cycle outputs in the normal
  shader reports. The 222 comparisons cover BA and PHAS handling,
  relative end and out-of-stream labels, and programs with no terminal
  path. Native address-aware outputs match their previous values.
  Retained and CLI checks cover 78 GXP files, 26 nested-call controls,
  eight captured stages and 152 draw reports.
  `gpu/native-shader-stock-loops.wnXNc0/scope.json`

- [x] Match the original ShaderPerf warning fields and text on 96
  standalone, source and raw captured comparisons in both languages.
  The controls cover lexical absolute and phase flow, captured storage
  metadata, source alignment, and the originally synthesized raw vertex
  outputs. The original I32MAD records also verify the separate short
  predicate, high-half selector and END bit.
  `gpu/native-shader-stock-warnings.jOK44U/{comparison,i32mad}.json`

- [x] Relocate a captured stage-local absolute shader call in REP. The
  original exporter and prior portable compiler retain the old target
  word in the authored SGX control. The fixed compiler emits native
  kind 10. The portable C loader and original ARM relocation routine
  write an identical low-20-bit target at the shifted allocation base.
  Azahar's assembler independently reproduces both target words and the
  unchanged relative encoding. The 32-input retained corpus has 62
  identical loader-accepted outputs and two unchanged refusals across
  both frame modes.
  `gpu/replay-absolute-branch.RgqElb/{verification,azahar-crosscheck,corpus-verification}.json`

- [x] Relocate absolute USSE branches to another captured shader when
  both launches share a replay allocation and a USSE page. On a modified
  retained SGX, both patch routines agree on the rebased destination.
  Azahar's absolute-call encoder reproduces the original and rebased words.
  The stock exporter leaves the original target word in the REP. A
  branch into the adjacent program trailer is refused before output.
  Both frame modes still preserve the 62 accepted corpus outputs.
  `gpu/replay-cross-stage-branch.CGmlvM/{verification,azahar-crosscheck,corpus-verification}.json`

- [x] Link same-page USSE programs from separate captured memory records.
  A directed branch between two recorded PDS launches packs both code
  ranges into one 760-byte extent. The original ARM heap accepts the
  extent and the 16 KiB boundary. The portable loader and original patch
  routine agree on the branch address in base and alternate-slot images.
  Both launch offsets, the internal phase target and consecutive handles
  are verified. The retained corpus keeps 62 byte-identical outputs.
  `gpu/replay-linked-usse.uuXB9U/{verification,stock-heap-verification,corpus-verification}.json`

- [x] Preserve the live indirect uniform address when its capture extent
  is zero or exceeds its GPU mapping. Original firmware produced six
  binding records and matching page marks for the static, registered,
  removed, clipped and inclusive-end controls. On a retained SGX, the
  stock exporter and the portable loader agree on the 4,096 backed bytes
  for a 4,128-byte declaration. The project relocates the zero-extent
  record when the backing page is present and refuses missing data.
  `gpu/registered-extent-offline.IDvjAt/{firmware-verification,replay-verification}.json`

- [x] Read native salvage jobs that omit scene footers. The original ARM
  writer emitted four controlled files, including wrapped history and
  middle or final jobs with a memory-end marker and no scene footer. The
  original host parser and the portable inspector open those boundaries.
  The portable compiler preserves two scenes and 79 draws in a retained
  control with both footers omitted, producing its original REP bytes.
  The stock exporter places the same two jobs in a single scene. Live
  loss-path capture remains pending.
  `gpu/salvage-writer-offline.JbugsS/{writer-verification,verification}.json`

- [x] Preserve surviving jobs when the salvage writer omits a scene
  header. Original firmware generated seven controls with unmapped
  command streams, including separate color and render-target outputs.
  Both readers accept the six cases with an earlier scene and refuse the
  missing-first case. The inspector preserves the unattributed records
  without attaching them to a neighboring scene. Each compiler reproduces
  its own complete-capture REP for the retained 79-draw control.
  `gpu/salvage-unmapped-jobs.0KBCUb/verification.json`

- [x] Retarget stage-local absolute branches in draw-local vertex output.
  A retained SGX with an authored terminal branch now compiles in both
  standalone and slot-1 mode. The portable loader and the detached
  original ARM patch routine agree on the first inserted store. Neighboring
  draws keep the branch to the original terminal.
  The original x86 vertex builder copies the branch word verbatim and
  emits the other two relocations. Cross-stage branches in vertex clones
  still require a verified return path. GPU execution remains pending.
  `gpu/replay-vertex-absolute-branch.w6CTyx/{verification,stock-verification}.json`

- [x] Preserve a vertex shader's interior PDS entry when cloning it for
  output. An authored capture has a relative branch to code before the
  entry and a forward branch to the terminal. Its normal, standalone
  vertex and slot-1 images preserve the launch offset and both targets.
  First and last draws from the jobs of 31 retained captures produce 316
  byte-identical vertex images and the same three missing-metadata refusals.
  `gpu/replay-vertex-absolute-branch.w6CTyx/{interior-entry-verification,retained-vertex-verification}.json`

- [x] Verify I32MAD operand rendering with words from Azahar's encoder.
  The detached original disassembler matches all 155 supported cases,
  including signed immediates, both half-word selectors and saturation.
  The retained source corpus changes 28 I32MAD rows across 15 shaders.
  Each changed row matches the original decoder, including all 16 rows
  present in the original whole-program listings. The 158 captured
  stages still agree across SGX and GPU RZR.
  `gpu/azahar-shader-operands.tSUIsL/{verification,retained-i32mad}.json`

- [x] Decode I16MAD operands and count its repeated instruction cost.
  Azahar-emitted words match 273 original listing results, and the one
  newly resolved retained word matches both original listing paths.
  Sixteen original timing controls agree across repeats 1 through 8
  in both execution modes. Eight instruction-statistics controls agree.
  `gpu/azahar-i16mad-operands.aZBAwX/verification.json`

- [x] Expand proven `I16MAD` and `I32MAD` repeat operands. The detached
  original matches 1,924 operand rows across 312 controls, with repeat
  counts 1 through 8 and all 16 `SMLSI` operand-mode combinations. Four
  standalone CLI listings match without the optional disassembler.
  `gpu/azahar-repeated-mad.l1RnDG/verification.json`

- [x] Display immediate `SMBO` operands and preserve active MAD repeat
  state. Stock output matches 62 stored rows and 947 expanded MAD rows,
  with all 48 base bits exercised. Five native CLI controls match. The
  listing uses the register numbers printed by stock ShaderPerf.
  `gpu/azahar-smbo.2gwyzo/verification.json`

- [x] Decode direct `SMLSI` limit fields and carry repeat state across
  ordinary forward relative branches. Detached comparisons match 432
  stored `SMLSI` rows and 2,989 expanded MAD rows. The verified cases cover
  skipped updates, matching joins and explicit overwrite after a conflicting
  join. Ambiguous paths stay unresolved until a verified update.
  `gpu/azahar-smlsi-flow.f2mpPb/verification.json`

- [x] Decode verified secondary `I16MAD` and `I32MAD` operands. Stock
  `sa` naming and independent repeat state match 2,186 secondary rows
  across 509 directed controls. Nine public CLI fixtures pass. Indexed
  destinations and unsupported secondary state remain unresolved.
  `gpu/azahar-secondary-mad.h31wIB/verification.json`

- [x] Decode verified indexed MAD operands for both USSE programs.
  The original and portable listings agree on 998 rows across 275
  positive controls, including both index registers, four register banks,
  and all eight repeat counts. Ten public CLI fixtures pass.
  `gpu/azahar-indexed-mad.VjnV9P/verification.json`

- [x] Decode verified immediate addends and byte formats for MAD. All 345
  stock controls match, covering 1,586 operand rows. Immediate literals
  retain their original values under direct, signed and packed repeat
  settings. Eight public CLI fixtures pass.
  `gpu/azahar-immediate-mad.jr9cmz/verification.json`

- [x] Display the verified SGX543 special-constant MAD operands. The
  standalone original matches 3,908 rows across 940 controls, including
  the valid 64 numeric and 44 named table entries. Repeat steps change the
  table index. Undefined names and out-of-table indexes stay unresolved.
  `gpu/azahar-special-mad.WCjazJ/verification.json`

- [x] Render finite F16 and F32 special-table operands in single-issue
  USSE `VMOV`. Ordinary moves cover packed halves, sparse lane masks,
  swizzles and stock decimal rounding. All 1,758 rows across 879 stock
  controls and 15 rows from 11 retained GXPs match. Paired SGX and RZR
  listings gain 40 native operand rows across 158 stages.
  `gpu/azahar-vmov-constants.qC4hvw/verification.json`

- [x] Expand repeated finite constant-table `VMOV` rows. The destination
  and source offsets use the verified stage-local SMLSI settings and
  retain the lane mask and swizzle. Across 742 controlled GXP inputs,
  4,794 expanded rows match stock. Fourteen fixture pairs agree with
  and without the optional disassembler. Conditional forms, indexed
  destinations, and ambiguous repeat state remain open.
  `gpu/azahar-vmov-repeat.AN6kVI/verification.json`

- [x] Render verified finite F16/F32 constant-table `CMOV` and `CMOV8`.
  Mixed direct-register and table operands retain the comparison, mask,
  swizzle and repeat state. Across 643 controlled GXP inputs, 2,079
  original rows match, including 1,183 repeat rows. Sixteen public CLI
  fixture pairs agree. Retained shaders contain no newly supported
  conditional constant moves.
  `gpu/azahar-cmov-constants.d2mFQb/verification.json`

- [x] Decode indexed and immediate F16/F32 move operands. The SGX543
  index uses a stable index register and doubled bank displacement.
  Direct-bank immediates retain their six bits across repeat rows.
  All 3,739 stock rows across 566 controls match, including 3,475
  expanded rows. Two retained GXP words match three indexed source
  lines. Nineteen public fixture pairs agree.
  `gpu/azahar-indexed-vmov.efXqTx/verification.json`

- [x] Decode direct F16/F32 moves and extended destinations. The
  original listing matches 2,963 rows, including 1,383 repeated rows.
  Fifty retained GXPs match 155 newly resolved rows. All 157 VMOV
  words in the retained GXP corpus now render natively. The paired SGX
  and RZR reports agree with 119 more native operand rows.
  `gpu/azahar-direct-vmov.OQRVQl/verification.json`

- [x] Decode integer and FX10 move types in the native USSE listing.
  The four types preserve the verified masks, register and index
  scaling, literal table views and immediate fields. A controlled
  GXP corpus matches 2,137 original rows and 14 reserved encoding
  refusals. The retained report corpus passes as a regression.
  `gpu/azahar-integer-vmov.iAqxKn/verification.json`

- [x] List register-source-marked `SMBO` for the original SGX543
  ShaderPerf profile. Its feature flags select the four scalar base
  fields and retain the existing SMLSI stride and selector state.
  Controlled programs match 202 SMBO rows, 2,211 expanded rows and
  all 72 observed resolver calls. Conflicting state remains unresolved.
  `gpu/sgx543-marked-smbo.KJDdRp/verification.json`

- [x] Render signed quiet NaNs in SGX543 move-table operands. All 64
  records match the original table. The original formatter emits
  `1.#QNB` or `-1.#QNB` at its five-digit precision. The portable
  listing matches 747 rows and 1,452 NaN lanes from controlled GXPs.
  Required out-of-table reads and conflicting repeat state stay
  unresolved.
  `gpu/sgx543-vmov-nan.wdFU7l/verification.json`

- [x] Render verified F32 VMAD and VDP operands and repeats.
  VMAD3/4 numeric-table sources match 1,476 stock rows and 30 retained
  instructions. VDP3/4 table and direct sources match 2,810 stock rows
  and all 211 retained VDP instructions. The VDP destination register
  stays fixed across repeated rows and its displayed lane rotates.
  The retained VDP instructions use direct source banks.
  `gpu/azahar-vmad-f32.NdrzIr/verification.json`
  `gpu/azahar-vdp-f32.bBfde1/verification.json`

- [x] Resolve verified extended banks in the F32 vecMAD/DP listing.
  Indexed, table and index-register destinations and indexed, table
  and immediate sources match 3,112 controlled original rows. All 713
  retained family-3 instructions agree. The matched SGX and RZR gain
  80 native operands. Operations that depend on ambiguous repeat state
  keep their unresolved fields.
  `gpu/azahar-extended-vecmad-dp.qxupyB/verification.json`

- [x] Decode verified F32 V32NMAD operands. All eight operations
  preserve their direct, indexed and special-bank forms. Dot products
  use the full source width. The original formatter matches 612
  controlled rows, 638 retained words, and 77 rows from two archived
  shader streams. This family supplies no repeat count.
  `gpu/azahar-v32nmad.OvNYXF/verification.json`

- [x] Decode verified F16 V16NMAD operands. The original formatter
  shares masks, register banks and swizzles with V32NMAD. Its F16
  constant operand reads four packed halves in the same table record.
  The portable listing matches 748 controlled rows, seven retained
  GXP words and seven capture rows. Both capture formats agree and
  the prior F32 controls still pass.
  `gpu/azahar-v16nmad.mRSzpC/verification.json`

- [x] Decode verified F32 and F16 VMAD2 operands. Stock uses the
  effective destination mask for the three independent source
  swizzles. The native listing matches 886 controlled rows, 241 GXP
  words and 120 rows from the retained capture. F16 lane-pair expansion
  and internal masks match the repeat-independent stock decoder.
  `gpu/azahar-vmad2.In5Gq4/verification.json`

- [x] Decode the verified VCOMP widths, masks and operand banks.
  Reciprocal, reciprocal square root, logarithm and exponent format
  identically on 2,482 stock rows across all nine legal width pairs.
  The original formatter agrees on 255 instructions in 37 retained
  GXPs. All seven reserved widths produce matching refusals. The
  paired capture reports retain their previous results.
  `gpu/azahar-vcomp.Efzd8H/verification.json`

- [x] Match SGX543 validation for opcode families `0x16` and `0x17`.
  The fixed profile rejects form 1 of `0x16` and the reserved source
  selectors in the other verified forms. All 128 original decoder
  controls, 16 standalone and captured cases and 16 localized
  refusals agree. The 78 retained GXPs and 158 paired capture stages
  retain their acceptance.
  `gpu/sgx543-operand-diagnostics.hZrdov/verification.json`

- [x] Count verified integer MAD and ALU repeat fields in timing.
  I32MAD and both I32MAD2 result forms now contribute every encoded
  issue. The valid `0x16` and `0x17` forms count as ALU and use three
  and two repeat bits respectively. All 64 directed settings match
  stock statistics and both standalone and captured cycle estimates.
  `gpu/sgx543-operand-diagnostics.hZrdov/{timing-after,timing-formats-after}.json`

- [x] Render I32MAD2 with the original suffixes, operands and repeats.
  All 66 words from retained GXPs and 1,680 controlled rows match.
  The existing SOP2M correction and both archived capture views agree
  with their prior behavior.
  `gpu/azahar-i32mad2.aeJ3Gm/verification.json`

- [x] Render stock-exact SOP2M operands using native decoding.
  All 29 GXP words and 40 retained capture occurrences agree.
  Directed controls match 1,344 rows. The decoder propagates the
  per-phase format state set by `SETFC`, including the changed
  secondary register names in two GXPs. The helper correction and
  scoped ambiguous-bank fallbacks remain verified.
  `gpu/sgx543-sop2m-listing.wtV19Y/verification.json`

- [x] Match stock I32MAD addend validation. Selector 3 in
  high[7:6] returns the original invalid-USSE result. The fixed
  profile and nearby PHAS, MOE and special selectors agree across
  432 original decoder controls. Eight primary or secondary API
  cases and the four localized CLI refusals match.
  `gpu/sgx543-validator-audit.Mqx6qk/verification.json`

- [x] Model repeated SMP issues in ShaderPerf cost and statistics.
  The encoded instruction contributes one texture site. Its repeated
  issues contribute separately to memory statistics, cost and the
  memory-ratio warning. Sixteen timing and query controls and fifteen
  warning controls match stock in the tested modes.
  `gpu/sgx543-validator-audit.Mqx6qk/{smp-after,smp-warnings-after}.json`

- [x] Render verified SMP operands without the optional helper.
  Native rows match all 49 retained GXP words and all 38 uses in both
  the SGX and RZR. Directed LOD, precision, bank and repeat cases
  match 2,632 rows. The optional helper stays compatible.
  `gpu/sgx543-native-smp.lm5SXK/verification.json`

- [x] Render verified VTST and VTSTMSK aliases, lanes, masks and
  repeat offsets with native decoding. All 71 retained GXP uses and
  237 uses in each capture format match the original. Another
  3,106 stock output rows match directed controls. Extended
  destinations and unverified packed formats retain raw words.
  `gpu/sgx543-native-vtest.GkMv8Z/verification.json`

- [x] Render native VPCK operands for all 54 supported SGX543 format
  pairs. All 300 retained GXP words and 494 occurrences in each
  capture format match. Another 1,113 directed cases match 3,026
  stock rows. Unresolved operands and repeat state keep the raw word.
  The optional helper regression is byte-identical.
  `gpu/sgx543-native-vpck.3ALHuM/verification.json`

- [x] Count repeated LD, ST, RLP, I8MAD, I8MAD2 and family 0x18
  issues. LD and ST apply the count only when the repeat bit is set.
  All 320 directed cases match standalone statistics and both cycle
  estimates. Sixteen stock memory-warning controls match, and 78
  retained GXPs and eight captured stages retain their results.
  `gpu/sgx543-pack-load-timing.FulOWv/{memory-controls-after,extra-after,memory-warnings,retained-timing}.json`

- [x] Name the retained NOP encodings in native disassembly. Thirty-two
  original formatter controls and 31 emitted GXP lines use `nop`. The
  portable listing identifies all 54 stored GXP words and 401 words in
  each paired capture, including stored prologue words omitted by stock.
  `gpu/sgx543-pack-load-timing.FulOWv/{nop-controls,nop-retained-after}.json`

- [x] Render native LD and ST operands for the three address forms and
  four element widths. The listing distinguishes fetch counts from
  repeated issues and resolves the tested register banks and address
  updates. All 28 GXP loads and 237 loads in each capture format match.
  Directed load and store cases match 3,052 stock rows, and 44 refusal
  cases preserve the fallback. The optional helper regression agrees.
  `gpu/sgx543-native-load-store.yzFGRI/verification.json`

- [x] Render the seven VBW operations with native register, immediate
  and repeat operands. The original formatter matches all 136 retained
  words and 163 expanded rows across 34 GXPs, plus 4,196 directed rows.
  The helper regression stays identical. Unproved continuation and
  operand alias cases retain the raw word.
  `gpu/sgx543-native-vbw.a4qHvw/verification.json`

- [x] Render the verified KILL form and its short predicate. All three
  retained GXP instructions and sixteen directed predicate and
  operand controls agree with the original formatter.
  `gpu/sgx543-pack-load-timing.FulOWv/{discard-retained,discard-controls-after}.json`

- [x] Render VDUAL with the native decoder. All 98 retained words
  across 27 GXPs match, including 72 distinct isolated original
  comparisons. Directed scalar and vector controls match 6,704 rows
  and 792 refusals. The optional helper regression is identical.
  Remaining words without separate operand rows in the retained
  census are PHAS markers, which the report displays with phase fields.
  `gpu/sgx543-native-vdual.1nD3sI/{verification,native-census}.json`

- [x] Render RLP, I8MAD, and I8MAD2 with the native decoder.
  RLP matches 8,984 stock rows and uses the separate predicate register
  and its repeat offset. The two I8MAD families match 19,392 stock rows,
  including all 4,096 tested color and alpha selector and complement
  combinations. Nine normal CLI fixtures agree. Undefined registers
  and ambiguous repeat or format state retain the raw word.
  `gpu/sgx543-native-rlp.VYZZ5s/verification.json`
  `gpu/sgx543-native-i8mad.naW2Ac/verification.json`

- [x] Render native SOP2 and ordinary SOP3 operands. The original
  matches 10,512 SOP2 and 33,608 SOP3 rows, including paired color
  and alpha results, factor selectors, and extended register banks.
  Ordinary GXP CLI fixtures and both optional-helper regressions
  match. Undefined operands retain the raw word.
  `gpu/sgx543-native-sop.DJd0zi/verification.json`
  `gpu/sgx543-native-sop3.od69CE/verification.json`

- [x] Count each encoded SOP2 repeat as one ALU issue. SOP3 operands
  use the same short predicate and keep their single issue. Forty
  stock standalone and captured controls agree. For alternate SOP3
  result modes, standalone disassembly returns the original fatal
  message and analysis-only requests still succeed. All 256 original
  listing and analysis controls and eight public CLI controls agree.
  `gpu/sop2-issue-counts.ClonvW/{timing-after,sop3-format-verification}.json`

- [x] Render native LIMM and direct absolute branch operands. LIMM
  matches 1,896 stock rows and four public CLI fixtures. NOSCHED
  preserves the move count. The encoded predicate controls fallthrough
  after END. All 128
  standalone and capture timing controls agree. Direct BA matches
  128 stock operands and appears in 38 captured draw listings from
  the retained terminal-branch fixture.
  `gpu/sgx543-native-special-alu.sUxP4Y/verification.json`
  `gpu/limm-issue-counts.ByoHnp/{timing-after,absolute-branch-stock,absolute-branch-cli}.json`

- [x] Render absolute link-save branches, returns, and link-register
  transfers natively. Seven GXP CLI controls and the same four rows
  across 38 captured draws match the original. The directed listing
  proof matches 4,620 rows. Link-register transfers count as ALU
  issues in both timing modes, with all 160 stock controls matching.
  Predicated or noncanonical transfers retain their issue cost and
  stay outside linked-call reconstruction.
  `gpu/sgx543-native-call-operands.YzYYjh/verification.json`
  `gpu/pc-link-analysis.hHpfzN/timing-after.json`

- [x] Render relative calls with stock display ordinals in a
  verified single-stage listing. Hidden controls are omitted from
  numbering. Repeated issues advance the ordinal and co-issued
  rows share it. All 5,188 directed rows and 83 calls across 30 GXP
  fixtures match. A controlled SGX verifies 38 draw listings.
  Unqualified phases and targets preserve their raw encoding.
  `gpu/sgx543-native-special-operands.bekQwp/verification.json`

- [x] Decode and time PCOEFF, PTOFF, and DEPTHF. Native operands
  match 1,632 stock rows and 20 reserved-selector refusals. Each
  fragment-control instruction counts as one ALU issue. Depth feedback
  and the verified KILL variants retain their predicates and END
  behavior even when SKIPINV is set. All 256 standalone and captured
  timing controls and 32 KILL listing controls agree.
  `gpu/sgx543-native-pcoeff-depthf.RY2e4z/verification.json`
  `gpu/fragment-control-analysis.EA8ViM/{timing-after,kill-skipinv}.json`

- [x] Match the stock statistics and timing for special control
  instructions. IDF and WDF contribute neither ALU counts nor
  stock issue cost. SETM, LOCK/RELEASE, WOP and LDR/STR contribute
  their original ALU counts, including LDR/STR repeats. The stock
  timing omits these hidden control instructions. All 320 standalone
  and captured comparisons and 16 direct IR field checks agree.
  All 78 retained GXP programs and eight unique captured stages
  match the original model.
  `gpu/special-control-issues.yyMIQu/{timing-after,control-register-ir}.json`
  `gpu/special-control-issues.yyMIQu/retained-timing.json`

- [x] Match ordinary and extended MOE statistics, timing and errors.
  Ordinary MOE omits the stock issue cost. SMOA, SMR, SMBO, and IMO
  still increment the ALU count. Accepted extended forms count one
  issue. The standalone listing returns the original fatal message
  for those extended forms. Analysis-only requests still succeed,
  and native listings retain the raw word. All 108 timing and 168
  format comparisons agree, with eight public CLI checks.
  `gpu/moe-control-analysis.vjCYaL/{timing-after,moe-format-verification}.json`

- [x] Render extended VTSTMSK destination banks across all four ALU
  units. Indexed, direct index, secondary and defined special
  destinations use the stock lane and repeat spelling. All 13,248
  stock rows and 96 refusals agree. Five GXP cases and the controlled
  38-draw SGX case match. Undefined and unproved forms stay raw.
  `gpu/sgx543-native-mad-variants.FL0N53/verification.json`

- [x] Decode verified packed VTST and VTSTMSK operands. The stock
  six-bit register and four-bit index fields match in 12,854 rows.
  Full special fields and verified repeat offsets remain intact.
  Three pinned encoder GXP controls and 38 controlled SGX draws
  match the original. Undefined registers, out-of-table constants,
  and unproved repeat states remain raw.
  `gpu/sgx543-native-vtst-packed.EUtI43/verification.json`

- [x] Match the standalone ShaderPerf entry and fatal diagnostics.
  Nonempty stages require a block at index zero. A relative branch can
  supply it. The model accepts empty stages and accepted terminal entries
  with zero path cost. Standalone statistics include stored instructions
  outside the selected path. Both languages match across 112 original
  entry and validation cases and eight original allocator-failure
  controls. All 78 retained GXP cycle and statistics comparisons agree.
  `gpu/shader-profile-controls.L0NQAo/{entry-compatibility,fatal-stock}.json`

- [x] Match ShaderPerf's single-issue sampler and LOD name diagnostics.
  The standalone SGX543 listing rejects consumed named-register
  selectors without a profile name. Statistics and the unused LOD
  field in default mode remain valid. Comparison with the original
  public entry point matches 9,136 controls, including 746 listing
  failures. The suite also verifies 64 CLI results and 20 results
  from retained GXPs.
  `gpu/sgx543-sample-name-diagnostics.AuvE9U/verification.json`

- [x] Validate repeated sampler and LOD register names under MOE.
  The stock-compatible listing checks each issue when the decoded MOE
  state gives a unique register. Across 15,296 stock listing and
  statistics cases, 3,606 expected listing failures match. Another 25
  flow controls and 56 CLI cases cover the resolved and ambiguous paths.
  Four branch joins yield different original results depending on the
  worklist order and retain the portable ambiguity. The retained shader
  and capture survey has no repeated sample instruction.
  `gpu/sgx543-repeated-sample-diagnostics.gquFdh/verification.json`

- [x] Match ShaderPerf's SDB source labels in legacy disassembly.
  The original XML reader and formatter agree on 24 directed cases.
  The first native CDATA preserves CRLF, UTF-8 single-character source
  survives the byte-width test, and a known file retains its line label
  when the text is absent. Five retained GXP/SDB pairs match all 74
  stock comments on 72 stored instructions. The legacy listing keeps one
  label per visible stored word and retains all raw instruction rows.
  `gpu/shader-source-spans.BbOFID/verification.json`

- [x] Apply stock source label visibility before capture translation.
  Legacy and standalone listings follow the original omission rules
  for the verified PHAS, WDF and EMIT controls. The five saved GXP
  listings keep all 82 raw rows and 72 visible source labels, omitting
  ten labels the original does not display. Structured SDB data
  remains available. Compiled listings check the source words before
  shifting their annotations into a uniquely mapped captured range.
  Twenty original crop windows match 274 labels. The embedded RZR
  fixture also matches all six original source placements across its
  retained vertex and fragment stages.
  `gpu/sgx543-sdb-range-audit.sOJS2T/verification.json`
  `offline-parity-source-and-enum-tags.80ZZ5b/source-label-cli/verification.json`

- [x] Recover source annotations for uniquely matching captured
  instruction ranges. The original windowed formatter and retained
  GXP/SDB bytes verify all 274 labels across 20 views. This restores
  202 omitted labels. Duplicate aligned spans and partial words stay
  unannotated. Five retained RZR CLI source-selection regressions agree.
  `gpu/shader-exact-captured-spans.H69iV7/{verification,retained-cli}.json`

- [x] Use embedded GPU RZR Cg sources in compiled draw disassembly.
  The original indexed dispatcher confirms the stage, program and
  ordinal on five controlled attachments. The 74-scene retained frame
  has 368 compiled bindings. Two fragment resources share identical
  GUIDs and receive distinct indexed source labels on 54 and eight
  draw occurrences. The original legacy GUID rule labels 144
  occurrences, and matching external sources override their own
  programs. Path-only, duplicate, alternate and mismatched records
  stay outside automatic selection. The composed two-frame capture
  verifies first-frame scope.
  `gpu/embedded-cg-analysis.6t6Qc3/{verification,multi-frame-verification,stock-indexed-slots}.json`

- [x] Select embedded RZR Cg alternatives by compiled program and
  association ordinal. The original getter agrees on thirteen ordinal
  controls. Three simultaneous choices affect exactly 206 draw stages
  on a retained frame, including two fragment programs with identical
  GUIDs and one vertex program. Matching local SDBs still apply to the
  other programs. All twelve missing, orphaned, path-only, duplicate
  and mismatched input controls refuse before writing output.
  `gpu/cg-ordinal-selection.t3nWCm/verification.json`

- [x] Match additional localized shader diagnostics and legacy option order.
  Original controls check eight reserved SMP, VTST and VTSTMSK fields,
  24 accepted neighboring words and one secondary-stage control. The CLI
  matches all 18 localized rejections and all seven legacy argument cases.
  The portable extended syntax still supports multiple inputs.
  `gpu/native-shader-operand-diagnostics.ZgJcXy/{scope,comparison}.json`

- [x] Validate `VTST` and `VTSTMSK` ALU selectors in standalone shaders.
  All 256 original SGX543 controls match across both families, both
  precision encodings, four ALU units and all 16 selectors per unit.
  The accepted 160 cases still compile and the 96 rejected selectors
  now produce the localized invalid-code diagnostic.
  `gpu/native-shader-vtest-alu-diagnostics.yksKPd/{scope,native-locales}.json`

- [x] Apply the original SGX543 validation rules to raw captured shader
  streams. All 295 original controls match, including 108 rejections.
  Both CLI locales preserve the accepted neighbor and report the reserved
  instruction unavailable across 160 copied-SGX draw reports. Four
  legacy no-input argument controls match the original warning order.
  `gpu/native-shader-captured-vtest-diagnostics.Qe2Xg1/{comparison,capture-cli}.json`

- [x] Match the ShaderPerf legacy language command. Both locales agree
  with all 124 original argument controls for selection, precedence,
  exit results and diagnostics. All 20 SDB and cache controls match.
  The CLI reports project help and version. Extended syntax retains batch
  input. The detailed language row is now verified offline.
  `gpu/native-shader-legacy-language.FtQbgR/{comparison,debug-paths}.json`

- [x] Verify ordinary operand rejection across six more SGX543 decoder
  families. VCOMP, VMOV, VPCK, VBW, SOP2 and SOP2M match the original
  across 156 controls, including 115 accepted neighbors and 41 refusals.
  Fourteen public English and Japanese diagnostic controls also match.
  `gpu/native-shader-vector-diagnostics.IQGECb/{comparison,scope}.json`

- [x] Match the tested VDUAL and special-form opcode diagnostics. The
  original decoder matches 2,074 operands in the completed comparison.
  All 40 public model controls and 32 localized CLI refusals match.
  Further diagnostic review remains open.
  `gpu/native-shader-vdual-diagnostics.yqm61B/comparison.json`

- [x] Preserve signed wrapped active DTrace polling rates. The stock
  setter verifies 68 controls, including 14 accepted negative values.
  Original deadline arithmetic matches 126 additional controls. The
  runner spaces snapshot sweeps at least 100 ms apart during the negative
  interval and preserves the restored positive phase.
  `cpu/dtrace-signed-rate-runtime.EhEwJt/verification.json`

- [x] Record DTrace's accepted language version in native compiler
  host options and apply it during replay. The original setter matches
  144 wrapped decimal controls. Linked CLI and pragma compilation preserve
  the final effective value, including a shared multi-source handle.
  Six original CTF controls still depend on the host file-open result.
  `cpu/dtrace-version-provenance.m1envC/verification.json`

- [x] Preserve a future positive polling deadline after signed-rate
  restoration. Ten original scheduler boundary controls match. The
  simulated capture polls at 149,999,384 ns with a restored 150 ms
  period. An already-due deadline retains bounded backlog coalescing.
  `cpu/dtrace-rate-restoration.7CuNZ4/verification.json`

- [x] Replay valid active DTrace preallocation operands above 512 KiB.
  Use the original x86 size clamp and halving sequence, starting at
  the first request within the local allocation limit. Sixty-eight
  original successful setter controls and nine malformed or overflow
  cases agree. Both native action encodings pass 160 replays.
  Empty and unit-only operands remain dependent on CRT input.
  `cpu/dtrace-bounded-pregrow.uAAVYq/verification.json`

- [x] Identify the information required to replay active CTF report
  setters. Twenty original controls verify file-opening results and
  native errno propagation. The direct API rejects a NULL operand
  before opening, but saved SETOPT records carry a non-NULL filename.
  Omitted fields become filename `1`. Replay tests make no filesystem
  calls and preserve subsequent trace records. An exact saved result
  requires the original host callback or fault record.
  `cpu/dtrace-active-ctf-outcomes.YF4Gm5/verification.json`

- [x] Bound legacy version replay with an incomplete operand.
  The original SDK matches 432 valid transitions and 144 legacy range
  cases. Its option DOF is identical across all twelve language
  levels in both data models. An unterminated saved operand retains
  the upper bound and uses only completed fields for a lower bound.
  Both retained native captures preserve the exact option and fault
  results. An ambiguous starting version still needs independent evidence.
  `cpu/dtrace-legacy-version-provenance.vd0SLl/verification.json`

- [x] Verify the legacy `preallocate` CRT operand boundary. Seventy-two
  original parser controls and fourteen record replays match. Replay
  rejects empty text with a proved preceding unit and avoids allocating
  from unterminated prefixes. Complete numeric operands clear previous
  CRT error state. Captures without the original no-digit conversion
  result can still have ambiguous operands.
  `cpu/dtrace-preallocate-operands.FJ8hAq/verification.json`

- [x] Match original DTrace polling when one restored positive
  deadline is due. Fourteen deadline cases and four latest-setter
  controls preserve stock phase and work order. The portable runner
  performs one sweep and reaches its next future deadline. Nonpositive
  rates and multiple already-due phases retain bounded polling.
  `cpu/dtrace-isolated-rate-recovery.0N6ANS/verification.json`

- [x] Verify the limits of original DTrace CTF host evidence.
  Success callbacks for the file-open options are silent in the CLI.
  Repeated setters in one enabled probe produce the same failure text
  when their true failing action differs. A usable replay witness must
  identify the capture, CPU, event and exact setter result.
  `cpu/dtrace-ctf-host-evidence.MbzhIW/verification.json`

- [x] Match the original signed plain-char DTrace intrinsic. The native
  compiler emits the same signed cast as explicit `signed char` in both
  supported data models. The retained C and D type reports match the
  corrected bytes, and sixteen DIF evaluations confirm the resulting
  behavior. The initialization change is scoped to the built-in type.
  `cpu/dtrace-plain-char.O3neH9/verification.json`

- [x] Fold compound enum and compiler-validated integer inline constants
  in DTrace provider declarations. Named aggregate sizes and direct member
  offsets match ten original CTF layout controls and five member offsets.
  Twenty ARM and Thumb registrations match generated type names, patch
  words and relocations. The registration tests use a native Linux compiler.
  `cpu/dtrace-usdt-compiler-layout.L7EAq8/{stock-layout-verification,registration-verification}.json`

- [x] Match the verified DTrace CTF bit-field and anonymous aggregate
  layouts. Original checks cover 64 encoded integer widths and nine
  aggregate layouts. Thirty-two ARM and Thumb registrations verify
  declarations from twelve native compiler sources, including nested
  anonymous definitions with named members.
  `cpu/dtrace-usdt-bitfield-layout.BSMRAw/verification.json`

- [x] Preserve DTrace aggregate-pointer names in declaration order. Seven
  original resolver sequences and a reordered typed probe match. A pointer
  created through a typedef first keeps its registered spelling. Later
  aliases can reuse existing underlying pointers. The current linker
  verifies 68 ARM and Thumb registrations and both translated probe modes.
  `cpu/dtrace-usdt-aggregate-pointer-interning.k3tgna/verification.json`

- [x] Link integer bit-field translator result values. Seven original
  DIF member compilations agree on result headers, instructions and
  constants. The native consumer confirms signed and unsigned conversion
  at the encoded storage-byte width. Eight ARM and Thumb registration
  builds verify local, compiler and saved-DOF paths.
  `cpu/dtrace-usdt-bitfield-translators.wuy0bQ/verification.json`

- [x] Link named unions and typedef-named struct and union translators.
  The linker preserves the export name and source-order pointer
  interning for value and direct pointer views. Seventeen stock lookups
  and ten original member DIFOs match. Forty-four ARM and Thumb
  registration ELFs cover 48 call sites. Compiler and saved translator
  DOF agree for the arithmetic-union fixture in both instruction modes.
  `cpu/dtrace-usdt-aggregate-translators.Z7zni6/verification.json`

- [x] Link verified four-byte pointer translator members from native
  compiler output or saved DOF. Ten original member programs match,
  including object and function pointers, pointer typedefs, and null
  results. Compiler-generated and saved DOF produce eight identical
  registration pairs across ARM and Thumb.
  `cpu/dtrace-usdt-pointer-results.bxa9dK/verification.json`

- [x] Bind verified 32-bit pointer inputs to USDT translators.
  Original CTF lookup and declaration order match across 26 stock
  controls. Eight original member programs match the native compiler
  and 42 ARM and Thumb registrations pass. Eight compiler and saved
  DOF registration pairs are identical. Static and dynamic consumers
  preserve the same one-word native slot for null and nonnull values.
  `cpu/dtrace-usdt-pointer-inputs.urr35N/verification.json`

- [x] Accept verified pointer-typed scalar locals in translator DIF.
  Six original member programs match the native compiler through the
  instruction, constant, string, variable and result-type tables.
  Six ARM and Thumb compiler and saved-DOF output pairs are identical.
  Wrong-scope locals and missing initialization still refuse. Intermittent
  library cleanup failures are rejected without using their temporary DOF.
  `cpu/dtrace-usdt-pointer-locals.Wzj2nQ/verification.json`

- [x] Accept nonzero high-bit unsigned division and remainder divisors in
  translator DIF. Three original member programs match the native
  compiler and both DOF input paths. Patched ARM and Thumb objects agree
  byte for byte across the two paths. All 24 evaluations match. Zero and
  unknown unsigned divisors still refuse.
  `cpu/dtrace-usdt-unsigned-high-divisors.vrmCOf/verification.json`

- [x] Accept signed division and remainder by minus one when the DIF
  proves a nonnegative dividend. The native compiler and saved DOF
  retain the original three masked-counter members in both ARM and
  Thumb registrations. All 24 arithmetic checks match. Unproved
  dividends and zero divisors still refuse.
  `cpu/dtrace-usdt-masked-signed-divisors.ofYeLk/verification.json`

- [x] Prove OR-derived divisors and propagate division result bounds in
  scalar translator DIF. The verifier preserves sign facts through
  zero-bit shifts used for full-width casts. Seven native compiler
  members and 56 arithmetic cases match the expected results.
  The original serializer and portable compiler, saved-DOF, and
  ARM/Thumb registration paths agree on the DIF and constant tables.
  `cpu/dtrace-usdt-or-divisors.WQvc1n/verification.json`
  `cpu/dtrace-usdt-div-result-sign.bB5KB6/verification.json`

- [x] Accept verified logical right shift results as bounded scalar
  translator divisors. The linker proves shift counts between one and
  63 and still requires a nonzero result. The original serializer and
  both ARM/Thumb registration paths preserve all four native compiler
  members. All 532 arithmetic comparisons agree.
  `cpu/dtrace-usdt-logical-shift.kXBO74/verification.json`

- [x] Prove nonzero sums and products from bounded translator DIF
  operands and initialized locals. Four normal native compiler
  members agree through SDK serialization, saved and fresh DOF, and
  ARM/Thumb registration. The 665 arithmetic checks include an
  archived stock local plus two. An isolated native compilation of
  that archived source emitted matching DOF before a compiler crash.
  Its registration was verified with the saved DOF.
  `cpu/dtrace-usdt-bounded-arithmetic.7kj5PT/verification.json`

- [x] Prove signed-subtraction divisors across initialized locals
  and forward joins. Both archived stock subtraction cases now
  register with matching DIF, local tables, and patched ARM code.
  Four fresh native members match SDK serialization and ARM/Thumb
  registration. All 931 arithmetic checks agree. Unknown ranges,
  possible zero, and signed overflow still refuse.
  `cpu/dtrace-usdt-subtraction-divisors.r1M2YV/verification.json`

- [x] Propagate signed and six-bit bounds through translator XOR
  when both input operands prove them. Four ordinary native compiler
  cases match SDK serialization and ARM/Thumb registration. All 532
  scalar checks agree. A separate proof is required to exclude zero.
  `cpu/dtrace-usdt-xor-divisors.rYz8QD/verification.json`

- [x] Preserve proved ranges through compiler-generated byte and
  halfword casts. Four native translator members match the stock
  serializer and fresh and saved ARM/Thumb registration. All 572
  scalar checks agree. Unknown inputs, invalid shift counts, and
  possibly unsafe divisors still refuse.
  `cpu/dtrace-usdt-narrow-cast-divisors.X7tHui/verification.json`

- [x] Prove wider signed sums and products in native translator DIF.
  Four compiled members agree through SDK serialization and fresh
  and saved ARM/Thumb registration. All 576 arithmetic checks pass.
  Ranges that include zero, signed overflow, or an unproved signed
  minus-one case still refuse.
  `cpu/dtrace-usdt-wide-arithmetic-divisors.Tx7FjT/verification.json`

- [x] Preprocess provider declarations in the native DTrace linker.
  Ordered `-D`, `-U`, `-I` and `-X` options reach the compiler-backed
  preprocessor. The parser and linker share its expanded source. All
  four ARM and Thumb registrations match their expanded declarations,
  and the macro-driven translator emits identical artifacts in each mode.
  `cpu/dtrace-usdt-preprocessing.WzEiym/verification.json`

- [x] Verify DTrace primary-mode ownership rules offline. All 48 stock
  assembler controls distinguish a fixed primary-kernel address, retained
  loadable-kernel relocation, and retained user relocation. Two original
  module-import controls mark the modules as kernel members and supply no
  primary ownership bit. Oracle libdtrace's three-mode backend still
  rejects primary mode before emitting output.
  `cpu/dtrace-primary-classification.ny2JFE/verification.json`

- [x] Include Fiber and ULT counters in the collapsed chart for verified
  logical selections. Nineteen original accumulator comparisons include
  six direct owner selections, ten nested ULT selections and three
  mixed logical/physical selections. Eight refusal controls also pass.
  `cpu/occam-logical-collapsed-counters.rJhNMh/verification.json`

- [x] Match the original invocation emitter's one-tick tie boundary.
  The SDK omits five genuine Mirror's Edge spans when its adjusted entry
  equals the return. The stock-tie CLI keeps 52 points and 249 inclusive
  ticks. All 52 surviving point records agree before and after, and the
  measured path retains all 57 spans.
  `cpu/occam-native-function-vectors.t2i1HK/verification.json`

- [x] Plot exact Fiber and ULT leaf invocations inside a verified
  activation. Original SDK callbacks agree on one Fiber and three ULT
  vectors across 48 range and metric comparisons and 12 collapsed time
  comparisons. The measured mode preserves a 186-tick call before the SDK
  common start. The stock clock omits it and leaves all 16 bounded
  cross-carrier yield/resume invocations without exact points.
  `cpu/occam-logical-function-vectors.sTUXRX/verification.json`

- [x] Plot a resumed Fiber invocation across three scheduler runs with
  one continuous logical activation. The original chart callbacks and
  two native PAMP brackets match the exact elapsed and on-schedule
  intervals. The incomplete child endpoints leave self time unavailable.
  Verification covers 28 plots, 14 collapsed time reports and three
  refusal cases. A separate native timing survey finds no interval fitting
  222 MHz among 11,791 complete slices from 167 retained captures.
  `cpu/occam-clock-222-scout.9xZrBP/{verification,raw-rate-scout,logical-crossings}.json`

- [x] Recover the two child timing intervals for the resumed Fiber.
  Original PA brackets and scheduler ownership give four more exact
  invocations. The full measured and stock parent plots each yield 102
  self ticks. Their 22-tick gap differs by 285 ticks, and both projections
  match the corresponding clipped charts. Both saved histories reproduce
  byte for byte and all 3,189 non-PA rows agree.
  `cpu/occam-fiber-exclusive.YblnSy/verification.json`

- [x] Recover active self time from an IRQ-to-syscall handoff. The original
  PAMP lane accounts for 50 active nested cycles and 57 wrapper self
  cycles. The enclosing return retains its 107 inclusive cycles. All
  18,054 other history rows and the independent SDK time projection
  agree. Four checks keep self timing unknown without the raw boundaries.
  `cpu/pft-raw-resume-inventory.bpgwWO/verification.json`

- [x] Recover exact measured elapsed endpoints across native ULT carrier
  changes. Original PAMP yields 125 new exact intervals, including 15
  cross-carrier invocations. All five named `sceUltUlthreadYield` cases
  appear in Perfetto. The other 11 migrated yields remain bounded, and
  all 8,593 ULT rows retain their non-elapsed fields. Stock charts across
  carriers remain open.
  `cpu/pft-ult-original-resume.qG8eHP/verification.json`

- [x] Chart verified ULT carrier changes in measured mode. Fifteen
  invocations retain both running spans and exact elapsed time. Ten have
  complete self-time evidence. The five named yields total 5,717 running,
  399 self and 89,701 elapsed PA ticks. All 450 comparisons match original
  clipping and subtraction with those spans. Stock routing retains
  physical PID/TID bars, whose full event vectors remain needed.
  `cpu/occam-ult-carrier-chart.qd2m2D/verification.json`

- [x] Find verified logical invocations in Occam. Measured lookup covers
  exact same-carrier calls, the resumed Fiber and all 15 migrated ULT
  calls, including windows wholly inside parked time. The original
  cursor matches 128 stock physical-thread controls. All 234 measured
  comparisons and the prior 1,242 physical rows agree.
  `cpu/occam-logical-function-find.Pzqd4w/verification.json`

- [x] Apply physical thread filters to verified migrated ULT spans in
  Perfetto. Forty selections match 148 native carrier fragments. The
  resumed carrier can surface work that began on a different thread.
  The logical unfiltered timeline is byte-identical, and three missing
  or inconsistent evidence cases report unavailable carrier spans.
  `cpu/occam-ult-timeline-ownership.sbZeII/verification.json`

- [x] Show native ULT wait-to-resume in Perfetto from RZR or SQLite.
  The paired raw PAMP capture splits the interval at the verified wake
  into 8,369,571 blocked PA ticks and 14,265 wake-to-resume ticks.
  The original incident decoder and scheduler agree with the three
  boundary owners. Fifty selections match and two raw input refusals
  preserve the verified unsplit interval.
  `cpu/occam-ult-wait-timeline.wX3UEt/verification.json`

- [x] Reproduce the stock physical-thread yield bars for a migrating ULT.
  The original archive-only decoder emits 160 timed events across 20
  saved slices. Its chart produces seven bars per carrier. The portable
  stock view matches 168 plot and collapsed-chart comparisons and 14
  find comparisons, including a one-tick entry shift and the omitted
  final open yield. The measured logical yields retain 5,717 running
  ticks in aggregate. Missing resume or overflow evidence refuses the
  affected pair.
  `cpu/occam-stock-carrier-vector.VnMcnF/verification.json`

- [x] Reproduce the original physical `sceUltSemaphoreAcquire` bar.
  The thread spans three complete slices on cores 2, 0 and 2. The
  original cursor ignores the middle syscall event and emits a bar at
  645,978–9,035,748 PA ticks. The portable view matches 60 plot and
  collapse controls and 10 Find windows. Measured endpoints stay
  unresolved. Resume, overflow and mapped middle-entry controls refuse.
  `cpu/occam-stock-carrier-general.b2yoZY/verification.json`

- [x] Reproduce the stock Fiber receiver's local return closure. Two
  retained archives verify exact physical bars from the saved Thumb
  imports, Fiber departure, physical caller LR and raw return. The
  original and portable views match 96 plot or collapse and 16 Find
  comparisons. Six measured outputs retain identical bytes.
  `cpu/occam-stock-carrier-general.b2yoZY/verification-fiber.json`

- [x] Reproduce the first Fiber carrier's native stack flush. The
  original cursor closes two active intervals when the recorded return
  differs from the saved top link. The parent bar has 4,085 inclusive
  and 3,372 exclusive ticks. Fifty-four plot or collapse comparisons,
  nine Find comparisons and five refusal controls pass. Final cursor
  drains have a separate open gate.
  `cpu/occam-stock-carrier-general.b2yoZY/verification-fiber-kind8.json`

- [x] Recover both saved stock Fiber chart endings. The one-way fixture
  ends at the last admitted StopCapture entry. The round-trip fixture
  ends at the last admitted CpuSync entry because its scheduler bar
  ends before the raw return. The two cases match 114 chart comparisons
  and 19 Find comparisons. Nine controls refuse incomplete or mismatched
  evidence. The measured timings preserve their original bounds.
  `cpu/occam-stock-carrier-general.b2yoZY/verification-fiber-drain.json`

- [x] Bound the saved mixed-rate IRQ-to-syscall veneer elapsed time.
  The original PA timestamp reader and recorded scheduler/syscall
  edges bound the return to 10,323,319,528–10,323,319,727. The measured
  elapsed interval is 10,401,661–10,401,860 ticks. An exact tick still
  requires the earlier owned hardware stamp. The 18,054 other records
  and four archive or stock controls match their previous bytes.
  `cpu/pft-raw-veneer-elapsed.LdOOaR/verification.json`

- [x] Recover three Mirror's Edge calls across interrupted PTM slices
  using their paired original PAMP. Both comparator calls and the
  saved-LR tail return keep their original caller and native return.
  Six full and masked comparisons and nine raw refusal controls agree.
  Omitting the later slice leaves the original comparator open and its
  zero-width chart drain is dropped. Whole-call timing remains unknown.
  `cpu/pft-mirror-stock-gap.QJ3zyx/verification.json`

- [x] Recover the recorded Mirror's Edge caller chains from standalone
  RZR. The complete core-2 replay matches all four companion-backed
  returns, including the periodic kernel alias inside the user address
  range. Eight original full and masked checks and five refusal
  controls agree. The original omission control leaves the caller
  open when the resume slice is unavailable. Whole-invocation time
  still depends on the captured clocks.
  `cpu/pft-mirror-rzr-reentry.pJWJO8/verification.json`

- [x] Bound the elapsed PA time of four recovered Mirror's Edge calls.
  Their recorded entry and return clocks supply measured ranges with
  either standalone RZR or paired PAMP. The original reader confirms
  eight hardware endpoint brackets. The clipped-return and timing-loss
  controls preserve only their known fields. Across nine histories
  the other 943,152 records remain byte-identical.
  `cpu/pft-mirror-reentry-elapsed.oJJ56i/verification.json`

- [x] Resolve the four Mirror's Edge elapsed ranges to exact PA ticks.
  Same-thread 444 MHz stamps narrow five of eight endpoint brackets.
  Standalone RZR, its masked variants, and paired PAMP agree across
  nine histories. Occam exports the exact comparator span. Native
  loss and clipped-return controls preserve the previous bounds or
  incomplete record. Whole-call active and self time remain unknown.
  `cpu/pft-mirror-clock-phase.xUVPVK/verification.json`

- [x] Show the recovered Mirror's Edge comparator in Occam Find and
  Duration. Full and masked maps agree with the original across 104
  Find and Duration controls, 34 stock-inclusive and 34
  stock-exclusive controls, and seven public CLI comparisons.
  A gap-only window can match Find. Duration requires a scheduled overlap.
  The verified child sequence gives 27,507 stock-exclusive PA ticks.
  Omitting one child withholds that result. Measured active and self
  time remain unknown.
  `cpu/occam-mirror-final-integration.sGhmhx/verification.json`

- [x] Match clipped stock counters on the recovered Mirror's Edge
  comparator. The original agrees in 226 full and masked window
  comparisons and nine public CLI checks. The full window counts one
  call, four syscalls, and one IRQ. A selected return can establish the
  call in a clip that starts after its opening. The verified opaque
  handler interval restores 28 previously ambiguous selections around
  the fourth syscall. Missing handler witnesses restore the refusal.
  Missing descendants and unwitnessed leading windows also refuse.
  `cpu/occam-mirror-opaque-cutoff.ypn2sh/verification.json`

- [x] Count a final same-slice syscall in a return-started stock
  function chart whose selection ends inside the handler. Ten saved
  invocations match 240 original comparisons, including 120 open
  syscall cuts and 13 public CLI checks. The decoder requires the
  scheduler owner, recorded trap, raw resume, and enclosing return.
  Pending IRQs and scheduler-crossing waits remain open.
  `cpu/occam-return-started-pending.PycUIo/verification.json`

- [x] Count a pending blocking syscall through its same-core scheduler
  handoff and the resumed kernel prefix. The retained owner, raw
  return, and later function return must verify even when they fall
  beyond the selected range. All 550 cutoffs across 20 archived waits
  agree, including 500 pending cutoffs and 31 public CLI checks.
  Pending IRQs and cross-core migrations have separate gates.
  `cpu/occam-return-started-pending-handoff.I03Bmh/verification.json`

- [x] Count pending IRQs in verified stock function chart windows.
  The original matches 72 comparisons across two saved captures,
  including 56 selections ending before the user-code resume.
  Same-slice handlers and same-core scheduler gaps require their
  recorded continuations. Missing owner, changed resume, and trace
  loss withhold the result. Earlier unwitnessed cutoffs remain open.
  `cpu/occam-return-started-pending-irq.s1tzR3/verification.json`

- [x] Recover selections ending before the first verified IRQ. The
  original decoder and chart callbacks agree across 32 windows in
  two saved ARM captures, including 28 before the trap. The trace
  must prove the prior return, sibling call, in-slice branch targets,
  and terminal waypoint. Both one-tick-before-trap selections count
  two calls and zero IRQs. The IRQ counts at its trap tick.
  `cpu/occam-return-started-before-irq.1dbhCl/verification.json`

- [x] Count blocking syscalls through a verified cross-core migration.
  Three retained waits migrate in both directions between cores
  zero and one. The original matches 66 windows, including 54
  pending cutoffs, and 12 public CLI checks agree. The capture must
  prove both physical owners and the exact raw resume and return.
  Other intermediate runs remain open.
  `cpu/occam-return-started-migrating-wait.ll9C4Y/verification.json`

- [x] Verify selected cross-core waits with a later caller IRQ or
  an intermediate kernel-only run. The retained windows before the
  later IRQ preserve the syscall count. In the other case, the
  original leaves the syscall timer open through the nested IRQ.
  All 58 original windows and 15 public CLI checks agree. The raw
  RZR slice sequence detects an omitted exported scheduler bar.
  `cpu/occam-return-started-mixed-migration.8TI74e/verification.json`

- [x] Count a later caller IRQ within a selected cross-core wait.
  All 22 saved window comparisons and 11 public CLI checks match
  original Occam. The caller gains one interrupt at the trap tick.
  The returned DelayThread child keeps one syscall and zero interrupts.
  Both recorded continuations and the mapped Thumb body verify the
  interval through the tick before the caller returns. Ten altered
  inputs retain their refusals.
  `cpu/occam-return-started-late-irq.4JujVH/verification.json`

- [x] Count the enclosing function at its verified return tick. Three
  retained archives provide seven calls with a completed child and a
  mapped caller tail. The original Occam counters and the portable
  report agree in 28 cutoff controls, including ranges ending exactly
  at the enclosing return. Sixteen public CLI views and twelve altered
  inputs verify the count and refusal boundaries.
  `cpu/occam-retained-window-inventory.6mJQ81/terminal-verification.json`

- [x] Extend selected charts past the enclosing function return.
  A same-run PTM check verifies the caller instructions after the
  return and requires no later control event inside the selected range.
  Seven invocations in three retained archives match original Occam
  for 70 cutoffs, including 56 past the return. Twenty-two public CLI
  checks cover call, syscall and interrupt counts. Twenty-six refusal
  checks include cutoffs reaching a subsequent call, return or interrupt.
  `cpu/occam-post-outer-cutoff.qRqtHJ/verification.json`

- [x] Audit retained cross-core IRQ re-entry evidence. A survey of 134
  distinct CPU archives finds three exact resumed-PC witnesses across
  315 complete adjacent migration pairs. One is before the stock
  timed range. Another has no complete named call or exact elapsed
  endpoint. The third already produces five portable address-only
  timed returns. The corresponding system module lacks matching symbols.
  `cpu/occam-retained-window-inventory.6mJQ81/cross-core-audit.json`

- [x] Apply CPU thread filters consistently to ULT plots and timelines.
  The same per-process visibility rule uses the departing or waiting
  carrier for both outputs. Hide the waiting carrier and its transition
  is removed. Hide the wake source and the selected wait keeps its
  verified phases. The public RZR and SQLite paths match across 360
  checks, with 356 admitted points and 171 original SDK visibility
  decisions. A missing or mismatched PAMP companion leaves the base
  wait visible and omits the unverified wake marker.
  `cpu/occam-logical-carrier-filter-scout.bRRI4V/verification.json`

- [x] Recover saved inline frames with two additional captured ARM EHABI
  recipes. The original interpreter and the portable fallback agree on
  caller stack addresses for six threads in three retained dumps. When
  the temporary GDB view omits the leaf instruction bytes, the fallback
  recovers five or six frames and the same 12 typed values as the complete
  view. The seven earlier C++ local cases still pass.
  `core/saved-ehabi-retained.CYtCcn/verification.json`

- [x] Recover saved wait frames through the captured register masks.
  Four threads in the Objects mini dump recover `wait_for_object`
  through their captured wrapper recipes. The exact ELF supplies
  validated instruction bytes and GNU CFI for its frame. The locals
  read `word=0x01020304` and `data=0` on each thread. Search-path-only
  input preserves the short trace, and the two full Deadlock controls
  preserve their previous unwind results.
  `core/saved-ehabi-wait-register-mask.WE6hgj/verification.json`

- [x] Resolve order-independent cross-ELF Watch type queries. Bare `, t`
  finds the stock overloaded-set label, empty type and zero children,
  including repeated signatures at distinct addresses. The three saved
  dumps match 72 original provider-order controls and 36 public CLI
  results. Ordered expansion still requires the normal COM sequence.
  `core/saved-watch-cross-elf-type.hWSTH9/verification.json`

- [x] Restore the native direct compact EHABI pop in saved dialog-worker
  stacks. Three original mini dumps unwind from two to four frames. The
  original interpreter and portable CLI agree on 96 typed register queries,
  including the restored PC, stack pointer, LR and r4–r6.
  `core/saved-ehabi-direct-pop.APtf10/verification.json`

- [x] Recover inline EHABI from original dumps with an empty extension
  table. The original and portable decoders match 64 typed saved-register
  queries across the two SceUlt captures. The `check-wait-12` mini dump
  grows from two to four frames. External descriptors still require
  their captured extension-table bytes.
  `core/saved-ehabi-inline-only.qTTXnu/verification.json`

- [x] Follow the captured compact EHABI continuation beyond the SceUlt
  wait frame. The original interpreter and portable CLI match 24
  saved-register values across two original dumps. The mini dump grows
  to five frames. Its application frame still needs usable debug-symbol
  mapping for local names.
  `core/saved-ehabi-wait-continuation.R9qcgi/verification.json`

- [x] Read validated linked VitaSDK VELF symbol and DWARF data through a
  private GDB compatibility copy. Three exact packaged ELF and linker
  pairs preserve 43 original symbol and debug sections. The seven
  C++ function anchors and three local values match the captured
  results.
  `core/saved-gnu-velf-symbols.lchBM2/verification.json`

- [x] Unwind the adjusted Thumb wait wrapper in the saved objects mini
  dump. Both original threads grow from two frames to four. Fifty-eight
  register checks match the original interpreter and saved stack words.
  A separate diagnostic isolates the GNU DWARF 5 frame-base mismatch
  to unreadable instruction bytes and the selected ARM stub unwinder.
  Sony's original debugger rejects that DWARF 5 unit.
  `core/saved-dwarf5-frame-base.GAVr9I/verification.json`

- [x] Match stock Core View overload order from saved module lists.
  The original Target Manager reply retains the captured module vector.
  The original debugger finalizes providers in that order and looks up
  the active frame's provider first. Exact linked GNU DWARF 4 definitions
  supply each provider's verified order. Thirteen original child rows
  match 26 portable rows across the unstripped ELF and packaged VELF
  inputs. Explicit-signature and type-only controls still match.
  `core/saved-stock-provider-order.zsakIA/verification.json`

- [x] Resolve explicit signatures through the saved frame's provider.
  For the verified native VELFs, the explicit `watch_duplicate(int)`
  expression now selects the same address as the original evaluator
  in all seven tested frames. Four peer frames now select their own
  PRX implementation. Three main frames keep their address. The native
  comparison covers 27 explicit-signature addresses and eight refusals.
  All 63 raw controls match their earlier results. Provider selection
  requires matching embedded module fingerprints.
  `core/saved-watch-exact-expression.ongyQSZ5/verification.json`
  `live-manual-crash-report.TbHIfN/saved-overload-independent.json`

- [x] Resolve explicit global C++ signatures after symbol reload.
  The verified leading `::` signature uses the active frame's provider
  and the recorded registration order. Three saved dumps and their
  exact packaged VELFs match 27 native address and type results.
  All 48 CLI cases across initial load, unload, reload and repeated
  load agree. All 77 raw controls retain their previous output.
  `core/saved-watch-qualified-signature.vgXF3geX/verification.json`

- [x] Render bare global C++ overload sets on saved frames.
  A leading `::` uses the frame's provider and saved registration
  order when matching fingerprints and all function candidates agree.
  Three genuine dumps match 49 native roots, 49 type views and 200
  ordered children. All 98 CLI root and page queries pass across
  symbol load, unload and reload. The 100 raw controls, 50 explicit
  signatures and 50 unqualified controls retain their output.
  Nested namespace and class scopes remain open.
  `core/saved-watch-qualified-overload-set.w8mzrkmO/verification.json`

- [x] Bound the saved C++ scope and data-relocation evidence.
  The original qualified evaluator accepts `&::config` in seven
  genuine frames. The detached adapter applies the text bias to
  `DW_OP_addr`. All seven captured data mappings use a different bias,
  and the mini dumps omit the object bytes. Verifying the expected
  runtime address needs the original whole-file relocation path.
  The same three VELFs contain no defined named namespace or class
  functions for a duplicate-provider comparison.
  `core/saved-watch-frame-provider-audit.7FMcFi5k/verification.json`

- [x] Compare retained physical unwind prefixes with the stock EHABI
  interpreter. Thirty timestamped dumps contain ten module fingerprints
  with exact segment and debug-file matches. The verified prefixes
  agree across 63 chains, 252 frame PCs and 567 restored register and
  stack-pointer values. Each comparison stops at missing bytes,
  unsupported recipes or ambiguous return mappings. Fourteen named
  duplicate cases in the broader scan come from authored fixtures.
  Genuine named duplicates and anonymous object bytes remain pending.
  `core/saved-core-provider-unwind-census.lrRuOMPC/verification.json`

- [x] Render the verified anonymous Core View type label from linked
  DWARF identity and layout. The original loader assigns the first
  anonymous definition `__unnamed_type_1` in its scope. Exact saved
  ELF and dump inputs match the six previously unmatched child rows,
  fourteen related union views and twenty raw GDB controls.
  `core/saved-anonymous-watch-type.3u1ZYe/verification.json`

- [x] Match anonymous aggregate ordinals across exact C99 DWARF 4
  providers. The original loader restarts numbering in each CU and
  keeps a reused definition's ordinal. Both link orders match 40
  direct roots and 16 holder children. The portable viewer checks
  the GDB object file, fingerprint and layout. Eight ambiguous layouts
  retain the GDB label and all 64 raw views match.
  `core/saved-watch-anonymous-ordinal.O3bluk/verification.json`

- [x] Match qualified anonymous types in verified C++ DWARF 4 scopes.
  The original loader and property formatter agree on the per-CU
  and named-owner numbering. Both link orders pass 64 root and 32
  child label comparisons. Ambiguous layouts retain their raw type
  display. Fingerprint and segment refusals remain effective.
  `core/saved-watch-anonymous-nested.DMKn97/verification.json`

- [x] Format nested C++ labels through anonymous enclosing scopes.
  The original loader assigns the generated parent name before naming
  its children. Exact linked app and PRX inputs match 72 root and
  40 child labels through three levels. Layout ambiguity retains the
  GNU display. All raw and raw-type views pass.
  `core/saved-watch-anonymous-owner.42qv3U/verification.json`

- [x] Resolve equal-layout anonymous types from exact static variable
  and by-value member paths. The original TypeName formatter matches
  16 direct and type-only queries and eight indexed or paged children
  on the retained C99 and C++ fixtures. Same-address indirect
  expressions and conflicting source, layout or address bindings keep
  the ambiguous display. All 284 prior raw views retain their results.
  `core/saved-watch-anonymous-binding.BrBN9g/verification.json`

- [x] Resolve anonymous-record names through verified literal array
  indices and by-value members. The original evaluator and formatter
  match 64 direct value and type comparisons, 64 paged elements,
  24 indexed elements, and eight nested properties. The checks use
  the exact saved module, dimension bounds, strides, and addresses.
  Computed and out-of-bounds indices retain their previous behavior.
  `core/saved-watch-anonymous-array.AjUlFC/verification.json`

- [x] Render original type names for whole anonymous-record arrays
  and verified subarrays in SDK-text `, t` queries. App and PRX
  fixtures match all 80 original formatter comparisons across both
  link orders and selected threads. Raw GDB values and type text
  remain byte-identical. Dynamic bounds, array typedefs, and
  computed paths remain outside the verified scope.
  `core/saved-watch-anonymous-array-type.XZPQaF/verification.json`

- [x] Match typedef and const-qualified static array type text.
  Whole-array typedefs keep their alias. Indexing a typedef'd array
  exposes the original element type, preserving element aliases and
  qualifiers. All 192 saved CLI comparisons agree, correcting 80
  previously different labels. Raw GDB output is byte-identical.
  Double-const spelling also matches a descriptor-level control.
  `core/saved-watch-array-typedef.ZaB14B/verification.json`

- [x] Keep original typedef and const text through verified by-value
  array members. This includes whole members reached after an
  enclosing array index, as well as the member's own literal
  subscripts. Native Member, Subscript, and TypeName agree in all 208
  public comparisons, correcting 144 labels. Raw GDB results are
  unchanged in 232 cases, including 24 computed-index controls.
  `core/saved-watch-wrapped-member.WPVnys/verification.json`

- [x] Resolve fixed by-value fields inside indexed typedef and const
  arrays. The original member lookup preserves each field declaration.
  All 240 saved CLI comparisons match, correcting 176 labels. Raw GDB
  output agrees across 304 controls, including 64 computed indices
  reaching the same addresses.
  `core/saved-watch-wrapped-element-member.SQldOO/verification.json`

- [x] Recognize bounded decimal sums in exact static array paths.
  The original evaluator and subscript select the verified native
  declaration. GNU GDB evaluates the full user expression once.
  Core View uses the bounded index for metadata and checks the
  layout and address. The stock-text comparison corrects 128
  views. Raw results match across 192 controls.
  `core/saved-watch-constant-index.mNZqPk/verification.json`

- [x] Preserve exact static paths with decimal subtraction and
  one whole grouping pair. The original evaluator and public CLI
  agree, correcting 128 SDK-text type labels while 256 raw results
  remain byte-identical. The bounded metadata path declines overflow
  and other arithmetic. GDB evaluates the original expression once.
  `core/saved-watch-subtraction-index.aD9CmS/verification.json`

- [x] Preserve static saved index identities through nested grouping
  and multiplication precedence. The native evaluator and saved
  public CLI agree on the exact bound field. The change corrects
  128 type labels. All 256 raw views agree, including same-address
  overflow and remainder controls. GDB still evaluates the input
  expression once.
  `core/saved-watch-precedence-index.btR0zV/verification.json`

- [x] Preserve exact array type identities through signed division,
  remainder, and unary signs. Original Watch evaluation and single
  GDB evaluation agree for the verified static paths. The public CLI
  corrects 128 type labels and preserves 256 raw views. Zero divisors
  and unsupported or overflowing arithmetic keep their original
  fallback and diagnostics.
  `core/saved-watch-division-index.b6VfOn/verification.json`

- [x] Preserve exact saved array type identities through signed bitwise
  operators and bounded shifts. The original evaluator and public CLI
  agree on 128 corrected type views and all 384 raw GDB views, including
  the fallback controls. GDB evaluates the input once. The metadata
  lookup requires the exact bounds, layout, symbol and address.
  `core/saved-watch-bitwise-index.3Z7yek/verification.json`

- [x] Resolve exact saved C++ static member type paths. The original
  app and PRX symbol registry and public Core View agree on 184 types,
  including 120 corrected views. Four const-matrix definitions verify
  which DWARF array type the symbol actually carries. All 200 raw GDB
  reads stay byte-identical, including 16 same-address controls with
  data-dependent indices.
  `core/saved-watch-static-class-member.XqUMBZ/verification.json`

- [x] Preserve Watch type identity through a verified saved record
  pointer. A leading member access reads the captured pointer slot
  and requires the complete referent, the matching DWARF declaration
  and the exact member layout and address. The original typed results
  agree in 240 comparisons, including 176 corrected type views.
  All 280 raw type and 264 raw value comparisons agree with the
  baseline, and two original `FILE*` field results match an untouched
  native core.
  `core/saved-watch-static-pointer-member.J84lXR/verification.json`

- [x] Resolve saved record types through two verified pointer slots.
  The original evaluator and public CLI match the type and address
  for `(*static_pointer_to_pointer)->member` across 120 comparisons
  and both ELF load orders. This corrects 88 views. All 152 raw
  results and 16 earlier one-arrow controls agree with the baseline.
  Casts, missing intermediate memory and null targets retain their
  usual diagnostics or fallback.
  `core/saved-watch-static-double-pointer.fDz7hp/verification.json`

- [x] Match saved float-memory previews for all three word widths.
  The `mf16`, `mf32` and `mf64` forms read the 16-byte preview up
  to its first captured gap and render complete lanes. The stock
  address text, bad-pointer result, signed IEEE specials and
  reused lane buffer agree in the verified cases. Sixty-two value
  checks match, including 51 corrected views. All 56 raw-address
  stack checks also match.
  `core/saved-watch-float-memory-lanes.eXDQgh/verification.json`

- [x] Expand typed float-memory stack expressions in stock field order.
  The three direct formats and their no-address forms match the six
  original root values and all 60 child values. The preview and
  children share one GDB evaluation. Ordinary pointer paging,
  raw GDB output, the value-only JSON shape and the supplied
  error table pass their regression controls.
  `core/saved-watch-float-memory-children.BfTN6S/verification.json`

- [x] Expand typed integer and text memory stack expressions.
  All six direct formats match with and without the address
  prefix. A genuine saved ARM dump and its exact ELF verify 12
  root previews and 120 ordered child values from a single GDB
  evaluation per command. The original 16-byte window and the
  64-byte `ma` window agree. Ordinary paging and the supplied
  error table pass their controls.
  `core/saved-watch-memory-children.RUCIDd/verification.json`

- [x] Render addressable arrays in saved counted memory views.
  `FILE._Back, 4m` now shows the native 16-byte preview and all
  four ordered children from one evaluation. The declared
  `unsigned char[4]` type is visible in the value view. The genuine
  `FILE.reserved` array shows all 122 children through a 64-child
  root page and a 58-child continuation. A 64-count pointer uses one
  query. Larger counted inputs use the existing paging path.
  `core/saved-watch-counted-memory-children.xsxj1gvs/verification.json`

- [x] Match default floating-array summaries in saved Core View.
  Address-backed float and double arrays with complete saved storage
  use the original scalar format for each member, including nested
  arrays. Nine root and console results match the original on the
  genuine WatchBits dump. Fifteen controls preserve raw output,
  paging, explicit formats and incomplete-memory diagnostics.
  `core/saved-watch-child-differential.ftyjgdus/verification.json`

- [x] Match saved SDK-text arrays of records.
  Named one-dimensional record arrays use the original member
  format and the shared array preview budget. Eight root previews
  and four console commands match the retained WatchBits and
  SceKernelSysClock references. Child pages remain independently
  readable at their full available detail.
  `core/saved-watch-record-array.2thvzivw/verification.json`

- [x] Match named enum array summaries in saved Core View.
  Fully captured 16-bit and 32-bit enum arrays retain native
  names, combined flags, unknown bits and radix behavior.
  Eighteen root and console outputs and all 64 child values match
  the original. Truncation retains subsequent child pages.
  `core/saved-watch-enum-array.oaybqxmg/verification.json`

- [x] Match saved typed pointer-to-array previews.
  A pointer to a supported fully captured array now shows the
  declared array summary. The pointer retains one dereference
  child with indexed array pages. Original comparisons match
  26 pointer previews, 26 child descriptors and ten console
  views with one root evaluation per command.
  `core/saved-watch-pointer-to-array.yqzxjmwq/verification.json`

- [x] Match saved multidimensional previews for named enums and records.
  The renderer applies the original remaining text budget to each
  nested row. Three saved dump and ELF pairs match 28 original matrix
  roots, including an empty nested row at the budget boundary and an
  unnamed enum at the start of a names-only row. Verification also
  covers 48 individual row previews, ten nested pages and all 82 prior
  pointer-to-array results.
  `core/saved-watch-nested-typed-array.yzwt8ac2/verification.json`

- [x] Unload and reload a saved module's local symbols.
  `module unload-symbols` removes the exact provider while keeping
  the captured module and other providers. Reload appends the
  rediscovered provider to the stock Watch order. Two retained
  dumps match 48 ordered original overload lookups across
  initial load, unload, reload and repeat. Rejected selectors
  preserve the session. The raw GDB, module search and custom
  error table checks agree.
  `core/saved-module-symbol-unload.esZ7QH/verification.json`

- [x] Match explicit saved string previews for `, s`, `, s8` and
  `, su`. Two original dumps verify 22 preview and 84 child comparisons.
  The preview uses up to 200 units from contiguous capture bytes and
  stops at a full-width NUL or gap. The original zero padding explains
  the display of an odd final UTF-16 byte. Child arrays retain their
  declared extent. Thirteen raw GDB views match their baselines.
  `core/saved-watch-explicit-string-span.9yndQI/verification.json`

- [x] Match stock diagnostics for explicit saved string previews with a
  zero-byte target read. The original English resource and native
  formatter verify `<Bad Ptr>` for null, missing and zero-count reads.
  A complete captured NUL yields an empty quoted string. All fifteen
  paired cases match and nine prior outputs are corrected.
  `core/saved-watch-zero-byte-string.Ml4n3M/verification.json`

- [x] Match stock counted saved string previews. Positive counts use
  the requested byte or UTF-16 unit width. A cropped read closes the
  quoted preview at the first gap, and the typed children retain their
  requested bounds. Thirty-seven native cases and forty CLI checks
  match, including 22 corrected previews and 285 checked children.
  `core/saved-watch-positive-count-string.F60O4a/verification.json`

- [x] Recover the verified saved VitaSDK DWARF 5 frame in GNU GDB.
  The private core uses three four-byte instruction windows from the
  explicit matching packed ELF. The saved frame base is 0x81187ff0 and
  both locals read back correctly. Fingerprint, relocation, captured
  disagreement and search-path-only controls suppress the fallback.
  The original reader rejects this exact DWARF version.
  `core/saved-dwarf5-code-overlay.nulLpU/verification.json`

- [x] Reproduce saved cross-CU DWARF 4 overload order. Both link orders
  and active-provider choices match over 36 queries and 180 child
  indices and addresses. The portable sort requires complete GDB
  candidate agreement and matching fingerprints for all contributing
  modules. The single-CU, raw, explicit-signature and type-only results
  also pass.
  `core/saved-watch-multicu.6GV83k/verification.json`

- [x] Preserve saved Core View provider order when an exact ELF is
  found on a later symbol load. The original load and completion
  routines append the newly resolved provider. Both retained
  three-module dumps match all 84 ordering comparisons. Existing
  providers retain their order with stable paths and layouts.
  Repeated loads, mismatched fingerprints and raw GDB controls pass.
  `core/saved-watch-late-symbol-provider.gqcWWs/verification.json`

- [x] Match stock Core View character type names in overloads.
  The original builtin descriptor prints `char` for a recognized
  `signed char` type and preserves `unsigned char` and named typedefs.
  All 12 retained labels now match. Fifty-seven typed child controls,
  eight function-pointer controls and the raw and type-only baselines
  pass. Lookup retains the distinct native addresses.
  `core/saved-watch-char-overloads.eeJqRa/verification.json`

- [x] Trace the original explicit Event Viewer query through the native
  parser and recipient maps. Seven detached controls cover retained
  refusal, transport errors, truncated data and empty success. The
  registered requester receives cached host XML and a success reply.
  The original sends no QueryError notification in these cases.
  `event/stock-query-refresh-recipients.P6CLgp/stock-executable-verification.json`

- [x] Verify the stock QueryError client decoder and recipient lookup.
  Twelve original controls cover the exact SDK target key, multiple
  registered observers, foreign keys, null and truncated records, and
  observer removal during a callback. Six public IPC importer controls
  match, including unsigned boundary keys. End-to-end verification
  still needs a genuine original producer capture and session identity.
  `event/stock-query-error-fanout.Er676j/verification.json`

- [x] Audit background Event Viewer query refusals in the shipped host.
  The TMServer 3.60.0.2 audit covers all four native refresh call sites
  and both known Event Viewer observer object families. Fifteen new
  detached cases emit no QueryError record. Startup can send cached XML
  to observers on the same target. Both SDK client variants have the
  incoming QueryError path, and the portable receiver matches its
  target scoping. A genuine producer record remains required.
  `event/stock-query-error-background.SEg4nv/verification.json`

- [x] Replay two distinct original Event Viewer definitions and retained
  payloads across a schema boundary. A survey of 168 firmware XML files
  finds two structurally different definitions. The controlled stream
  assigns the historical internal definition to the observed provider
  and switches to its retained native XML notice. Eight retained Wi-Fi
  payload slots decode at the correct boundary, including a delayed
  query that completes after the notice. The original SDK writes and
  reads both XML versions byte for byte. The saved viewer selector
  matches all eight event indices and 80 boundary and provider controls.
  A native capture containing the transition is still needed.
  `event/firmware-schema-revisions.VNYkX9/verification.json`
  `event/firmware-schema-revisions.VNYkX9/stock-xml-ipc-verification.json`
  `event/firmware-schema-revisions.VNYkX9/stock-viewer-timeline-verification.json`

- [x] Preserve signaling NaNs when an SDK Watch format interprets an
  integer bit pattern. The original dump and stock classifiers verify
  binary16, binary32, and binary64 across 70 results.
  `core/saved-watch-signaling-nan.jMONrI/verification.json`

- [x] Match standalone Occam queries for named roots with complete
  descendants in mapped code without a function catalog. Two captures
  verify 26 marker invocations and all 52 endpoints against the
  original PAMP and SDK XML/SQLite. Preserve the measured history.
  `cpu/occam-standalone-mapped-leaf.ozmsPG/verification.json`

- [x] Preserve spaces and UTF-8 in replay load and next-frame snapshot
  filenames. The original and project ARM handlers accept both names
  in eight comparisons. The debug host resolves the same bytes inside
  the staged root, and the CLI checks byte lengths and containment.
  `gpu/replay-utf8-paths.bibzp8/verification.json`

- [x] Carry the SDK Watch `, na` address display option into nested
  property paths. Two saved dump and ELF pairs match stock nested
  `FILE` members, pointer results, and numeric subarrays.
  `core/saved-watch-formatted-property-path.ekJQ50/verification.json`

- [x] Link single-level typed USDT pointer arguments. The stock CTF
  reader and compiled fixture agree on pointer names and argument maps.
  VitaSDK ARM and Thumb call objects verify patches and registration
  relocations, including a pointer to a 64-bit value in one ILP32 slot.
  `cpu/dtrace-usdt-typed-pointers.BBjMKx/verification.json`

- [x] Merge compatible scalar-key DTrace `quantize()`, `lquantize()`,
  and `stddev()` rows of different key widths. Eleven stock reducer
  controls and both arrival orders match, including independent
  addition of the four standard-deviation words and per-CPU values.
  `cpu/dtrace-agg-histogram-structured-merges.yeFJU2/verification.json`

- [x] Return the complete native replay status payload from the
  VitaSDK player. The stock ARM player sends `0x01040300` as a full
  word. Twenty ARM command comparisons match the complete packets.
  The stock host reader also preserves the word in all six status
  replies, including unloaded, loaded, tracing, and post-stop status.
  `gpu/replay-get-status.ejH95f/verification.json` and
  `gpu/replay-get-status.ejH95f/host-verification.json`

- [x] Open and page nested saved Core View Watch properties by their
  stock child indices. Original dump and ELF comparisons cover
  embedded `FILE` members, a nested union, a character pointer, and
  the last three elements of a 122-element array.
  `core/saved-watch-property-path.RyO5oI/verification.json`

- [x] Decode equal-extent mixed scalar keys for DTrace `sum()`,
  `min()`, `max()`, and `avg()`. Fifteen original merge controls
  and eight compiled-program replays match SDK merge and truncation
  behavior in both arrival orders.
  `cpu/dtrace-agg-scalar-value-merges.2ZMmjy/verification.json`

- [x] Parse `-A`, `-G`, and `-h` in grouped detached DTrace compiler
  options. The stock scanner and command dispatch verify the flags.
  The Linux compiler produces equivalent anonymous payloads, headers,
  and provider DOF in grouped and split forms.
  `cpu/dtrace-compile-primary-audit.uycrhb/artifact-verification.json`

- [x] Parse grouped `-32` and `-64` in the detached DTrace compiler.
  The original SDK scanner and first-pass dispatcher confirm exact
  model operands and last-selection precedence. The native adapter
  emits the requested DOF model and matching pointer and long widths.
  `cpu/dtrace-compile-grouped-models.vBN8bN/stock-models.json` and
  `cpu/dtrace-compile-grouped-models.vBN8bN/dtrace-tests.log`

- [x] Compile the Vita `bufpolicy=fill_hw` option on Linux. Ten
  successful CLI and source pragma cases emit companion DOFs that
  match the SDK byte for byte in ILP32 and LP64. Six invalid cases
  match the SDK's refusal and publish neither output.
  `cpu/dtrace-compile-fill-hw.BOvuGw/verification.json`

- [x] Run `monitor` in the Target Manager prompt. Compare default and
  literal selection with the original plug-in. A three-unit loopback
  verifies that it observes the selected owner, follows a new passive
  registration, preserves both owners, and returns to the prompt on a
  terminal key. The direct CLI also matches the stock exit code after a key.
  `network/interactive-monitor.YDnp24/prompt-verification.json`
  and `network/interactive-monitor.YDnp24/verification.json`

- [x] Retain the Core View frame ordinal across a saved thread switch
  with `thread select --keep-sdk-frame`. The selected frame matches two
  original stock tables from the same native dump. A saved inline-frame
  case also matches explicit frame selection and local inspection.
  `core/saved-stock-thread-frame-selection.en4AqV/verification.json`

- [x] Drain every native replay range reply after an individual
  allocation refusal. The optional readback mode publishes the
  successful bytes with exact per-range result codes and output
  offsets. The stock and project ARM handlers match mixed, all-refused
  and whole-request refusal cases on saved allocations.
  `gpu/replay-partial-readback.ZMEskN/verification.json`

- [x] Extend a verified migrating Occam physical range into the next
  mapped call through its first SVC. Fifteen stock cutoffs across five
  callers preserve the completed selected subtree and count the
  following call under its restored parent. The SVC remains pending at
  the selected edge.
  `cpu/occam-post-return-call-boundary.ghiz0i/verification.json`

- [x] Continue that physical range through the recorded syscall resume
  and return. Thirty original SDK cutoffs across five calls exclude
  the opaque handler from active time, resume at the mapped PC, and
  close at the recorded ARM return. Ranges beyond the witnessed
  return still require proof of the following flow.
  `cpu/occam-post-return-opaque-syscall.fPKK5Q/verification.json`

- [x] Attribute the verified caller tail after that syscall return,
  up to the next mapped link in the same scheduler slice. Twenty
  original SDK hierarchy comparisons preserve caller time and count
  the next invocation with zero duration at its exact entry.
  `cpu/occam-after-following-syscall.2nRzkJ/verification.json`

- [x] Attribute a range spanning repeated migrating invocations when
  the captured links connect their independently proved subtrees.
  Twenty-seven stock comparisons cover partial waits, resumes, chains
  of up to five invocations, and the final getter and marker entry.
  The separate marker body still requires a qualified trace.
  `cpu/occam-repeated-migrating-ranges.95G5aX/verification.json`

- [x] Sort and truncate verified DTrace aggregation keys of different
  widths when their native record extents are distinct. Six original
  sort cases and four signed truncation cases verify the ordering.
  `cpu/dtrace-agg-mixed-key-width.pfwd5v/verification.json`

- [x] Merge equal-extent, single-scalar-key DTrace `count()` records
  using the SDK's signed byte hash, comparison and retained row.
  Nine original merge controls and two full replays match stock,
  including opposite key width arrival orders and ranked truncation.
  `cpu/dtrace-agg-equal-extent-merge.KPcAJb/verification.json`

- [x] Apply SDK formatting to saved Core View locals. Both enumeration
  and indexed inspection match stock types and values on two exact
  dump and ELF pairs, including all ten fields of a captured record.
  `core/saved-sdk-local-properties.l2xw7B/verification.json`

- [x] Inspect an explicit native GPU frame with the complete SDK
  resource views. A composed SGX and GPU RZR preserve both native
  frame bodies. Selecting frame 399 matches the standalone stock
  model across 42 draws and 118 PDS/USSE resources. There are 276
  checked source offsets, 45 original memory blocks and 7 GXP blobs.
  `gpu/inspect-selected-frame.tu2jVN/verification.json`

- [x] Attribute a verified physical caller tail after its outer
  return. Forty-nine stock cutoffs match on 18 calls. The extra
  caller time changes the selected runtime and percentages while
  the completed subtree retains its measured times.
  `cpu/occam-physical-post-return.jCGvcY/verification.json`

- [x] Match compiled and native DTrace key descriptors for unseen
  columns with supported stack, address and mixed keys. Original
  SDK comparisons verify retained user-key ordering and four
  replays verify the transition to observed rows.
  `cpu/dtrace-json-native-keys.iuqRhs/verification.json`

- [x] Use the stock scalar float formatter for saved SDK-text
  Watch children, including paged array elements and pointer
  dereferences. Real saved scalar words reproduce stock decimal
  precision and `QNaN` text at either radix.
  `core/saved-watch-float-children.afVYRz/verification.json`

- [x] Query native Event Viewer provider definitions without starting a
  recording. Production loopback replays the original 9,508-byte
  multipart answer and stock `0x2001` refusal. The output preserves
  the requester scope, and both the debug owner and the unrelated
  observer keep their connections.
  `event/explicit-schema-query.Zfx2ai/verification.json`

- [x] Close multi-slice physical Occam hierarchies at their exact
  recorded outer returns. Thirty-six stock comparisons cover 18
  IRQ, multi-wait and migrating caller returns, including callers
  that move between cores. Saved SDK XML and SQLite match the totals.
  `cpu/occam-physical-multi-slice-return.wBfT3a/verification.json`

- [x] Match explicit-increment DTrace histogram tuples to the original
  native descriptors. The stock 3.65 ARM descriptor code omits the
  zero-sized increment. Replays confirm the resulting descriptor-only
  and populated `quantize()` and `lquantize()` joins.
  `cpu/dtrace-histogram-increment.yLdKSe/verification.json`

- [x] Honor the SDK lowercase `, x` suffix when querying children of a
  saved narrow-character pointer slot. Indexed and paged Core View
  queries match the original Core File API's child type and value.
  `core/saved-watch-indirect-hex-pages.zLSBFN/verification.json`

- [x] Support stock console-cache and relay logging commands in the
  Target Manager prompt. Twenty-two original managed comparisons
  verify target selection, logging enum output, clamping, and packet
  capture start, rotation and stop. Stock native IDA and a production
  loopback debug host verify the 4,096-record cache floor and startup
  application.
  `network/interactive-console-controls.Y6dg1K/verification.json`

- [x] Include complete nested physical subtrees at an exact outer
  return. The saved three-level Mirror's Edge report matches stock
  at 25 inclusive PA ticks. Five framed ranges preserve all 2,500
  child calls and match the original stock XML vectors.
  `cpu/occam-physical-complete-subtree.DDPsiq/verification.json`

- [x] Rank wide exact DTrace histogram totals and match signed
  64-bit bucket merging. Eleven wide rows match the stock comparators
  at both tested precision settings. Four inexact controls establish
  where ordering depends on the native floating-point mode.
  `cpu/dtrace-wide-histograms.98ziny/verification.json`

- [x] Recognize the saved Watch `@tid`, `@tpid`, `@frame` and
  `@module_base_address` spellings in SDK-text mode. The original
  lexer and two exact dump and ELF pairs verify the context values
  and expression behavior. Existing GDB artificial arrays still work.
  `core/saved-watch-at-pseudo.zbAqPt/verification.json`

- [x] Match the stock ForceDisconnect branches for an owned target and
  a target reached through a temporary connection. Five managed cases
  verify list selection, deduplication and partial success. A two-unit
  loopback sends NETMP 12 to the temporary target, releases both
  sessions and keeps the unrelated peer on the owned unit connected.
  `network/interactive-force-disconnect.Zu6wno/verification.json`

- [x] Report repeated proved leaves in a physical Occam selection
  with completed and clipped invocations. Forty-five stock cutoffs
  across the four cores and 1,092 trace packets match. The focused
  three-call range reports 12,332 self ticks before the final
  return and 12,333 at the return.
  `cpu/occam-physical-repeated-range.LBQNb4/verification.json`

- [x] Apply the four DTrace aggregate sort options to formatted and
  unformatted JSON-only snapshots. Ten original walker comparisons
  verify 150 joined and 150 ordinary rows. A dynamic replay verifies
  the ordering after `setopt()` and preserves caller column order.
  `cpu/dtrace-json-join-sort.nM0vIn/verification.json`

- [x] Resolve SDK Watch `wchar_t` casts on a saved C core whose ELF
  declares only `_Wchart`. The original dump and matching ELF verify
  13 stock previews and 12 children with signed 16-bit storage.
  `core/saved-watch-intrinsic-wchar.Re5YIo/verification.json`

- [x] Route a command's stock single-target selector across the open
  Target Manager roster. Fifteen managed cases verify the selected
  target, including console and save import argument parsing. A
  two-host loopback run routes three settings reads to their intended
  units. The command checks the selected CPID again before dispatch.
  `network/interactive-owner-roster.mtkCL2/verification.json`

- [x] Verify the Occam logical ownership boundary after the mixed
  `BLX LR` range. The mapped scheduler handoff is tick 650260 and the
  recorded ULT stop marker is 464 ticks later. Original stock exports
  provide only physical function attribution. The mixed ULT report
  stops at the verified ownership boundary.
  `cpu/occam-mixed-ult-owner-boundary.wiIY6C/verification.json`

- [x] Decode default-order joined `quantize()`, `lquantize()` and
  positive-count `stddev()` in JSON-only DTrace. Six stock comparisons
  verify 72 cells. The native descriptor and saved program confirm
  `lquantize()` geometry for a column with zero samples.
  `cpu/dtrace-json-join-distributions.0jeFpJ/verification.json`

- [x] Apply bare `na` to the captured mixed `FILE*` layout. The
  original SDK renderer matches the root and 25 child values, including
  two null fields and a nested mutex array. Removing addresses makes
  `_Rend` fit in the original preview budget.
  `core/saved-watch-file-na.7bhsnM/verification.json`

- [x] Keep Target Manager prompt connections active across commands.
  Ten original managed cases verify target selection, order, partial
  success and disconnected output. Native loopback starts three
  real debug hosts, runs `fsroot` through the first two, and verifies
  release on explicit disconnect, EOF and SIGTERM. The unrelated
  observer stays connected.
  `network/interactive-connections.QtpzXc/verification.json`

- [x] Apply bare `na` to saved pointers to numeric C structs and
  unions. The original SDK renderer matches 12 previews and 70 child
  names and values on two original dumps. Five anonymous union type
  labels use GDB's spelling.
  `core/saved-watch-record-na.MJZXT2/verification.json`

- [x] Preserve stock Occam projection of a captured `BLX LR` alongside
  its measured return history. Twelve original SDK cutoffs and
  437 original PA packets match. The last selected range has
  26 calls over 9,020 PA ticks. The next register transfer lacks
  the preceding logical owner and parent in the measured history.
  `cpu/occam-mixed-blx-lr.nVKn8F/verification.json`

- [x] Decode formatter-free joined `min()`, `max()` and `avg()` with
  default stock ordering. The original walker matches eight orders,
  46 rows and 138 cells. The JSON preserves raw average counts and
  sums and the stock zeros for missing values.
  `cpu/dtrace-json-join-values.4NEkBz/verification.json`

- [x] Dispatch stock `set-setting` from the Target Manager prompt.
  Seventeen original managed cases verify typed values, target selection,
  and refusal without a write. Framed loopback verifies native uint32,
  UTF-8, and empty-string writes, including quoted prompt input. An
  additional original managed action verifies the resync integer operand.
  `network/interactive-typed-settings.6p0b7O/verification.json`

- [x] Dispatch `set-battery-charge` from the Target Manager prompt.
  Thirteen original managed cases verify percentage and selector
  handling. The CP codec writes field 8 then reads IDs 0–8, reproducing
  the original nine-line report from the returned values.
  `network/interactive-battery-charge.kf4yce/verification.json`

- [x] Resolve a whole unseen count or sum column in a JSON-only DTrace
  join when the native aggregate descriptor uniquely matches an
  exact compiled statement token. The SDK joined walker confirms
  zero and a divisor of one when no observed row supplies a template.
  `cpu/dtrace-json-unseen-join.ZuRnzj/verification.json`

- [x] Apply bare `na` to nested saved integer arrays and pointers to
  them. Two original dump/ELF pairs verify seven parent previews and
  22 child records, including all 13 subarrays of a 13 by 1 array.
  `core/saved-watch-nested-na.AwbFIB/verification.json`

- [x] Continue the mapped Occam hierarchy through taken and not-taken
  32-bit Thumb conditionals and wide stack returns. Nineteen cutoffs
  and 301 PA packet comparisons match the original SDK and saved trace.
  The final cutoff contains 12 calls across 6,430 PA ticks.
  `cpu/occam-mixed-thumb2.yMoPeC/verification.json`

- [x] Continue the same hierarchy through a mapped register-indirect
  Thumb call and its early descendants. Eighteen cutoffs and 412 packet
  checks match. The selected run has 22 calls over 8,152 PA ticks. Captured
  returns after a wait establish frame membership for the selected run.
  `cpu/occam-mixed-register-blx.zvy7eR/verification.json`

- [x] Dispatch `name` and `resync-settings` from the Target Manager
  prompt. Six original managed nickname cases match the selected
  target, setter argument and immediate output. Four resync cases
  match target selection through the stock connection request. IDA
  identifies the original COM setting operand and a framed loopback
  verifies both typed writes, the nickname readback and CPID refusal.
  `network/interactive-settings.HuxEuF/verification.json`

- [x] Emit joined count and sum `printa()` rows in JSON-only captures.
  Two saved traces and the original SDK walker verify column order,
  repeated columns, and synthesized zero cells with the stock divisor.
  `cpu/dtrace-json-joined-printa.q6nOig/verification.json`

- [x] Continue the mixed physical and logical Occam hierarchy through
  mapped child calls and their returns. Thirteen cutoffs match the
  original SDK call cursor and finalizer. Exact PA packets on two
  cores verify the flow. At the last cutoff the selected total is
  1,968 PA ticks across eight calls and the physical import retains 44
  self ticks. `cpu/occam-mixed-mapped-child.faxjkn/verification.json`

- [x] Apply bare `na` to one-dimensional saved 16-, 32- and 64-bit
  integer arrays. Two retained dump and ELF pairs verify 237
  children, including late paging, and the SDK's 149-character
  truncated preview for a captured 200-element array.
  `core/saved-watch-array-na.VH6wCo/verification.json`

- [x] Parse source and selector operands at the end of grouped DTrace
  compiler flags, including groups with `-w`. Emulation of the stock
  scanner confirms attached and following operands. Grouped and split
  forms produce equivalent program DOFs and byte-identical options
  DOFs within ILP32 and LP64. All 169 linked DTrace tests pass.
  `cpu/dtrace-compile-cluster-operands.NXF5nt/verification.json`

- [x] Preserve typed aggregation rows for formatted singleton DTrace
  `printa()` in JSON-only output. Two retained captures preserve
  the format, raw sum 380,562 and normalization factors 2 and 1
  at the statement boundaries. The stock walker also confirms
  the low-word variable filter and full variable ID ordering.
  `cpu/dtrace-json-formatted-printa.4tIzKH/verification.json`

- [x] Apply bare `na` to pointers to saved 16-, 32- and 64-bit
  integer scalars, including `_Wchart`. The original pointer preview
  and saved leaves verify 24 root and child cases in both radices.
  Null and unavailable referents preserve the stock bad-pointer text.
  `core/saved-watch-numeric-na.cfJXLW/verification.json`

- [x] Keep the physical import subtotal fixed after a verified SVC
  when its destination is unmapped. The stock cursor emits no graph
  event for the next physical branch and atom while the syscall is
  pending. Four captured cutoffs match the stock runtime totals of
  702, 740, 742 and 792 PA ticks and physical self time of 44 ticks.
  The following logical atom remains outside this verified range.
  `cpu/occam-mixed-post-svc.J18yns/verification.json`

- [x] Continue a mixed logical and physical cutoff across verified
  loaded import flow. Original PAMP, loaded bytes and the stock
  cursor match three more ULT ranges at 602, 638 and 700 PA ticks.
  The projected SVC caps physical self time at 44 ticks. The
  re-authored input preserves the original PTM slices and scheduler
  timing and ownership.
  `cpu/occam-mixed-import-continuation.5xMNsc/verification.json`

- [x] Complete the stock prompt's discovery-to-registration workflow.
  `add` reuses prompt discovery and verifies new CPIDs. `pop` reports
  additions and skips from named hosts or the local relay. Five
  original managed cases match output byte for byte, including a
  host refusal and an empty inventory. The portable control resolves
  moved unit numbers and preserves existing registrations.
  `network/interactive-add-pop.2J203y/verification.json`

- [x] Snapshot unformatted singleton DTrace `printa()` in JSON-only
  output. Two retained captures match the original formatter at
  each statement, including before and after a clear.
  `cpu/dtrace-json-printa.FlCdhA/verification.json`

- [x] Apply bare `na` to saved narrow character pointers. Six
  original pointer cases match detached stock addressless previews
  in both radices, including null and empty strings.
  `core/saved-watch-pointer-na.mq4R9k/verification.json`

- [x] Account for verified open imports on both logical and physical
  scopes in a mixed cutoff query. Three retained ULT ranges match the
  original SDK runtime totals of 550, 556 and 564 PA ticks. Original
  trace packets verify both links and later returns. The physical
  import subtotal is 0, 3 and 7 ticks at those cutoffs.
  `cpu/occam-logical-physical-call.iGNZxp/verification.json`

- [x] Support bare `na` for saved narrow character arrays. The
  detached stock formatter matches nine genuine previews and the
  saved SDK Core File API matches 152 child records, including
  the final element of a 122-byte array.
  `core/saved-watch-bare-na.2OhFDh/verification.json`

- [x] Set or remove local registrations through the stock prompt.
  Eleven managed stock cases verify `default DEVKIT` and `delete`
  selections, default-last ordering, exact diagnostics and output.
  The temporary SQLite controls verify the resulting state and
  roll back an injected mid-delete failure.
  `network/interactive-registry-edits.PjqMx1/verification.json`

- [x] Rank native DTrace `stddev()` rows during JSON-only `trunc()`.
  Ten stock comparator controls verify the integer operations on
  full 128-bit sums of squares. Ranked selection requires positive
  counts and consistent moments.
  `cpu/dtrace-json-stddev-trunc.Djiio8/verification.json`

- [x] Verify the Vita SDK histogram action boundary. The stock
  compiler, Windows aggregation dispatch and 3.65 firmware end at
  action `0x708`. The detached Oracle compiler assigns `llquantize()`
  action `0x709` in ILP32 and LP64.
  `cpu/dtrace-sdk-llquantize-limit.DaVtbL/verification.json`

- [x] Include independently verified physical loop flow in mixed
  logical cutoff queries. Three retained nested ULT ranges match
  the stock event cursor and scheduler totals. The original DLL
  emits no function event for the two captured loop branches.
  `cpu/occam-logical-visible-flow.qIULsC/verification.json`

- [x] Suppress the address prefix in saved memory Watch displays.
  The original SDK decoder and formatter match all six memory
  formats with the spaced or compact `na` modifier, including
  partial reads and unavailable data.
  `core/saved-watch-no-address-memory.eMTED9/verification.json`

- [x] Run targeted `discover START END [SUBNET]` in the stock prompt.
  Nine matched stock plug-in cases cover rule fields, legacy IPv4
  spelling, empty output, and address refusals. Native UDP loopback
  verifies the masked and paced unicast forms.
  `network/interactive-discover-range.hgmqpW/verification.json`

- [x] Rank native DTrace `quantize()` rows during JSON-only
  `trunc()`. The original comparator and Linux output select the
  same keys and zero-bucket ties. Fifteen saved histogram reports
  reproduce their original output.
  `cpu/dtrace-json-quantize-trunc.hr2Vmi/verification.json`

- [x] Rank native DTrace `avg()` rows during JSON-only `trunc()`.
  Eight stock selection cases verify signed division, zero counts,
  raw key ties and the signed overflow boundary. Selected rows retain
  their raw count, sum and normalization.
  `cpu/dtrace-json-avg-trunc.kSqGxd/verification.json`

- [x] Include quiet visible physical runtime in stock logical cutoff
  queries. Three saved mixed fiber/ULT ranges match the original
  scheduler and event selection, with totals of 60, 14 and 40 PA ticks.
  The carrier contributes its logical time once. Earlier logical
  and physical cutoff controls compare unchanged.
  `cpu/occam-logical-carrier-range.WbNwWf/verification.json`

- [x] Preserve saved SDK Watch context in explicit numeric, memory
  and UTF-16 formats. The detached stock renderer and Linux evaluator
  agree on 12 numeric results across two original dumps. Saved module
  memory and UTF-16 controls verify the same bindings.
  `core/saved-watch-context-formats.y69xFa/verification.json`

- [x] Run zero-argument `find` from the Target Manager prompt.
  The original managed plug-in matches stdout, stderr and success
  in populated and empty inventory cases. The local UDP fixture
  receives all three native discovery requests from the public
  Linux command. `network/interactive-find-all.o0NotV/verification.json`

- [x] Apply DTrace aggregate normalization in JSON-only output.
  Retained Oracle and SDK captures match the stock divisor and raw
  value. Detached stock tests verify 1-, 2-, 4- and 8-byte factors,
  per-key inheritance, zero-factor walk behavior and denormalization.
  `cpu/dtrace-json-normalize.SFFpMJ/verification.json`

- [x] Apply native DTrace aggregate truncation in JSON-only output.
  Retained Oracle and SDK records verify zero-limit removal. The
  original comparators verify signed limits and key ordering for
  ranked scalar and exact linear histogram cases.
  `cpu/dtrace-json-truncate.VvhLm1/verification.json`

- [x] Refresh native Event Viewer schemas from the owned CP observer.
  Three stock attach-state controls and seven local owned-monitor cases
  verify the native request, retained multipart replies, matching-cache
  suppression, native refusal and refresh after cold power-on. A power
  completion within a multipart response preserves both query results
  and interleaved notices. `event/owned-provider-refresh.A455ct/verification.json`

- [x] Apply native aggregation `clear()` in JSON-only DTrace output.
  Retained SDK and Oracle recordings match the stock formatter for
  cleared counts and subsequent samples. Keys and linear histogram
  parameters remain available. `cpu/dtrace-json-clear.i2QcEh/verification.json`

- [x] Print saved heap view output independently of free-list checker
  completion. The original SDK matches reports from intact native
  cores and saved heaps. A local unavailable-checker control still
  prints the captured linear chunks in view mode.
  `core/saved-heap-view-mode.8T91oy/verification.json`

- [x] Use an exactly reconciled counted normal I-sync in inferred-clock
  PFT elapsed timing. Original PAMP and the SDK parser verify two new
  exact spans on core 0 of the retained two-core archive. Seven
  control histories are byte-identical.
  `cpu/pft-counted-inferred-restart.3kjqvy/verification.json`

- [x] Use a uniquely reconstructed partial PTM timestamp after a
  normal restart in inferred-clock mode. Original PAMP and the SDK
  decoder verify a 162,189-tick exact span and a 10,826,331–10,826,332-tick
  parent range on core 0 of the retained two-core capture. Seven
  control histories compare byte for byte.
  `cpu/pft-inferred-post-restart.apTa2k/verification.json`

- [x] Match replay heartbeat and display-queue selection. Ten ARM
  comparisons use retained surface templates and boundary controls.
  Early scene reads use a null heartbeat and full frames keep the last
  display-compatible surface. The explicit offscreen path queues while
  the capture starts and completes, then returns to the null heartbeat.
  `gpu/replay-heartbeat-selection.6QFZpj/verification.json`

- [x] Provision exact timers through DTrace provider patterns. Three
  compiled count fixtures and the stock 3.65 matcher agree on the
  requested 31, 37 and 41 ms timers. One lookup per exact name runs
  before the original probe descriptions are enabled.
  `cpu/dtrace-patterned-timer-selectors.sFTGWp/verification.json`

- [x] Resolve saved `$module_base_address` as the lowest executable
  address of the selected SDK frame's module. The detached stock
  handler matches 30 saved module rows and the Linux evaluator checks
  13 frames from two exact retained dump/ELF pairs.
  `core/saved-watch-module-base.Y7QMW0/verification.json`

- [x] Bound unstamped PFT endpoints with native syscall edges and an
  adjacent hardware timestamp in the same scheduler run. Original
  PA packets and stock scheduler rows verify 51 newly bounded calls
  across four captures, including six cross-core delay calls. The
  two four-core control histories compare byte for byte.
  `cpu/pft-cross-core-endpoints.W9V75w/final-verification.json`

- [x] Resolve saved `$frame` as the SDK's signed stack frame index.
  The original evaluator path and Linux output match 11 saved
  SDK frames, including distinct inline and caller indices at one PC.
  `core/saved-watch-frame-index.mUQHh9/verification.json`

- [x] Provision exact unqualified and wildcard DTrace timer names
  before ENABLE. Three detached count programs and the original 3.65
  provider agree on a 17 ms timer. Linux sends one lookup for each
  distinct timer and retains the compiled probe selector.
  `cpu/dtrace-unqualified-timers.6pwFYT/verification.json`

- [x] Match stock scene finishing in overlapping replay. The original
  and VitaSDK ARM render loops both call GXM Finish 0, 9, and 0 times
  on an ordinary nine-scene frame as overlap changes. The VitaSDK
  player waits at stop, successful reload, CPU clear and result
  reset, and error boundaries. A ready readback waits for all three
  selected scenes. `gpu/replay-overlap-fence.isYrW8/verification.json`

- [x] Convert independently counted PFT self time when an unmapped
  child leaves inclusive time unknown. Four mapped fragments at
  333/444 MHz establish 74 self cycles and 281 quarter PA ticks in
  a retained capture. The inferred XML and SQLite exports carry that
  value separately from the stock clock estimate. Four other
  archived call histories compare unchanged.
  `cpu/pft-adjacent-edge-clock.sYMUBj/verification.json`

- [x] Evaluate saved `$tpid` as the SDK's unsigned 32-bit process ID.
  The native stock dispatcher, process getter and numeric type path
  match both saved process notes. The Linux evaluator verifies the
  type, arithmetic, radices and stable value across saved threads.
  `core/saved-watch-process-id.BAodSo/verification.json`

- [x] Match usable 64-bit DTrace rate conversions and active option
  diagnostics. Twenty active stock inputs confirm integer and unit
  boundaries. One wrapped nonnegative interval produces the same next
  aggregation deadline in both schedulers. The Linux scheduler still
  rejects negative intervals.
  `cpu/dtrace-rate-boundaries.eUbe9o/verification.json`

- [x] Match stock replay file-window progress. Three saved REP streams
  produce identical progress notifications in both ARM binaries,
  including the retained `46, 92, 100, 100` sequence. All 282
  pre-relocation payloads and reserved allocations match their expected
  byte hashes. A short second-window read keeps the current replay loaded.
  `gpu/replay-file-progress.SsOwfk/verification.json`

- [x] Recover exact elapsed PFT endpoints near a slice edge using
  fully counted exceptions. Three saved captures contribute 172
  additional exact spans. Raw PAMP packets independently verify
  both endpoints and scheduler ownership. The two four-core control
  histories and the separate stock callgraph outputs compare unchanged.
  `cpu/pft-edge-handler-clock.FGK3nU/verification.json`

- [x] Accept native DTrace rate spellings in active `setopt()` records.
  The stock setter and scheduler agree with the Linux callback path
  on new aggregation and principal-buffer deadlines. The stock
  status interval remains a setup-only option.
  `cpu/dtrace-dynamic-rates.bKownz/verification.json`

- [x] Preserve native replay loader errors in the player and CLI.
  The stock ARM reader and the VitaSDK player agree on eleven read,
  record and capacity failures and accept three valid REP streams.
  Failed staged loads retain the project player's previous slots.
  `gpu/replay-loader-status.YgPnUC/verification.json`
  A rebuilt host reader also accepts 62 corpus outputs, including
  two footerless outputs with warnings, and refuses two incomplete
  inputs. `gpu/replay-loader-status.YgPnUC/corpus-regression.json`

- [x] Print the full saved child collection in stock-text evaluation
  of explicitly formatted UTF-8 and UTF-16 arrays. The original
  managed renderer matches all 372 child rows using a property
  adapter checked against the retained dump.
  `core/saved-watch-complete-text-children.piOHYh/verification.json`

- [x] Find visible physical-thread PFT invocations by name or address.
  The original SDK collector and sorter match 1,242 rows across 64
  saved comparisons, including elapsed overlap across a scheduler
  gap and a stock IRQ clock correction. A nested same-address control
  confirms the SDK lookup's recursive-call behavior.
  `cpu/occam-function-find.ySEne4/verification.json`

- [x] Initialize both replay mask controls at base load and preserve
  the requested trace mode across a successful load. Nineteen stock
  and VitaSDK ARM command sequences compare preloading slot 1's masks,
  applying them when its file arrives, resetting them with a new base,
  and continuing to render through both kinds of trace reload. The
  stock dispatcher also confirms the unknown-command reply and mask
  cancellation.
  `gpu/replay-pending-alternate.oP0wCn/verification.json`

- [x] Page saved UTF-16 Watch expressions explicitly formatted with
  `, su`. The saved SDK comparison matches all 11 child records across
  four array and pointer cases. A late page also matches the original
  saved bytes.
  `core/saved-watch-explicit-utf16-pages.qgdFmu/verification.json`

- [x] Accept grouped detached DTrace compiler switches such as `-eFqS`.
  The stock x86 option scanner returns the same switches and operands
  as separate flags. The linked Linux compiler produces equivalent
  program DOF and identical options DOF under ILP32 and LP64.
  `cpu/dtrace-compile-short-clusters.78gASI/verification.json`

- [x] Batch replay allocation reads and match ready-state readback
  and draw handling. Both ARM binaries match the replies and effective
  render masks for 21 offline requests. The comparisons cover splitting
  a range across packets, reading from either compatible slot, returning
  per-range errors, preserving masks after surface reads and changing
  the inactive draw mask without changing the active playback binding.
  `gpu/replay-readback-ranges.Ye6V6f/verification.json`

- [x] Apply stock thread visibility to Occam marker searches. The
  SDK agrees on 1,280 rows across 240 comparisons from five saved
  inputs. The unfiltered marker output and raw XML compare byte for
  byte with the prior outputs.
  `cpu/occam-marker-search-visibility.nRcLst/verification.json`

- [x] Accept explicit UTF-8 suffixes in saved indexed and paged
  Core View queries. Two saved native dumps verify 67 child rows in
  13 original SDK cases. A separate late-page check uses the original
  collection for the same saved array.
  `core/saved-watch-explicit-utf8-pages.GWDOnn/verification.json`

- [x] Accept the stock `-F` flow-indent shorthand in the detached DTrace
  compiler. A timer aggregation verifies equivalence with `-x flowindent`
  and clearing the option with a source pragma. All 159 linked DTrace
  tests pass. `cpu/dtrace-compile-flowindent.rA2SDa/verification.json`

- [x] Accept the stock `-q` shorthand in the detached DTrace compiler.
  The option follows `-x quiet` through libdtrace. A timer aggregation
  produces the same program and options DOFs for both spellings, and a
  source `quiet=unset` clears the setting. All 159 linked DTrace tests
  pass. `cpu/dtrace-compiler-retry-host.hF9pZL/linked-dtrace-final.log`
  and `cpu/dtrace-display-source.xgNjA5/compiler-comparison.json`

- [x] Match native replay slot selection and load transitions. Fifteen
  offline comparisons exercise both ARM binaries, including loading the
  alternate without switching, rendering upon selection, rejecting a
  switch during tracing, and clearing the binding for an empty alternate.
  The VitaSDK player also preserves the prior slots after a staged load
  fails. `gpu/replay-slot-lifecycle.N7usVb/verification.json`

- [x] Apply the stock right-edge cutoff to named logical callers with
  direct Thumb leaf children. Ten saved ULT ranges match the original
  hierarchy, call counts and inclusive and exclusive times.
  `cpu/occam-logical-stock-nested.O40yCC/verification.json`

- [x] Display explicit `, s` and `, s8` UTF-8 previews in SDK-text mode.
  Two native dumps match 11 SDK results and all 67 child rows. Two stock
  previews extend past the declared array extent. This tool stops at
  that extent and marks the preview with an ellipsis.
  `core/saved-watch-explicit-utf8.fPZA5e/verification.json`

- [x] Refresh Event Viewer provider definitions when a passive observer
  attaches. The compiled SDK request matches the monitor's tagged TSMP
  body. A retained 9,508-byte multipart response matches the captured
  XML and stays ordered with native events. A retained refusal delivers
  the original result while later native events continue. A controlled
  inline change takes precedence over its attach snapshot.
  `event/passive-provider-refresh.i3f3aK/verification.json`

- [x] Apply the stock right-edge cutoff to a proven fiber or ULT leaf.
  The original SDK finalizer and scheduler code match six retained
  logical leaf ranges, including migrated contexts and a ULT wait
  capture. The exact saved history and decoder clock prove both call
  edges and the single logical activation.
  `cpu/occam-logical-stock-right.wKJbXU/verification.json`

- [x] Apply SDK Watch formatting to explicit child and paged property
  queries. The original Core File API matches all ten WatchBits fields
  in both radices and 25 FILE members through the saved CLI. An array
  page at indices 196–199 matches its saved byte reference.
  `core/saved-sdk-property-pages.p5jqrG/verification.json`

- [x] Monitor registered targets without an owned debugger socket.
  Five default, named, hardware-ID and invalid-selector controls match
  the compiled SDK plug-in after deduplication. Two framed TCP units
  deliver their own power notices with verified CPIDs and retain their
  existing protocol owners. A new passive registration is observed
  after its registry event in the follow-mode fixture.
  `network/monitor-passive-registered.CXZaXh/verification.json`

- [x] Use saved CPSR.E to predict next PCs for BE-8 data loads. The
  Cortex-A9 emulator matches 28 ARM and Thumb cases, including ten
  corrected LDR, LDM, POP and TBH targets. Little-endian controls,
  byte table branches and direct instruction decoding match the baseline.
  `debug/arm-be8-step.OAuxWi/verification.json`

- [x] Include verified fiber and ULT invocations in native function
  range queries with physical thread filters. Complete-call placement
  checks cover a fiber, dual and migrated ULTs, and a blocking ULT wait.
  The range requires scheduler ownership and bounds for each endpoint.
  One-tick boundary controls and a conflicting saved endpoint are refused.
  `cpu/occam-logical-hierarchy-range.B0eMzM/verification.json`

- [x] Preserve explicit RAW SELF paths that look like an installed title ID.
  Both Linux launch clients select native LOADP opcode 0 for these
  executable paths. The stock client prefix and AppMgr option normalizer,
  followed by the original server serializer, match eight complete
  LOADP bodies. The controls cover normal and create-only flags,
  host-relative options, Unicode, empty fields and exact argv strings.
  `network/loadp-explicit-raw-path.ZYDEu2/verification.json`

- [x] Match the SDK's whole-capture function runtime denominator. Exclude
  scheduler-only threads and account for verified fiber and ULT execution
  separately from physical-thread time. Original SDK routines confirm the
  behavior across ten saved logical-scope tables, two native histories and
  two scheduler-only controls. The selected ARM control reports 338,727
  ticks after excluding a thread that has no function records.
  `cpu/occam-logical-hierarchy.W1sQvC/verification.json`

- [x] Dispatch the six SDK power commands for a registered target list.
  Original compiled plug-ins match ten cases covering selector order,
  default selection, deduplication and a failed target alongside successful
  peers. Detached CP replies verify per-unit wire modes, standby wake and
  the acknowledged shutdown recovery through mode `0x8001`.
  `network/registered-power-batch.zgb9Mg/verification.json`

- [x] Clip the selected function tree at the SDK's right edge across
  multiple physical threads. The original SDK finalizer and runtime
  routines match 18 clipped invocations across nine shared cutoffs in
  two saved captures. Four single-thread results match byte for byte.
  `cpu/occam-stock-multithread-cutoff.QMXMZO/verification.json`

- [x] Match saved Core View link-mismatch diagnostics for captured free
  lists. Both CLI routes match the six stock reports from two detached
  reciprocal-link controls. Another 21 prior reports match their stock
  outputs.
  `core/saved-heap-reciprocal-links.ASi35N/verification.json`

- [x] Compile a complete zero-draw frame and load the resulting REP.
  The original SDK exporter and both replay readers accept an isolated
  retained drawless job. Both images retain the same scene, job, render
  target and 2,088,960 captured color bytes. The original ARM VDM builder
  reports zero submitted bytes for each image.
  `gpu/replay-zero-draw.SzcYpx/verification.json`

- [x] Submit the SDK's empty draw bitmap for a zero-draw replay. The
  original ARM request processor and response builder accept the
  two-byte final mask in either slot. The identical request preserves
  the previous mask and returns `0x40003` for a nine-draw image.
  `gpu/replay-zero-draw-mask.LbFAXH/verification.json`

- [x] Apply stock per-process thread visibility to saved function
  hierarchies. The SDK filter and clipped-runtime routines match 23
  comparisons. A native selection retains 64 calls on two physical
  threads. A tighter range returns two visible calls by excluding an
  unselected thread before resolving PA endpoints. Raw XML is byte-identical.
  `cpu/occam-function-hierarchy-visibility.1WtTQJ/verification.json`

- [x] Inspect a saved SDK frame's source by ordinal, including source-only
  inline frames. GDB matches the stock document ranges for the original
  inline frame and caller. A raw-ELF diagnostic resolves the inline
  source-only row and returns its exact local lines with the evaluator
  frame preserved.
  `core/saved-sdk-source-frame-selection.6iYRAN/verification.json`

- [x] Decode Event Viewer query errors from the SDK host IPC format.
  The original server IPC writer and client notification writer and
  reader match four complete host frames. Offline inspection and Monitor
  follow preserve the SDK target ID, error word and file offset. A genuine
  stock producer and its delivery audience still need verification.
  `event/sdk-host-query-errors.av9HWK/verification.json`

- [x] Decode SDK host schema notifications in native IPC order. The
  original stock writer and client reader match two retained
  `_TMSERVER_` XML versions byte for byte. Inspection and Monitor keep
  both versions and the interleaved SDK query error for the chosen
  target. A different target is excluded. Native provider replacement
  on the DevKit remains pending.
  `event/sdk-host-schema.u3tuTv/verification.json`

- [x] Import native Event Viewer records from a saved SDK host IPC stream.
  Original SDK writers and readers verify 93 stored event records across
  three captures. All three imported EVNT files match the retained bytes,
  including provider revisions and a stock-saved DevKit capture. The
  revision fixture verifies exclusion of another SDK target. Inspection
  and Monitor also expose the unmodified payload and native event fields.
  `event/sdk-host-event-records.dv9E12/verification.json`

- [x] Compare Monitor custom protocol callbacks with the stock CLI.
  The original compiled sink and a local control-socket test agree on
  all nine callback messages. The observer follows the existing owner's
  registrations. It skips valid and malformed setting notices from other
  units before decoding them.
  `network/monitor-custom-callbacks.1n8P0g/verification.json`

- [x] Compare the saved Core View source ranges. GNU GDB 15.1 reproduces
  seven original COM document ranges on two saved core/ELF pairs, with and
  without explicit local source. SDK and GDB ranges remain independently
  available. A range remains absent where the original scope is ambiguous.
  `core/saved-stock-source-ranges.ndG8dN/verification.json`

- [x] Reduce the cost of decoding OpenCSD records for invocation histories.
  A rebuilt bridge sends buffered binary records and older helpers fall
  back to text. Three alternating runs on a 110 MB history reduce median
  wall time from 7.900 to 6.782 seconds. An independent 160 MB history
  takes 16.154 seconds, down from 18.785. Histories, summaries, detailed PA
  events, aggregate reports and raw companion results match byte for byte.
  `cpu/pft-call-history-hotpath.1jGPRM/verification.json`
  The current parser also reproduces the retained 822,562-range startup
  history and summary byte for byte in 16.3 seconds.
  `offline-parity-source-and-enum-tags.80ZZ5b/pft-startup-verification.json`

- [x] Read and format `ITarget.ActivationKey` and `FormattedActivationKey`
  offline. A loopback relay verifies the named TSMP property request and
  rejects wrong names, types and lengths. The original SDK formatter
  matches three synthetic 20-byte replies and rejects two invalid lengths.
  `network/activation-key-offline.NkY5dP/formatter-verification.json`

- [x] Stage a supplied signed activation file and check the apply and
  restart sequence offline. The original SDK serializer matches seven
  TSMP bodies with ASCII and UTF-8 paths. The loopback queue verifies
  byte-identical staging, CP identity, rejection, loss of a reply and
  restart ordering after a successful reply.
  `network/activation-file-offline.JeutRM/stock-serialization.json`
- [x] Run standalone activation from cold power. The host test waits
  for startup, binds the returned CPID, and serves the original file over
  DRFP while the CP handles TSMP 4/4. Acceptance precedes restart. Verify
  the SDK's Syscon mode `0x8001` fallback on native shutdown failure or
  transition timeout, and graceful shutdown after a standby resume.
  `network/activation-managed-offline.q2zhE2/verification.json`
- [ ] Verify the real CP route and complete activation with a genuine
  signed file on the DevKit.

- [x] Implement the local CPUP package transfer and completion sequence.
  The original x64 serializers match all six command bodies across
  twelve requests. The mock USB tests verify extraction of PUP segment
  `0x2006`, unchanged bytes, 16 KiB transfers, native progress, and
  context abort after a transfer or completion failure.
  `network/cpup-recovery-offline.XIzuhJ/serialization.json`
- [x] Reacquire the original CP after an acknowledged recovery. IDA confirms
  stock's 12-second arrival deadline and CPID selection. The offline USB
  fixture accepts a matching CPID and package version after initial absence,
  a different board, and a stale version reply. A persistent foreign CPID
  expires without a version query or another update request.
  A same-version recovery requires a USB reappearance and accepts reuse
  of the original USB address after a witnessed absence.
  `network/cpup-reconnect-offline.RwXcxT/verification.json`
- [ ] Verify CP recovery and post-restart readback of a genuine package
  on the DevKit. Three original PUPs confirm the little-endian `pUpC`
  package signature and the exact `0x2006` extent.
  `network/vitaos-update-offline.eWC1sk/genuine-pup-validation.json`

- [x] Supervise the stock `cpupd` workflow offline. Three original PUPs
  stage unchanged with their original `0x204` worker. The x64 SDK matches
  three launch bodies and 13 notice cases. Run one launch, two detach
  phases, renewed file serving and final version readback in the host
  fixture. Verify failure and busy handling, and distinguish an ordinary
  TCP loss from a direct USB detach.
  `network/vitaos-update-offline.eWC1sk/verification.json`
  `network/system-update-protocol.3Znt1C/verification.json`
- [ ] Verify actual VitaOS installation and both CPID-matched reboots on
  the DevKit with an applicable SDK PUP.

- [x] Compare Occam thread plots with stock process-scoped visibility.
  The original scheduler-bar filtering and clipping match 6,629 rows
  across 112 saved-capture comparisons. Raw XML is byte identical.
  `cpu/occam-thread-plot-visibility.7ptPpg/verification.json`

- [x] Apply the same thread visibility rules to Occam Summary View. The
  stock process, core and syscall routines match 88 scopes across six
  saved inputs. Hidden thread bars still count toward observed core time,
  and frame statistics, the companion timeline and raw XML match their
  prior output.
  `cpu/occam-summary-thread-visibility.U7M5cX/verification.json`

- [x] Refine inferred-rate PFT elapsed intervals inside verified clock
  windows. Across four retained archives, ten intervals narrow and nine
  become exact. All non-elapsed fields match on 65,498 records. The raw
  PAMP comparison verifies both named wait durations in Perfetto.
  `cpu/pft-inferred-anchor-refinement.8fPfCX/verification.json`

- [x] Verify exact PFT timing inside the final timestamp interval of a
  saved slice. The last three agreeing intervals supply the clock rate.
  Both raw PAMP cycle counts and stock scheduler intervals verify 33
  newly exact invocations. All non-elapsed fields match across 26,096
  records.
  `cpu/pft-mirror-parent-handoff.QSZAZL/terminal-verification.json`

- [x] Recover active rates for PFT calls at a saved slice boundary.
  Three agreeing complete intervals establish the rate when the call
  lies between captured stamps. Across six archives, 36 returns gain
  rate and bracket fields, with other fields equal across 84,530 records.
  Original PAMP verifies three mixed-clock calls, including the
  111,005.25 PA-tick measurement. The separate stock whole-tick aggregates
  match the original SQLite exports.
  `cpu/pft-active-rate-edge.eYORDr/verification.json`

- [x] Complete measured before-wait and after-wait totals in both
  retained mixed-clock captures. Successful native clock requests and
  same-run PTM calibration provide the rates. Raw PAMP checks 14 newly
  timed named calls. Both stock projections retain their original
  bytes. The first capture's unmapped parent interval still leaves its
  measured inclusive total unknown.
  `cpu/pft-measured-rate-groups.S1D5IC/verification.json`

- [x] Match saved Sulpha range queries with the stock reader. The 160
  Local range queries match under UTC and Europe/Zurich, including the
  daylight saving gap and overlap. Verify 644 CLR timestamp conversions
  and retain the 36 UTC-tagged and untagged query matches.
  `sulpha/stock-tagged-event-range.VrvLfT/verification.json`
  `sulpha/stock-local-event-range.sDcCpZ/verification.json`

- [x] Compare compound and function Watch types with stock. GNU GDB 15.1
  reproduces nine stock C array and pointer declarations, three scalar
  controls and 24 function and function-pointer declarations on the original
  saved dump and ELF.
  `core/saved-watch-compound-type.zZf9pF/verification.json`
  `core/saved-watch-function-type.dlRAJP/verification.json`

- [x] Render narrow C string literals in saved Core View. The original
  COM result, stock formatter and GNU GDB 15.1 agree on the SDK type
  and decoded quote, backslash and newline. Verify both value commands,
  four saved-pointer controls, and the formatter's empty and NUL cases.
  `core/saved-watch-string-literal.WOK5Xo/verification.json`

- [x] Compare PFT parser performance and output on the same saved captures.
  Skip building unused range events, retain the compact JSON encoder, and
  index code and symbol ranges once per stock callgraph. Compare byte-for-byte
  call logs and summaries from two complete archives, estimated PA timing
  and the detailed event export. Compare overlapping entries and three stock
  hierarchy projections against the previous parser. Verify direct function
  and call-site aggregation against the invocation log without requiring
  JSONL output in the aggregate workflow.
  `cpu/pft-parser-performance/verification.json`

- [x] Recheck the full direct call profile with the packed bridge.
  The retained core-2 capture contains 37,766,812 ranges, 5,989,759
  calls and 4,577,851 timed returns. The current command produces a
  byte-identical 3,609,596-byte summary in 151.65 seconds using the
  embedded executable maps. An independent startup capture also
  matches all function and call-site totals from its saved JSONL.
  `cpu/pft-retained-whole-profile.GgmQ6r/{verification,startup-comparison}.json`
  A repeat with the current host code matches the same summary in
  145.7 seconds using direct aggregation.
  `offline-parity-declarators-indexing.hYQX4k/pft-full-profile-verification.json`

- [x] Verify standalone vertex-processing resource references through both
  complete saved-capture readers. Clear two fence flags in a copy of a native
  SGX and preserve the executable pointers and backing bytes. Stock and Linux
  agree on 148 resource IDs, 298 set references and 434 use references with
  kinds 6 and 13 present. Two more authored controls verify ungrouped texture
  sets and uses at a single draw and at the terminal position. A live GXM
  title that emits these standalone commands remains unwitnessed.
  `gpu/standalone-sgx-control.YHrq1f/comparison.json`
  `gpu/standalone-sgx-control.YHrq1f/texture-comparison.json`

- [x] Verify standalone resource queries on complete SGX emitted by the
  original target module. Detached ARM controls cover standalone PDS,
  its compiled USSE launch, and its texture input on separate pages.
  Three terminal cases and two retained eight-draw cases match the
  stock reader on 91 resource identities, 123 sets and 157 uses. The
  embedded RZR reports the same results. Both REP compilers preserve
  the job bounds, and the C loader accepts all ten images. The compiler
  now rejects render target capacities that the player would refuse.
  The query is verified offline. Live title emission remains unverified.
  `gpu/native-standalone-salvage.lDLLgv/verification.json`

- [x] Preserve native replay macrotile grids. Eight SGX controls match
  all 160 target words emitted by the stock host and the original ARM
  setup's complete GXM parameter blocks. The writer handles explicit
  custom counts and the legacy single-sample inference when the flags
  record is absent. The host loader accepts all sixteen files, and the
  project SELF builds with the hard-float VitaSDK ABI.
  `gpu/replay-target-flags.2Rndvw/verification.json`
  `gpu/replay-target-flags.2Rndvw/target-abi.log`

- [x] Compile standalone vertex state and honor native replay job bounds.
  Compare five authored SGX variants using the original stock writer.
  Match all 515 submitted VDM commands after normalizing per-job draw
  ordinals, and follow each standalone relocation to its captured PDS,
  USSE or texture data, including split and swapped DOUTT constant pairs.
  The native player excludes the closing slot at each job's exclusive end.
  The host loader accepted all ten comparison files and the 60 replay images
  rebuilt from 30 original captures.
  `gpu/standalone-replay.3JhEZg/verification.json`
  `gpu/standalone-replay.3JhEZg/corpus-verification.json`

- [x] Compile textures captured across adjacent memory sections. Split one
  memory section in a retained SGX without changing the captured payload.
  Both texture references relocate to the original 256 bytes. The stock
  model emits diagnostics 7 and 18 and its writer uses `0xcd` placeholders.
  The project output matches all 103 submitted VDM commands. The C loader
  validates both files and 60 images from the 30 original capture controls.
  All 60 original-control images match the prior compiler byte for byte.
  A host fixture also verifies that a four-byte gap causes rejection.
  `gpu/replay-split-memory.L4ZAmh/verification.json`
  `gpu/replay-split-memory.L4ZAmh/prior-compiler-byte-comparison.json`

- [x] Apply per-process thread selection to Occam function plots. The original
  x86 predicates and chart calculations match 2,967 point comparisons in
  48 scopes. Single-thread output remains byte identical. The initial
  synchronized ARM comparison verified 130 of 136 stock-counted invocations.
  `cpu/occam-function-thread-visibility.ri4HTM/verification.json`

- [x] Recover five more exact PFT chart points in the synchronized ARM
  witness. Original PAMP counts verify four continuous IRQ spans and one
  partial timestamp recovered from a later complete anchor. The RZR alone
  now yields 135 of 136 points. The last call's earlier timestamp exists
  in the original PAMP stream before the retained RZR slice.
  `cpu/pft-function-six-arm-endpoints.zRQjo7/verification.json`

- [x] Recover the remaining exact point with the original PAMP companion.
  The complete physical slice and original scheduler ownership match.
  The recovered point has 18,501 elapsed PA ticks and 8,682 on-core ticks.
  All 136 points are present. The native RZR-only call history remains
  byte identical. Unrelated, ambiguous and wrong-owner companions fail.
  `cpu/pft-raw-pa-companion.ROqHMK/verification.json`

- [x] Evaluate the saved `$tid` pseudo-register. Real GDB reproduces the
  stock enum expression through both SDK-text value commands and reports
  the selected native ID when switching between two saved threads.
  `core/saved-watch-thread-id.E7O9BN/verification.json`

- [x] Evaluate integer arithmetic on the selected saved frame's `$pc`.
  The original SDK and real GDB agree on both the Thumb-aware result
  and the explicitly aligned result across both SDK-text value commands.
  `core/saved-watch-context.YhnWyk/verification.json`

- [x] Render saved SDK-text wide literals with real GDB on the original
  C core and ELF. Match the stock surrogate-pair and isolated-high and
  isolated-low code-unit cases. Saved wide pointers and raw GDB behavior
  retain their baseline output.
  `core/saved-watch-wide-literal.vqfNAq/verification.json`

- [x] Match stock wide-hex escape narrowing. Real GDB verifies the
  archived COM result and three additional numeric controls on the
  original C core and ELF. Native stock lexer execution confirms the
  full hex run and low-16-bit result.
  `core/saved-watch-wide-hex-escape.SSvVe8/verification.json`

- [x] Preserve escaped backslashes in saved SDK-text wide literals.
  Four actual stock lexer and formatter controls match GDB on the
  original C core and ELF. Eleven existing literal and pointer
  controls match their baseline, along with raw GDB and a composite
  C expression.
  `core/saved-watch-wide-backslash.nML8jC/verification.json`

- [x] Match the saved SDK-text type of a complete parenthesized
  `sizeof(...)` expression. On the exact saved core and ELF, GDB
  evaluates the array expression and displays stock's `unsigned int`
  result. Eight existing controls match their baseline.
  `core/saved-watch-sizeof-type.Xv3f2f/verification.json`

- [x] Match the stock SGX warning model at replay compilation. Compare
  original, closed-at-scene and closed-at-memory inputs with one and
  three captured scenes. Each writer produces identical REP bytes across
  the ending variants. The command stream matches stock, and the host
  loader accepts all twelve outputs. Both readers reject an input that
  ends before memory-end. The SDK browser exports retain the resource maps
  and report the missing metadata boundaries. A capture produced by the
  native salvage handler is still needed for loss-path acceptance.
  `gpu/footerless-replay.qcuq0e/verification.json`

- [x] Recover an opaque PFT return immediately before an IRQ when the
  trace records the branch and the same continuation address. In the
  retained Mirror's Edge capture, withholding the leaf instructions
  preserves the parent link, native return offset and 30 measured inclusive
  and elapsed cycles. The later unresolved parent handoff and leaf's
  exclusive time remain unknown. Exact-map output is byte-identical, and
  2,512 opaque returns match their original branch offsets and ancestry.
  `cpu/pft-unmapped-return-before-irq.hJfDkW/verification.json`

- [x] Audit the next saved Mirror's Edge parent handoff against the raw
  stream. Its later return branch is present. An intervening exception
  lacks a return PC, its raw syscall entries lack paired exits, and trace
  restarts at a kernel address after a 115,410 PA-tick scheduler gap. The
  data leaves the original parent stack unresolved. Exact-map, masked,
  migration and ULT controls remain byte identical.
  `cpu/pft-mirror-parent-handoff.QSZAZL/verification.json`

- [x] Compare Sulpha time ranges and saved Watch type queries with stock.
  Match eleven native DataStore interval results, including tied seek
  checkpoints and the positive-tick terminal omission. The ordinary
  event listing keeps the final row. Reproduce ten stock builtin type
  spellings for the saved Core View `, t` option using GNU GDB 15.1 and
  the original dump and ELF. Complex type spellings remain open.
  `sulpha/stock-event-range.cfSjQX/verification.json`
  `core/saved-watch-type-query.mEuNi0/verification.json`
  `core/saved-watch-type-query.mEuNi0/real-gdb-verification.json`

- [x] Verify saved companion reports against stock code and data. Occam's
  syscall plot selection matches 5,932 points in 64 comparisons. Its
  raw XML output is unchanged when visibility filters apply to the plot.
  DTrace reads saved probe listings and reproduces stock plain and verbose
  reports. Core dump filename identity matches four completed dumps and
  one cancelled dump, and the original 3.65 destination selector passes
  twelve offline scenarios. A later live selector-0 run also verifies
  fallback from the unavailable host path to `ux0:data/`.
  `cpu/occam-syscall-visibility.opGUdW/verification.json`
  `cpu/dtrace-saved-probes.o4Ut6E/verification.json`
  `core/saved-native-name-report.V5V3Vm/stock-destinations.json`

- [x] Compare three stock host behaviors using retained captures and code.
  The Occam timeline thread selection matches 371 filtered records. Core View
  accepts bare C enum tag casts across eight saved Watch cases. DTrace runtime
  `setopt()` matches 128 integer setter cases, including refusal callbacks
  and unchanged state on invalid input.
  `cpu/occam-timeline-thread-visibility.LrcLSQ/verification.json`
  `core/saved-watch-format-extension.acjU9m/verification.json`
  `cpu/dtrace-runtime-integer-option.nXX20W/verification.json`

- [x] Verify all 54 GPU groups and the native counter and correlation pipeline
  on a repeatable GXM workload.
  - [x] Configure all 54 groups, decode counted and sampled signals, and
    correlate native process, frame, scene, draw and tile records when present.
    Fixture tests cover the decoder and the recorder builds with VitaSDK.
  - [x] Read native PMON v2/v3, including asymmetric selectors, separate
    periods, wrap and clocks. Exercise both revisions with format fixtures.
  - [x] Capture all 54 groups on the remote DevKit using one repeatable GXM
    workload. Every PMON header selects the requested group and all 54
    decode counted and sampled records. Seven traces are complete, while
    47 crossed the ring boundary.
  - [x] Compare the native process, scene and draw counters with the texture
    workload. Group 36 gives the launched PID and scene 0 in each of 13
    complete frames. The largest observed draw index is 38 in every frame,
    matching one clear and 38 texture draws. The PMON has no wrap or loss.
  - [x] Compare the retained packets from all 54 hardware captures with the
    PA reader in `PSP2Razor.dll` 3.60.0.5. Match 684,456 counted records,
    684,409 sampled records and 12,999 bookmarks, including their timestamps.
    The 593 discarded continuation slots occur at the beginning of wrapped
    captures.
  - [x] Compare selector maps and run the SDK metric evaluator on evenly
    spaced samples across each retained capture. All 296,800 named signal
    values and 131,352 derived metric values or validity results agree after
    using the last repeated selector, saturating subtraction and matching
    the SDK's zero quotient. Linux also decodes sampled fields that cross a
    16-bit SDK column boundary. The SDK omits those from its evaluation.
  - [x] Verify an unwrapped native PMON for every GPU trace group on
    `memoryhunter`. Use a 3,330-tick sample period and a 32 MiB ring
    on the same GXM fixture. All 54 captures stop cleanly with zero PA
    packet loss. Match every counted sample, sampled record, and
    bookmark with the SDK's PA reader. Compare all 22,384,380 values
    available through the SDK's native series evaluator.
  - [x] Check every named signal against the captured selector windows.
    Verify 15,560,160 values, including 46,368 sampled field instances
    spanning multiple native columns across 13 distinct signals.
  - [x] Expose decoded frame, PID and scene metadata on the native
    bookmarks. The fixture PID decodes in all 54 groups, including
    the 11 that lack activity counters for timed jobs. Confirm the
    PID and frame fields in JSON and the Perfetto bookmark export.
  - [x] Recheck the public PMON summary over 76 distinct retained
    inputs, all 54 groups and all three counter modes. All inputs
    decode. The 17 wrapped rings report an incomplete trace.
    The original per-group packet counts match 47,885 counted
    records, 47,885 sampled records and 1,738 bookmarks.
    Fourteen archived trace selections also match the decoded
    summary of their extracted PMON stream. The overview retains
    its own archive and path metadata.
    `gpu/retained-pmon-summary-audit.y0yzXw/{verification,stock-packet-comparison,rzr-stream-comparison}.json`
  - [x] Recheck current metric values against the saved all-group captures.
    The original series evaluator matches 22,384,380 values across
    all 54 groups. The independent selector extraction also matches
    all 15,560,160 named fields, including 46,368 sampled fields
    crossing a native column boundary.
    `gpu/current-54-group-stock-audit.bORTZ3/verification.json`
- [x] Verify Linux GPU capture control against Sony's DevKit modules.
  - [x] Implement HUD configuration, discovery, start, stop and cancel and
    the frame capture trigger through the existing DECI4p host.
  - [x] Verify module loading and heartbeat with a deterministic GXM workload.
    Capture the resulting native PMON and SGX files on the remote DevKit.
- [ ] Complete GPU resource and shader analysis.
  - [x] Read native SGX and embedded GPU RZR snapshots. Recover and verify
    color surfaces, uniform bytes, indexed draws, shader binaries and PDS
    binding references on a saved capture.
  - [x] Build a standalone USSE disassembler with Vita3K and exercise real
    vertex and fragment programs extracted from a native capture.
  - [x] Decode GXM PDS texture references, base-level extents, vertex DMA
    streams and MTE pipeline updates. Verify captured bytes for 159 textures
    and 608 vertex attribute ranges on a saved GPU RZR.
  - [x] Resolve captured mip levels and cube-face offsets and preview
    supported normalized, paletted and BC formats. Layout fixtures cover
    cube faces, swizzled palettes and strided RGB. Verify 159 texture PNGs
    and 3 color-surface PNGs on a saved capture.
  - [x] Decode stencil, depth bias, cull and clip state and report stored
    USSE instruction-family counts and phase scheduling fields.
  - [x] Export native SGX depth, stencil and mask images and backing bytes.
    Compare addresses, pitches, sample grids and extents for all 22 load and
    store bindings with the SDK's Surfaces view readers. Verify 17 previews
    from eight workload scenes on `memoryhunter`, including packed S8D24,
    D16, DF32, DF32M and separate S8, linear and tiled layouts, 2× and 4×
    MSAA, and independent load and store allocations.
  - [x] Preview all 70 named GXM color format and swizzle combinations
    across 26 base formats. Match the SDK's surface extent and channel-order
    readers on 222 fixtures and 82 captured surfaces. Verify 66,528 pixels
    from 78 rendered surfaces on `memoryhunter`, with linear, tiled and
    rectangular swizzled layouts. Use SDK 2.40 compatibility for the four
    legacy mixed-sign variants. Export raw bytes for the three size-only
    base formats that Razor's previewer reports as unknown.
  - [x] Preview packed and planar YUV with scene CSC registers, packed depth
    and mixed-sign color data. Build the optional PowerVR decoder and test
    PVRTC I, PVRTC II and ETC previews on fixtures.
  - [x] Decode PVRTC I and II levels stored as a single block, row or column.
    Check mip offsets, guarded block reads and RGB output against the SDK on
    flat-color fixtures. Compare the preview helper's RGBA output with a
    direct one-block implementation across 960 fixtures.
  - [x] Verify compressed storage and previews on a native DevKit capture.
    Resolve shader-dependent texture state from the captured GXP and
    fragment PDS DMA. Match the expected color for eight PVRTC I/II mip
    levels down to 1×1 and all five levels of each of six cube faces.
  - [x] Run the SDK's native shader cycle model on the host. Verify source GXP
    estimates for all ten saved programs. Recover compiled USSE and model
    all 218 vertex and 216 fragment stages from the saved capture. The other
    two recorded draws have no fragment USSE launch.
  - [x] Query scene-local resource aliasing and draw bindings. Verify that
    the saved GPU RZR's three uses of the same color surface address give
    separate draw lists. Exercise partial overlap through different GPU
    mappings and inherited PDS bindings in a fixture.
  - [x] Capture a native stencil-only draw with fragment processing
    disabled on `memoryhunter`. Three marked draws report modes
    0, 6 and 0. Stock Razor and the Linux resource maps omit inherited
    fragment use at draw 1 and restore it at draw 2 without rebinding.
    The full capture matches 123 PDS and USSE IDs and two texture IDs.
    `gpu/fragment-off-witness.mTMqBi/live.mG1Cc3/retrieved/fragment-verification.json`
    `gpu/pds-usse-resource-maps.ynODbk/fragment-modes/stencil-mode-production-proof.json`
    `gpu/fragment-off-witness.mTMqBi/texture-live-differential.json`
  - [x] Trace the SDK's GXM API view to its reconstruction from captured
    scene, VDM and PDS objects. Implement an API view with source addresses
    for supported state, binding and indexed draw records. Verify that all
    218 saved draws and all 46 draws from the remote capture are present
    and associated with their captured scenes.
  - [x] Decode native GXM user marker push, pop and set records from the
    VDM stream. Match the SDK API log for immediate and deferred labels,
    command-list boundaries and known draw positions.
  - [x] Decode the typed per-draw shader uniform values and vertex stream
    elements shown in the SDK's Shader Variables and Vertex Streams views.
    Match 32 uniform array strides and 28 vertex attribute descriptions
    against the SDK readers. Verify 21 named uniform results across three
    DevKit draws with distinct and inherited vertex and fragment bindings,
    including explicit buffer slot 3. Verify 208 captured vertex components
    across all ten typed GXM attribute formats.
  - [x] Export stock Set At Draw and Used At Draw maps from the retained
    footerless capture. The complete scene matches three texture IDs,
    two index-buffer IDs, five GXM program IDs and 71 PDS/USSE IDs,
    including the closing position. Complete SGX and RZR outputs match
    their recorded baselines byte for byte.
    `gpu/texture-reference-corpus.uNwXF4/verification.json`.
  - [x] Verify secondary vertex texture samples in a native DevKit
    capture. Stock and Linux agree on 546 ordered memory views and
    10 texture sets and 13 uses across 44 draws. Draw 4 sets texture A,
    draw 5 inherits A and draw 6 sets B. Compile the untouched capture
    offline and verify both texture relocations against the mapped texels.
    `gpu/secondary-vertex-texture-boundary.iM2RpA/verification.json`.
- [x] Verify effective native replay of a new GPU capture on a DevKit.
  - [x] Implement replay service requests for status, loading an existing
    native REP image, selecting a slot and selecting a draw. Decode the REP
    block layouts with a fixture accepted by the SDK's ARM loader offline.
  - [x] Implement replay memory and surface reply assembly and test the
    native request and response layouts offline.
  - [x] Compile supported native SGX and GPU RZR snapshots into REP. The
    SDK ARM loader and relocator processed 3,773 references and rebuilt all
    218 draw commands from the saved GPU capture in an offline harness.
  - [x] Preserve shared depth/stencil references and pack multiple job
    streams with shared scene metadata in fixtures.
  - [x] Support draw masks and repeated rendering for trace capture through
    the native replay protocol. Support same-interface USSE instruction
    replacement in an existing REP while preserving its relocations.
  - [x] Export sampled PDS tile occupancy and USSE efficiency grids with
    per-tile counter-window coverage. Exercise native PMON group 53 with a
    fixture that tests zero efficiency and windows crossing tile boundaries.
  - [x] Compile a vertex-output experiment for a captured draw and decode
    the result allocation using the original VDM index and instance bounds.
    All 218 saved draws compiled as separate experiments. The emitted PDS
    and USSE matched the SDK's Windows builders on fixtures. The SDK ARM
    loader relocated five instrumented saved draws and a wrapped-index
    fixture, including biased result pointers.
  - [x] Compile the new SGX capture and render it through the SDK replay
    executable on the remote DevKit. Match all 65,536 bytes of its
    offscreen surface and read three expected post-transform vertices.
  - [x] Render the secondary vertex-texture fixture with the current
    hard-float player and the stock player on `memoryhunter`. Verify
    both bitmap relocations before loading the REP. Six draw steps match
    across 12,533,760 RGBA bytes. The controls yield three distinct
    surfaces, and the three marked secondary draws share one surface
    in both players. Confirm power off.
    `gpu/secondary-vertex-texture-boundary.iM2RpA/witness/paired-replay/expanded/retrieved/verification.json`.
  - [x] Read surfaces after four individual draw steps on the DevKit. The
    first three have distinct 65,536-byte outputs and the last two agree.
    Profile repeated replay through native Razor group 53. The PMON has
    three frames, 18 scene groups, 40,804 counter records and no wrap or
    trace loss.
  - [x] Read depth and stencil after individual draws with the VitaSDK
    player. Verify both draw steps for eight scenes, including the store
    result of a separate load allocation and both DF32M mask values.
    Compare 16 readbacks across six scenes with Sony's player. All
    578,112 bytes match, including the 2× and 4× MSAA sample grids.
  - [x] Replay the texture fixture and read the surface at draws 4, 8 and
    38. The first two readbacks contain the expected PVRTC rows. Draw 38
    matches all 2,088,960 bytes of the captured 960×544 surface.
  - [x] Build a native replay SELF with VitaSDK and render the texture
    fixture through GXM on the DevKit. Draws 4, 8 and 38 match the SDK
    player's readbacks byte for byte. Verify the same readbacks through
    protocol `0x2d000`, along with draw masks, allocation readback and
    switching between two loaded replay slots. Read four post-transform
    positions and match the vertex shader's expected outputs.
  - [x] Replay a native DevKit draw with 32-bit vertex and instance
    streams and an indirect fragment uniform buffer. Keep indices
    65,543–65,545 across three instances when the capture contains only
    the fetched vertex page. IDA verifies both halves of the PDS index
    multiply and the signed DMA and buffer-pointer relocations. Both
    `replay2500.self` and the VitaSDK player match all 2,088,960 bytes
    of the captured color surface and all nine vertex register records
    on `memoryhunter`. The SDK test loads both images into slot 0.
  - [x] Verify stock slot switching for that capture. IDA and two live DBGP
    snapshots show that the old image's slot-1 handles resolved to slot 0
    allocations. This made the stock binder request 4,297,880 bytes for
    the VDM stream and pass a null allocation to `memset`. Compile with
    `--base-replay` to start the alternate handles after the base table
    and retain the same scene and draw ranges. The correct VDM extent is
    1,416 bytes. On `memoryhunter`, both players switch 0 → 1 → 0 and
    match all color-surface bytes and nine alternate vertex records.
  - [x] Match the SDK player's entire color surfaces after draws 193, 195
    and 217 of the saved 218-draw GPU RZR. The first two scenes use 4×
    MSAA with no backing depth allocation.
  - [x] Capture an absolute native frame without a host trigger. The
    production recorder schedules frame 4 and captures 7,566,804 SGX
    bytes on `memoryhunter`. All ten scenes report frame 4. The native
    capture sysmodule is loaded before teardown, returns `0x805a1001`
    after teardown, and the fixture exits zero.
    `gpu/recorder-native-trigger.X4ZY5D/teardown/live/retrieved/native-frame-proof.json`
  - [ ] Verify removal of a registration-only GPU extent with a
    qualifying uniform-buffer descriptor. The live frame-3/frame-13
    pair retained the same referenced 4 KiB page after unregistration.
    IDA confirms that the separate registration lookup requires the
    bound descriptor's bit 16. The fixture's descriptor has that bit clear.
    `gpu/capture-buffer-removal.UI5SBd/native-range-proof.json`
    A corpus scan found no qualifying descriptor among 93 distinct GXP
    programs from standalone files and 31 readable captures.
    `gpu/uniform-descriptor-corpus.rp4x129_/verification.json`
    The detached firmware writer verifies the flag-enabled register and
    remove paths, the emitted extent and page marks. A title with a native
    qualifying descriptor is still needed for the live capture pair.
    `gpu/registered-extent-offline.IDvjAt/firmware-verification.json`
  - [x] Capture native group 53 during repeated rendering by the VitaSDK
    player. Decode five frames, 30 native scene groups and 87,088 counted
    samples with no wrap or PA loss. Produce occupancy and efficiency maps
    from the capture.
  - [x] Reconstruct SDK draw event windows from native counted and
    sampled axes. Compare 1,070 windows and 2,140 inclusive USSE
    averages with the stock x86 routine across four retained M37, M38
    and M41 captures.
    `gpu/sdk-draw-event-windows.rp2xTh/`
  - [x] Compare per-tile occupancy and efficiency with the SDK analyzer on
    the same group-53 captures from both replay executables. Run the native
    fragment-event scanner, selector and metric-series routines, heatmap
    accumulator and PDS time query. The 24 fragment-scene ranges match, as
    do PDS hit counts and times, USSE percentages and ISP flush counts across
    5,752 tile rows. `--tile-heatmap` exports these values and PNG grids.
- [x] Retain the existing DTrace and psp2prof statistical profiling workflows.
- [x] <a id="cpu-instrumentation"></a>Verify CPU Full Instrumentation on a controlled DevKit workload.
  - [x] Implement native PAMP acquisition and stream transfer, PA/TPIU
    deframing, and extraction of saved RZR PFT segments.
  - [x] Decode PTM instructions with OpenCSD and observe call/return pairs
    and cycle counts in a controlled packet fixture.
  - [x] Match a recorded ELF load address and decode real raw and archived
    PTM with exact code. Verify the same 24 timed returns from a matching
    raw/RZR excerpt and 13,126 timed returns across the full saved RZR
    segment. Report the 1,029 incomplete calls separately.
  - [x] <a id="pft-full-buffer"></a>Capture native PAMP PFT on the remote DevKit. Decode the Core 2
    stream using the exact SDK test ELF at its recorded load base. Match
    its 13-call sequence for 101 iterations and recover 1,153 timed
    returns. The trace filled its buffer and reported 160 incomplete
    invocations.
  - [x] Capture a second workload with a native frame limit and decode
    its author-generated PFT RZR with the exact ELF. Recover all five
    calls to `frame_work` and all 2,500 timed returns from `increment`.
  - [x] Capture the installed Mirror's Edge iOS port on the DevKit.
    PFT I-sync packets include guest PCs such as `0x00044188`.
    Decode the Mach-O at its low execution addresses using the
    runtime text read from its high backing mapping. The Play menu
    capture contains 375,325 timed returns from the mapped game code.
    Also verify Function Sampling in the same mapping.
  - [x] Author a native archive for two scheduled DevKit threads. Decode all
    101 main-thread and 100 worker leaves with the embedded runtime code.
    Pair the live `migrate_frame` invocation across cores 1 and 2.
  - [x] Decode native RZR embedded executable and symbol records and accept
    exact ARM Mach-O maps. Open the two-thread DevKit archive in SDK Occam.
  - [x] Author a native RZR from the saved Mirror's Edge Play-menu capture
    with the exact 2,408,448 loaded bytes at `0x4000`. The archive preserves
    all 461 selected PTM slices and recovers the raw trace's 375,325 timed
    returns and per-address cycle totals. Mark the Mach-O headers, data
    sections and jump tables as data, and preserve all 572 ARM import stub
    labels. Stock Occam 3.60.0.5 exports matching XML and SQLite function
    records and retains the baseline call counts on every address. Giving
    these stub labels a nonzero function body size drops one stock
    call-graph fragment. The writer keeps their body size zero.
    A current offline decode recovers 375,327 timed returns from the
    same archive. The two additional returns occur immediately before
    interrupts and account for 30 and 3 cycles. Both return packets
    also decode in their individual core-2 slices.
    `offline-parity-declaration-and-modifier-families.ptr6jj/{low-va-pft-verification,low-va-recovered-returns}.json`
    The current packed and forced-text transports produce the same
    1,052,485-byte call-profile report for all 461 slices. The
    measured runs took 14.76 seconds and 20.12 seconds, respectively.
    `offline-parity-legacy-pft.AYRzU1/pft-transport-verification.json`
    Re-authoring from the retained PAMP dump and exact captured
    Mach-O text preserves all 461 PTM headers and payloads, symbol
    entries and instruction ranges. The decoded call profile matches
    apart from the file offset of the identical embedded code region.
    `offline-parity-rzr-roundtrip.VWwYhi/rzr-roundtrip-verification.json`
    Public XML and SQLite exports of the re-authored archive contain
    the same rows in all 17 tables. The `FunctionRecord` and `Syscall`
    row order differs. All 466 scheduler bars match their raw PAMP
    intervals and stop reasons, including 453 Wait and 13 Preempted
    bars. The retained archive had labeled all 466 stops Preempted.
    `offline-parity-native-export.oHhkT7/export-verification.json`
    `offline-parity-native-export.oHhkT7/raw-scheduler-stop-reasons.json`
  - [x] Verify Thumb-2 waypoint instruction coverage. In the saved Mirror's
    Edge trace, the waypoint at `0x17b0c` points to the second halfword of
    the instruction at `0x17b0a`. IDA shows that stock Occam recognizes
    the containing instruction. The patched OpenCSD bridge reports the
    seven executed instructions from `0x17af4` through `0x17b0a` and the
    interrupt resume address `0x17b0e`. This replaces a false 898,346-
    instruction walk. Verify identical function counts and per-address
    cycle totals on the raw PTM and the RZR. The bridge excludes unresolved
    waypoint walks from instruction counts and saved ISA ranges.
  - [x] Decode the timed returns from all 67 expected leaf calls in a fixture
    on cores 0 and 2. The main thread makes 32 calls, its fiber makes 10,
    and the ULT on a worker thread makes 25.
  - [x] Capture kernel PFT with the native PAMP service and verify executable
    trace on all four cores, including core 3. Four pinned kernel workers
    complete 31, 33, 35 and 37 known calls. The raw PTM and authored RZR
    recover all 136 timed returns and agree on each cycle count using the
    exact loaded code. Independent PMU measurements of the call brackets
    are 13–20 cycles larger per call. A separate migration between cores 1
    and 2 preserves the call pairing and leaves the total unknown when
    a cycle interval is missing.
    Running the current decoder on the archive gives the same 136 pairs
    and cycle counts with all cores selected or each core selected alone.
    Two core-2 returns count 4,175 cycles. The earlier 4,174 values
    omitted the counted timestamp cycle between the call branch and
    the first callee instruction range. The raw PTM reproduces all 35
    current core-2 timings.
    `offline-parity-fixture-controls.2QGXSb/four-core-pft-verification.json`
    `cpu/pft-four-core-cycle-audit.yjMoJr/verification.json`
- [x] Verify native CPU events and marker counters.
  - [x] Check scheduling, thread priority and paired syscall entry/exit on
    real raw traces. Import saved scheduling, priority and syscall spans
    from native RZR.
  - [x] Resolve the argument and return-value layout in saved RZR syscalls
    and export the 1,249 saved syscall rows from a real native capture.
  - [x] Decode nested libperf thread and fiber marker packets and hardware
    counter readings at thread marker boundaries in format fixtures.
  - [x] Decode saved thread and fiber marker records, their nesting, cycle
    totals and hardware counter deltas. Exercise the DLL's native thread
    marker writers offline. Import saved fiber and ULT intervals in fixtures.
  - [x] Decode a live fiber run and two ULT runs around a yield. Export all
    three intervals and the four nested marker bars from the native RZR.
    The PMU marker reports the same 32 increments as the fixture's direct
    PMU read. SDK Occam exports all three intervals and four marker bars
    to SQLite. Its XML includes the fiber interval, ULT identity and
    markers. The nested XML visitor skips the loaded ULT interval list
    because the Ult node's child gate returns zero. The CLI
    `--xml-stock-context-bars` reproduces that layout when requested.
    Default XML and SQLite preserve the intervals. Both native exports
    supply the 15 incident definitions when the title has typed contexts.
- [ ] Complete native RZR import and Occam capture/export workflows.
  - [x] Read CPU and GPU RZR files, including their compressed chunk stores.
  - [x] Convert CPU schema-5 XML and SQLite data in both directions and compare
    all data rows with both official sample pairs.
  - [x] Convert SDK schema-8 XML and SQLite. Preserve all rows across both
    formats, including CPU clock rate, warning definitions and warnings.
    Verify 2,961 rows from a stock four-core export and 2,430 rows from a
    stock framed PFT database.
  - [x] Export scheduling, priorities and syscalls from a real native CPU
    RZR to XML and SQLite.
  - [x] Author syscall intervals from paired PA entries and exits. Verify
    both core indexes, NIDs, the first return register and four argument
    registers against the five DevKit events. Stock Occam's SQLite and XML
    exports agree with the Linux tables for all five syscall bars.
  - [x] Export the completed calls from the full saved RZR PFT segment as a
    native-schema FunctionRecord tree. Preserve per-invocation cycles in JSONL.
  - [x] Export fiber and ULT spans, nested marker intervals, and their PMU
    counter deltas. Recompute all 48 aggregate rows of the SDK's
    PFTUserMarkers export from its original bars and scheduling records.
  - [x] Import the native process object-name catalog. Stock Occam exports
    this catalog as KernelObject, including labels for ULT addresses. Five
    native RZRs match all 71 stock process, object ID and name tuples.
    Typed context intervals establish fiber and ULT identities.
  - [x] Import Function Sampling hit maps. Verify all 65 addresses and
    984,405 hits in both exports, with seven functions resolved using the
    saved capture's matching ELF and raw module records.
  - [x] Capture live Function Sampling with native mode 6. Decode 56
    sampled addresses and 244,136 hits in a 750 ms DevKit window.
  - [x] <a id="title-start-stop"></a>Listen for the title's start and stop calls, and stop after a
    frame count. The DevKit fixture stopped on its explicit stop call
    and in a separate run on sync five, closing four complete frames.
  - [x] Capture and export Occam's optional first and last screenshots.
    On `memoryhunter`, match the fixture's red start and blue end at
    every RGB pixel in both 960×544 images. The wire log puts both VCP
    reads outside the PAMP trace interval. Store both images in native RZR
    and extract them as PNG. The SDK's original screenshot reader and
    writer match all 4,177,988 archive bytes. Verify DevKit power off.
  - [x] Author native Function Sampling and single-thread PFT RZR from
    PAMP captures. Open both formats with SDK Occam. Export the Function
    Sampling RZR through the SDK to XML and SQLite. Match all 56
    sampled address and count pairs in both exports to the native PA input.
  - [x] Build a hierarchy for the framed single-core capture in SDK Occam.
    Use recorded scheduling and packet timestamps to save PTM and include the
    executable's named import stubs. SDK XML and SQLite contain all five
    `frame_work` calls and their 2,500 nested `increment` calls without a
    thread-bar or missing-root error.
  - [x] Match timing attribution on both framed DevKit traces. Preserve
    timing at each executed branch so intervening timestamp deltas go to
    the active function. Occam and OpenCSD agree on all eight shared
    `frame_work` durations and the per-frame cycle sums for their 4,000
    `increment` calls. Both report 25 ULT leaf returns and 216 cycles.
  - [x] Verify SDK hierarchy coverage on every core. Write EXEM instruction
    ranges from the executable's ARM, Thumb and data metadata. This fixes
    the false Thumb branch to `0x024299d8` in the earlier ARM capture.
    Occam exports 31, 33, 35 and 37 calls from the synchronized four-core
    ARM run. A second live run uses ARM callers, Thumb leaves and mapped
    literal data. Raw and RZR decoding agree on all 136 invocation times.
    Occam matches the per-core totals of 2,174, 2,314, 2,454 and 2,594
    cycles, and the earlier framed capture retains all 2,500 leaf calls
    and their timing. Mach-O instruction maps are covered by a fixture.
  - [x] Project the stock hierarchy for 136 immediate ARM-to-Thumb
    calls in the retained four-core capture. Match each captured caller,
    all four stock per-thread counts and PA totals, and the digest of
    all 2,584 measured call-history records.
    `cpu/pft-arm-thumb-stock.Z0gFJJ/verification.json`
  - [x] Project ordinary ARM-to-ARM calls in the retained sequential
    capture. The stock shared-start boundary leaves 37 calls under
    `pft_probe_burst` with 154,438 inclusive and exclusive PA ticks.
    The concurrent capture matches all 136 stock calls, including five
    IRQ-bearing leaves whose optional durations come from the recorded
    PTM endpoints and scheduler runs. Both measured histories are unchanged.
    `cpu/pft-arm-direct-stock.422cSe/verification.json`
    `cpu/pft-irq-stock-accounting.HIrSDC/verification.json`
  - [x] Recover the complete parent and three children of a gated ARM
    fixture. The middle leaf carries ten recorded IRQs across three
    scheduler runs. Stock XML and SQLite match 3,292,686 inclusive and
    148 exclusive PA ticks for the parent. Both stock interrupt fields
    report ten for the parent, while its measured direct IRQ count is zero.
    All 14,361 measured records are byte-identical with projection enabled.
    `cpu/pft-nested-irq-witness.0TX5bY/native/verification.json`
  - [x] Match stock timings with IRQs in two direct children of one
    complete gated ARM parent. The children carry two and three observed
    IRQs and respectively own 104,040 and 117,051 off-core PA ticks.
    Stock XML and SQLite match the three rows, including 816,861 inclusive
    and 131 exclusive PA ticks for the parent. All 14,291 measured records
    are byte-identical with projection enabled.
    `cpu/pft-two-irq-witness.DYguqw/native/verification.json`
  - [x] Match all four stock rows for a complete grandparent, parent and
    two IRQ-bearing leaves. The grandparent reports 829,682 inclusive and
    115 exclusive PA ticks. The parent reports 829,567 and 48. The two
    enclosing calls share the same 174,432 off-core ticks from the leaves.
    All 14,255 measured records are byte-identical with projection enabled.
    `cpu/pft-irq-grandparent-witness.fpObCK/native/verification.json`
  - [x] Match the enclosing hierarchy of six complete marked clock
    switches during scheduled waits. Independently sum the counted PTM
    edges and scheduler runs, excluding only the syscall handler's
    remaining on-core time after removing gaps. Match the stock parent
    totals of 1,569,368 inclusive and 729 exclusive PA ticks, all three
    child rows and all six independently marked rate transitions. The
    18,002 measured records are byte-identical with projection enabled.
    `cpu/pft-mixed-rate-parent.7gec6C/verification.json`
  - [x] Verify leaf timing in the native thread, fiber and ULT workload.
    Export separate views of the same captured threads so Occam's
    shared-start cutoff leaves the earlier fiber calls visible. The stock
    and Linux totals agree for the 32 main-thread calls (616 cycles),
    10 fiber calls (102 cycles) and 25 ULT calls (216 cycles).
  - [x] Verify elapsed core cycles across an unmapped ULT call. Recover
    5,669 cycles for the saved `sceUltUlthreadYield` from its call to the
    packet branching to the expected resume address. Sony's decoded
    entry and exit give the same elapsed time. The stock call graph
    subtracts 536 cycles of ULT execution to report 5,133.
  - [x] Verify saved ancestor returns after a fiber stack restore. In a
    fresh DevKit trace, 15 runtime module maps increase decoded coverage
    from 1,049 to 13,046 instructions. Two explicit return targets preserve
    previously lost caller frames. The ULT yield completes with 5,414
    elapsed cycles, matching the stock analyzer's entry and exit. Occam
    exports 4,930 after subtracting 484 cycles from the ULT bar.
    Skipped child frames are recorded as incomplete.
  - [x] Reconstruct suspended stacks for alternating fibers on one OS
    thread. The DevKit fixture uses the same code and continuation PC for
    both fibers. The decoder recovers both `fiber_work` invocations and
    their respective three and five leaf calls. Verify the work durations
    of 1,725 and 1,000 active cycles from the PTM packets. XML and SQLite
    retain separate fiber owners. The stock Occam export groups the same
    capture under the OS thread and reports different invocation times.
  - [x] Reconstruct one fiber across different OS threads and cores with
    overlapping PTM segments. Verify a Core 0 → 1 handoff and a Core 0 →
    1 → 0 round trip. The same invocation retains its 5 and 8 leaf calls
    respectively. Raw PTM sums confirm 1,174 and 1,948 active cycles,
    preserved by the XML and SQLite exports. Selecting Core 0 alone
    leaves the round-trip invocation incomplete. SDK Occam exports the
    round trip with one dropped call-graph fragment warning and groups the
    leaves under their OS threads.
  - [x] Reconstruct suspended ULT stacks. Two ULTs yield and resume at
    the same PC. Recover both `ult_work` invocations and their three
    and five leaf calls. Verify active times of 2,012 and 1,240 cycles
    from the PTM packets and export both ULT identities. The SceUlt
    worker emits switch-out after taking over the stack, so the decoder
    uses the transfer branch as the end of active ULT execution.
  - [x] Preserve ULT resumes when authoring RZR clips. In a two-worker
    SDK runtime, retain the trace restart before the first timestamp so
    a periodic sync cannot discard an intervening continuation. Restore
    all 16 worker-thread handoffs, all 17 leaf calls, and one completed
    `ult_work` invocation with 18,402 active cycles. Stock Occam opens
    and exports the RZR, reporting two OS-thread function records and
    16 leaf calls for this fixture.
  - [x] Verify a native ULT waiting in `sceUltSemaphoreAcquire` and
    woken by another OS thread. Decode 8,369,571 blocked PA ticks and
    14,265 ticks from wakeup to resume. Retain the same acquire
    invocation and its 4,745 active cycles. Linux and SDK Occam export
    the same wait and resume bars. A removed PA block prevents
    pairing the wait and resume across the loss boundary.
  - [x] Recover observed active cycles with the LibKernel code map
    omitted from that capture. Sum the packet deltas before and
    after suspension to recover the original 4,745 acquire cycles
    and 5,081 caller cycles. XML and SQLite retain inclusive time and
    leave exclusive time unknown where the code was unavailable.
  - [x] Preserve observed calls into unmapped code when the target and
    return are proven by the caller and PTM. Withhold the leaf code
    from the saved four-core mixed-ISA capture and recover all
    136 call/return pairs and their original elapsed cycle counts.
    In the saved migrating workload, preserve all 2,500 nested
    `increment` calls under `frame_work` and recover all 2,500 matching elapsed
    cycle counts in the current decoder.
    A fresh ULT wait trace from `memoryhunter` preserves all six leaf
    calls, their ancestry and all six elapsed cycle counts with the 20-byte
    leaf body omitted. The raw packets also recover 227 caller self cycles
    across the recorded wait and resume. A second retained trace recovers
    241 caller self cycles, matching full maps and stock Occam.
    Full-map XML and SQLite assign all six calls to the ULT. The trace
    has two before wait and four after resume.
  - [x] Restore the sixth wait and its enclosing call in the first
    mixed-clock capture. The captured Thumb veneer and two explicit
    return packets establish the original continuation across adjacent
    same-owner scheduler runs. Match all six scoped stock invocation
    counts and the five observed syscall counts, with active cycles
    unset for both recovered calls. The after-wait leaf keeps its
    measured cycles and regains its original parent.
    `cpu/pft-unmapped-ancestry.RAnSaZ/verification.json`
  - [x] Convert PFT invocation cycles within marked 333 and 444 MHz
    phases to the PA clock. The `memoryhunter` fixture witnesses
    333 → 444 → 333 MHz and restores 333 MHz. Decode all 48 leaf
    call pairs and establish the clock for 47. XML and SQLite agree
    on 528,407 PA ticks from the first 16 calls and 435,787 PA ticks
    from the 16 calls at 444 MHz. Both leave time unset for the
    call wrapping the transitions and for the last phase's aggregate,
    which includes one call interrupted by unmapped exception code.
  - [x] Estimate clocks in unmarked captures using matching adjacent
    PTM timestamp intervals inside one thread run. Hide the native
    user markers from the 333 → 444 → 333 MHz trace, then compare
    the result with the title's recorded clock witness. Recover
    all 48 leaf call pairs and infer the correct rate for 46.
    Leave the exception, the nearby gap and the mixed-rate wrapper
    untimed. Both opt-in schema-8 exports carry the estimate warning
    and report the same function times.
  - [x] Run unmodified `PSP2Occam.exe` and `PSP2Razor.dll` 3.60.0.5
    on a copy with the three clock marker records removed. Preserve
    the three PTM segments, PA timing, scheduler records and original
    executable mappings. Stock Occam accepts the copy and matches
    528,407 ticks for 16 initial 333 MHz calls. The original mapping
    classifies the clock getter's runtime return instruction as
    data. The stock analysis drops three call-graph fragments and
    omits both later probes from XML and SQLite. The reported wrapper
    time of 1,738,655 ticks is below the 4,796,057 ticks already
    accounted for by clean scheduled intervals inside its phases.
  - [x] Verify stock 444 MHz scaling on the same unmarked trace after
    correcting six loader-written import stubs' ISA records.
    Keep the executable bytes, symbols, PTM, PA timing and scheduler
    data unchanged. Stock XML and SQLite agree on all 48 leaf calls.
    The initial 333 MHz phase matches 528,407 cycles and PA ticks.
    At 444 MHz the 16 calls use 581,050 cycles and export 435,788 PA
    ticks, rounding 581,050 × 3/4 to the nearest whole tick.
    The final 333 MHz aggregate is 642,343 ticks. The reference
    has 594,254 cycles from 15 fully observed calls and 48,089
    elapsed ticks for the interrupted call, calculated from its
    complete leading and trailing PTM timestamp anchors.
    The cross-rate wrapper reports 4,934,991 ticks. The exact active
    time spanning the transitions remains unverified.
  - [x] Re-author the same capture with the runtime import-stub ISA
    fix in `rzr_write.py`. Use the recorded executable bytes to
    classify validated ARM import stubs. Remove the clock markers
    from the new archive and verify that stock XML and SQLite
    reproduce the same four function records and durations with
    zero dropped call-graph warnings.
  - [x] Recover exact elapsed PA time for an interrupted call with
    two-sided endpoint anchors. The recorded 333 MHz leaf's entry
    and return are 48,089 PA ticks apart, including the interrupt.
    Keep the active cycle fields and the XML and SQLite active times
    unset. Verify that an unmarked trace and the mixed-rate wrapper
    produce no anchored interval.
  - [x] Place the previously unresolved entry of a mixed-rate call
    using a continuously counted exception in its timestamp bracket.
    Both hardware stamps fall inside one scheduled 333 MHz run.
    Their 11,839 PA ticks equal the raw packet cycle sum, including
    the exception. Combined with the bounded return at 444 MHz, the
    call spans 6,881,149–6,881,150 elapsed PA ticks.
    `cpu/pft-endpoint-reconciliation.gqU31K/verification.json`
  - [x] Recover the uniquely placed 21-bit Gray stamp after a native
    trace restart. The owned scheduler run and adjacent full stamp
    constrain it to one PA tick. Counted packets on both sides of the
    return follow the restart. The call spans 10,826,331–10,826,332
    elapsed PA ticks, with measured cycles and stock graph preserved.
    `cpu/pft-endpoint-reconciliation.gqU31K/restart-verification.json`
  - [x] Pair the mixed-rate wrapper across both scheduling gaps using
    the recorded ScePerf and SceLibKernel text maps. Verify its original
    call and the explicit return to `0x8107e0ae` at segment 2 offset
    138,806. The entry's trailing cycle delta crosses two packet gaps,
    and the return has only a preceding timestamp. Both endpoints
    fall outside the native clock-marker intervals.
  - [x] Capture loaded executable mappings with PAMP and embed them in
    the native RZR. On `memoryhunter`, verify all 926,924 bytes across
    13 regions. Preserve the same PTM and PA events as the app-only
    archive and recover the wrapper's return and all 48 leaf returns
    from the embedded code. Stock Occam reads the authored archive
    and its XML and SQLite exports agree on the four probe functions.
  - [x] Carry independent PA endpoint anchors across scheduler runs
    and CPU clock changes. On `memoryhunter`, pair all 24 fixture calls
    and verify 13 elapsed intervals against their raw PTM packets.
    Eleven run at 333 MHz at both ends. Two enter at 333 MHz and
    return at 444 MHz. Both include time off the CPU. Enabling the
    elapsed measurements preserves the call history and active times
    in the Linux XML and SQLite exports. Stock Occam opens the RZR
    and exports 12 calls to each probe in both formats.
  - [x] Recover independent PA endpoints from agreeing PTM clock samples
    without using clock markers. Re-decode the saved DevKit capture and
    match both 333-to-444 MHz elapsed timings, 10,927,411 and 10,536,861
    PA ticks, to the packet calculation. The Linux XML and SQLite files
    match byte for byte with elapsed timing disabled. In a fresh run
    with two unmarked clock switches, the first call retains 8,389,724
    active cycles. Its return fits two PA counter ticks, and the second
    call's return overlaps a native clock request. Elapsed timing stays
    unknown for both. Verify 333 MHz restoration and DevKit power off.
  - [x] Initialize the fiber decoder using the archived slice's sync
    timestamp. Re-decode the saved single-thread fiber and cross-core
    fiber and ULT captures and match their verified cycle counts.
  - [x] Recover elapsed core cycles through recorded PTM waypoint updates
    and exceptions within one OS-thread run. Verify the return targets and
    sum the raw cycle deltas independently in two archived captures and a
    fresh `memoryhunter` capture with 13 runtime code maps. This recovers
    64 archived and 42 fresh measurements. Call pairing and active cycle
    values agree with the previous decoder.
  - [x] Recover active function time through a recorded exception entry
    and resume branch in one scheduled run. On `memoryhunter`, verify
    all 36 nonblocking syscalls and their 36 wrappers against raw PTM.
    Linux and stock Occam XML and SQLite agree on 838 inclusive and
    exclusive ticks for the getter and 1,697 inclusive and 859 exclusive
    ticks for the wrapper. All four exports agree on 36 nonblocking and
    six blocking syscall counts, and two interrupts in the blocking probe.
  - [x] Recover active time across scheduler slices during blocking
    syscalls. Use the same thread's native syscall interval and exact
    PTM entry and resume branches. The saved 333 MHz run yields 424
    active cycles across six waits. Reproduce stock Occam's 405 ticks
    from its clock heuristic, which scales two resume fragments at
    444 MHz. In a fresh `memoryhunter` run, independently add PTM cycle
    deltas for six waits migrating between cores 0 and 1 (340 active
    cycles) and six worker waits on core 2 (400). One migration includes
    a kernel-only slice with a partial first timestamp. Use its native
    RZR timebase to preserve the invocation through that slice.
    Linux XML and SQLite export six migrating delay calls and 340 active
    ticks. Stock Occam opens the same RZR and exports five delay calls.
  - [x] Export exact active time when a blocked invocation has a recorded
    clock rate on each side. On `memoryhunter`, a controller thread changed
    the clock while the profiled thread waited on a semaphore. Verify all
    six 333/444 MHz transitions with PTM timestamp intervals and sum each
    invocation's active packet counts. Linux XML and SQLite export 758
    inclusive and 381 exclusive PA ticks across the six semaphore calls.
    The raw totals are 3,033 and 1,526 quarter ticks. The fixture restored
    the original 333 MHz setting after the run.
  - [x] Estimate active time for unmarked fragments on either side of a
    blocking syscall. Use completed native clock requests to bound rate
    changes and corroborate each rate with adjacent PTM timestamps in
    the owning run. Ignoring title markers, the saved capture matches
    all six marked semaphore timings and their six wrappers. A fresh
    marker-free run on `memoryhunter` yields 842 inclusive and 451
    exclusive PA ticks across six semaphore calls. Independent packet
    sums match both opt-in schema-8 exports, including their warning.
    The saved early wakeup during a clock setter retains its raw cycles
    with time unset.
  - [x] Estimate unmarked active time for calls with handlers inside one
    scheduled run. Use complete raw core counts to calibrate the clock,
    and require matching timestamp intervals on both sides of a normal
    restart outside active execution. The archived 36 getters and their
    36 wrappers match stock Occam XML and SQLite. On `memoryhunter`, a
    marker-free run produces another 36 getters and 36 wrappers with
    packet-verified active counts and corroborating clock samples.
  - [x] Recover active cycles across recorded IRQ preemption. On
    `memoryhunter`, verify all four timer-driven probes across eight
    scheduler gaps. Sum the raw counted user intervals and verify all
    12,181,536 ticks in both XML and SQLite. This includes a call first
    observed in a partial slice and an IRQ immediately after a counted
    branch without a waypoint update. The saved mixed-clock wrapper
    also recovers its previously missing 281,867 active cycles across
    three slices. All six wrapper invocations have times in both exports.
  - [x] Bound the first RZR slice after a per-core packet gap by its
    retained PTM timestamp when the gap hides the schedule-in boundary.
    The regression checks that the peer core and later scheduled run
    keep their original boundaries.
  - [x] Preserve PTM for threads still scheduled at capture stop. Mark
    the stop incident Unknown and bound the slice by the observed
    scheduler trace. Re-author the saved three-core capture and recover
    three final slices while retaining the three previously saved slices
    byte for byte. The SDK's EOF branch emits the same three scheduler
    bars in an x86 harness. In a fresh timed-stop run on `memoryhunter`,
    verify 7, 11 and 13 leaf returns on cores 0, 1 and 2. The 24 worker
    returns occur in open scheduler runs. Raw packet sums are 20, 64 and
    72 cycles, matching both the XML and SQLite exports.
  - [x] Verify the SDK’s multicore hierarchy cutoff independently of RZR
    authoring. The native routine at `0x103EDED0` takes the maximum of
    the first PTM timestamp on each participating core. The branch
    filter rejects ticks before that bound. Run both routines in an x86
    harness against the saved segment headers and compare the stock XML
    with current Linux decoding of the same RZRs. Stock exports 3
    migrated frame calls and 37 sequential kernel leaf calls. Linux
    recovers 5 and 136 respectively.
  - [x] Preserve native PFT loss boundaries in RZR. A controlled removal
    of one PA block during a migration emits the SDK's stack-reset flag
    for the last slice of each affected thread. The decoder ends its
    unfinished calls at the discontinuity and keeps verified returns
    before and after it.
  - [x] Verify recovery from native midstream PTM overflow. The saved
    `memoryhunter` clock fixture reports 850 overflow-recovery packets
    on core 0. Keep all 850 when reliable clocks bracket them in one
    scheduled run. The RZR retains 1,443,476 PTM bytes, up from 577,063.
    Match all three stored slices to the raw packet bytes, and verify
    that none of the 1,079 cycle-counted returns spans a reported loss.
  - [x] Keep parked fiber and ULT stacks within their native PFT stream.
    Author separate stream descriptors on either side of the verified
    PA block-loss fixture. Run the SDK descriptor reader and data-set
    selector against the authored headers in an x86 harness. The saved
    round-trip fiber and migrating ULT controls retain 1,948 and 18,402
    active cycles. Splitting their recorded PTM into independent streams
    leaves each parent incomplete and retains all 8 fiber and 17 ULT leaf
    returns with their original cycle totals and packet bytes.
  - [x] Decode archived PFT across an actual runtime mapping replacement.
    Load two PRXs into the same address at `0x810b4000` on `memoryhunter`.
    Verify distinct VELF fingerprints and read both executable versions
    from the stopped process. Use same-capture PA markers to select
    seven complete scheduler slices per image and recover all 147
    expected returns in each window under the correct symbol. Keep
    calls and executable identities separate across the transition.
    `cpu/pft-map-reuse-live.Oec4ZY/retrieved/verification.json`
  - [x] Export the two verified PFT image windows to XML and SQLite.
    Preserve the original shared address with the correct EXEM and
    function name in each export. Both formats match 147 scoped calls
    per window. The stock schema keys the function catalog by address,
    so the two image versions use separate exports.
    `cpu/occam-map-window-export.T6sAwx/verified-window-exports.json`
  - [x] Build the PFT map from explicit marker and executable snapshot pairs.
    Match raw PA begin/end, PTM bytes, scheduler intervals and 14 executable
    regions per window. Reproduce the prior version 2 call history byte for
    byte and match both XML and SQLite exports through direct decoding.
    A range inside the first map selects 18 calls and 131 PA ticks.
    `cpu/occam-map-workflow.OqqRMS/verification.json`
  - [x] Export timestamps with verified PA anchors. The saved core-1
    kernel-only slice has compressed timestamps that reconstruct as
    10,553,846,705 and 10,553,846,728 ticks from its archived anchor.
    Verify both values against the packet bytes and the full event
    export. A controlled overflow case exports a null timestamp for
    the unanchored fragment and resumes at the next full clock.
  - [x] Route CPU bookmarks into the second PAMP buffer. On `memoryhunter`,
    retain all 20 injected bookmarks and scheduler records after the
    primary ring wraps. The firmware rejects reads of either buffer
    during capture with `0x28004`. In a two-core PFT workload, the
    independent event buffer preserves 319 paired syscalls in both runs.
    Linux recovers all 262,144 expected timed leaf returns in the
    unwrapped run and 130,513 from the retained part of the 1 MiB ring.
  - [x] Seed the native RZR slice clock before its counted prefix when
    joining the two buffers. Preserve the hardware timestamps and verify
    that every Linux function count and cycle total survives authoring.
    Stock Occam 3.60.0.5 exports both captures to XML and SQLite without
    thread-bar association errors. It reports 260,096 and 128,963 leaf
    calls respectively. Record the counts from both decoders separately.
  - [ ] Verify complete function ancestry and attributed timing across
    interrupted calls and fiber/ULT transitions. Exact attribution
    across missing PTM packets remains incomplete.
    The exact frequency-change point inside an unmarked timestamp
    interval remains unknown.
    - [x] Verify a fiber call across interrupts and two OS-thread
      transfers on `memoryhunter`. Preserve all three interrupted leaf
      calls and their parent across core 0 → 1 → 0. Independently sum
      the counted PTM packets across 42 handlers and seven scheduler
      gaps. XML and SQLite agree on 9,400,417 inclusive and 224 exclusive
      cycles for the parent under its fiber ID. Omitting core 1 leaves
      the invocation incomplete.
    - [x] Verify two ULT calls with a syscall before and after each
      yield. On `memoryhunter`, verify all four clock probes and both
      parent calls against the raw PTM packets. XML and SQLite assign
      2,130 and 1,357 active cycles to the original ULTs. Saved OS-thread
      interrupt and ULT wait captures preserve all 233 previously
      measured cycle counts.
    - [x] Preserve the native PFT timestamp clock-change bit in raw and
      RZR event output. Verify with a flagged timestamp fixture that
      counters and absolute timestamps survive, and that constant-rate
      timing resumes only in a later corroborated interval. On
      `memoryhunter`, an ISB-heavy 333 → 444 → 333 MHz run produces
      290,315 timestamp packets with the bit clear. Compare complete
      timestamp deltas and counted cycles in all three steady phases.
      The return to 333 MHz has 382 PA ticks between the adjacent
      corroborated rate intervals, with 152 counted cycles and no
      decoder gap in that window. The rate split stays unknown.
      Stock Razor's disassembly shows that its rate estimate changes
      after drift exceeds ten PA ticks.
- [x] <a id="gdb-bridge"></a>Implement a GDB bridge over the existing DBGP transport. Verify an
  attach, thread and module enumeration, register and memory inspection,
  Thumb single-step, software breakpoint, hardware watchpoint, and clean
  detach on a known DevKit process.
- [x] <a id="entry-stop"></a>Start a SELF suspended at entry using the AppMgr form of native
  LOADP create-only. IDA confirms the SDK's `0x03` request flags. On
  `memoryhunter`, GDB 15.2 reads the same entry PC as LOADP and the
  fixture's heartbeat starts after detach. The bare-process request
  returns `0x30083` on this firmware configuration.
- [x] Verify GDB continue through a startup software breakpoint after
  create-only. The RSP client receives the native Thumb stop at the
  relocated address with the expected argument. Remove the point,
  single-step and detach. The fixture reaches its expected value of 140.
  Capstone is needed for the software step. Confirm power off.
  `debug/pre-main-breakpoint.31Tn8S/retrieved/verification.json`
- [x] Override main-thread launch priority and stack size. Observe an
  initial and current priority of 123 and a 393,216-byte stack. Match
  both launch PCs to an independent DBGP register read and the initial
  SP to the stack upper bound. Resume the process and confirm power off.
  `debug/loadp-thread-controls.rMVqCt/retrieved/verification.json`
- [x] Verify live stop-reply formatting in host tests. The GDB bridge
  uses the core reader's signal mapping for undefined instructions,
  aborts and division by zero. Title-triggered PAMP ignores AppMgr
  lifecycle notices and still handles debugger stop and exit records.
- [x] Implement child-process entry handoff in the GDB bridge. Verify the
  attach bit `0x2` on `memoryhunter`, match native stop code `0x10001`
  and the startup PC on a LOADP create-only fixture, and confirm that
  enabling child-load and AppMgr follow together preserves AppMgr
  replacement behavior. Host tests exercise the child PID handoff and
  reject ordinary starts. `debug/child-load-stop.9bWEBX/bridge-live/retrieved/`
- [ ] Witness an actual child-process launch held by `0x2`, then continue
  it through GDB. The SDK test fixture's `sceTestCreateProcessForUser`
  import (`0x1f8a6139`) was unresolved on the tested configuration.
  The audited public title headers expose `sceAppMgrLoadExec` with
  replacement semantics under `0x4`. The host create-only witness has an
  unspecified parent. `debug/child-load-public-boundary.1wdpvc/verification.json`
  An archive audit checks 905 LOADP creation notices across 515 logs.
  Seventy name a non-kernel parent PID. Thirteen preserve an earlier
  parent exit, including the recorded AppMgr replacement. The other
  57 lack a matching host launch for the parent in their logs. A
  qualifying owned child-entry hold still needs a live witness.
  `offline-parity-native-parentage.76zS2b/archived-native-parentage.json`
- [x] Expose the native DBGP `20/21` manual-suspend snapshot in GDB.
  On `memoryhunter`, match both suspended thread IDs and PCs to an
  independent `30/02` thread snapshot after Ctrl-C. Keep the native
  unsuspended-thread count. IDA shows 3.65 writes the corresponding
  IDs into its work buffer, so a nonzero count can arrive without IDs.
  `debug/child-load-stop.9bWEBX/suspend-live/retrieved/suspend-proof.json`
- [x] Verify selective continue, thread-specific breakpoints and sparse
  byte masks on `memoryhunter`. One worker advances 138 → 200 while its
  peer stays at 138. Both advance on process-wide continue. Native
  watchpoint `0x25` yields the matching ID and full stop snapshot. Read
  the original Thumb halfword `0xf640` for a thread-bound breakpoint and
  verify repeat native auto-skip. Match four SDK thread records and the
  explicit PID lookup. `debug/live-debug-offline.UVuZko/live/retrieved/verification-live.json`
- [x] Verify native module/library metadata and caller-owned buffers on
  `memoryhunter`. Enumerate 56 libraries with exports, restore four bytes
  of fixture-owned data and two register slots, then resume and unload
  the PRX. A prior syscall-wait attempt exposed a separate resume failure.
  The verified register write uses a confirmed user-mode breakpoint stop.
  `debug/live-debug-offline.UVuZko/resource-user-stop/live/retrieved/verification-live.json`
- [x] Verify the stopped-process resource snapshot and source stepping
  in GNU GDB on `memoryhunter`. Read two threads, 56 libraries, four
  memory blocks, 13 modules and 42 object groups. At the exact fixture
  ELF's line 15, `step` enters line 8, `next` reaches line 9, and
  `finish` returns to line 15. The title reports the expected value 23.
  `debug/live-debug-offline.UVuZko/source-step/witness-retry/retrieved/verification-live.json`
- [x] Verify the native debugger's writable tool-memory allocation on
  `memoryhunter`. Allocate 1 MiB in the attached fixture, write and read
  back four bytes, restore the original zero bytes and resume. The
  native exported memory-block list has no row for the allocation.
  `debug/live-debug-offline.UVuZko/data-page/live/retrieved/verification-live.json`
- [ ] Verify two simultaneous owned processes for the multiprocess GDB
  bridge. The host tests use distinct PIDs and overlapping native TIDs.
  On the DevKit, normal background launches with distinct app0 identities
  still replace the first fixture before the second becomes available.
  `debug/live-debug-offline.UVuZko/multi-app0/live/retrieved/`
  The ordinary bare spawn of a separate stock-compiled SELF returns
  LOADP `0x30083` with detail `0x80010058`. The first stock title
  stays available and exits normally. This run supplies no second PID.
  `debug/stock-ordinary-bare-spawn.9BX9s2/live/retrieved/verification.json`
  A later live create-only run succeeds for the second title and reports
  it debug-suspended. The target removes the first title before reporting
  the second creation. RDRFP `stat sd0:/` returns `0x1200d` in the same
  boot. The fixture is cleaned up and the CP confirms the kit is off.
  `live-remote-acceptance.NLHa7J/verification.json`
- [x] Run both inferiors through the production GDB bridge CLI. GNU GDB
  15.1 uses extended-remote against a simulated DBGP device reached
  through the length-prefixed Unix control socket. All 139 requests
  complete. Identical native TIDs retain distinct memory reads, the
  stop PC belongs to the second inferior, and both detach.
  `debug/multiprocess-public-cli.ByTe9z/verification.json`
- [x] Match the SDK memory-block and ordinary thread-info fields.
  The stock converter matches all 11 retained memory-block records
  and every scalar slot in the paired thread records. The named
  scheduler state, inside-syscall bit and all 19 SDK wait names retain
  their original wire values. Ordinary wait fixtures verify both
  condition-reacquisition paths and multiple-event details on-device.
  The native memory-block list omits the verified writable debugger
  allocation. The VM-exception wait has offline getter coverage.
  `debug/ordinary-thread-waits.XtQ2Ny/offline-verification.json`
  `debug/ordinary-thread-waits.XtQ2Ny/live-ordinary-stock-converter.json`
  `debug/final-ordinary-wait-fixture.QKN39F/stock-target-verification.json`
- [x] <a id="thread-suspend"></a>Suspend and resume one OS thread through native DBGP. In GDB 15.2
  on `memoryhunter`, a held worker remains at 234 iterations while its
  peer advances from 206 to 295. After clearing the hold both advance.
  Detach releases a second explicit hold, and the fixture independently
  confirms that both workers run again. The native capability query
  reports 256 software breakpoints, zero hardware instruction
  breakpoints, and three hardware watchpoints. IDA confirms that the
  3.65 DBGP dispatch has no hardware instruction breakpoint setter.
- [x] <a id="thumb-stepping"></a>Verify Thumb IT stepping and VFP writes at a live software breakpoint.
  The DevKit fixture stops on all 12 expected instruction boundaries and
  follows both the taken and untaken branch. The bridge changes D0 from
  1.0 to 5.0 and preserves D1. The resumed fixture stores 5.0 from D0.
- [x] <a id="sync-objects"></a>Verify debugger registers and synchronization objects. Device tests verify
  core register and memory writes, saved fiber contexts, and a live mutex
  with its owning thread ID. VFP access requires a thread with an inspectable
  VFP context.
  - [x] Decode all 18 object types serialized by DBGP on the 3.65 DevKit.
    Compare 63 direct DBGP records with the GDB monitor output. Verify 13
    blocked threads, including the message-pipe sender and receiver, both
    RWLock wait queues, and the ULT semaphore waiter. Check lightweight
    condition work addresses, timer and message-pipe event fields, and
    the byte contents of two ULT queue items.
  - [x] <a id="pipeline"></a>Run the full VFP and NEON static timing model from
    `PSP2DebugServer_x64.exe` 3.60.1.2 through Unicorn. Compare the Linux
    CLI and live GDB output against the SDK formatter on the same ARM
    and Thumb code. Match all 132 annotations, including 24 dependencies,
    four flushes and 16 ambiguous mode labels. Verify the instruction
    bytes read from the DevKit match the fixture.
- [x] Read and replay native controller records with their timestamps.
  The DevKit test recorded 104 records from a controller and both touch
  panels. It then observed the expected button and simultaneous front/rear
  contacts when playing a native CTRL file.
- [x] Write a native CTRL v3 session using the recorded controller timestamps
  and host times for screenshots and console output. The DevKit fixture
  produced 536 controller records, three 960×544 PNGs and ten UTF-16 console
  events.
- [x] Verify CTRL v3 indexing against the SDK viewer's native reader.
  With emulated Win32 file I/O, its open, count and index routines
  returned matching event kinds, payload bytes and timestamps for all
  549 entries in each of two generated sessions. Interactive GUI import
  remains unverified.
- [x] Verify live playback of a generated CTRL v3 session with stock
  `psp2ctrl` through the network relay on `memoryhunter`. The wire trace
  matched all 536 input records byte for byte and the DevKit accepted
  each record. The test app observed Cross and the expected front and rear
  contacts simultaneously, then observed their release.
- [x] Record native extended controller port and type metadata and replay
  extended CTRL files. On `memoryhunter`, the Linux CLI recorded 512
  extended pad and touch records. The Linux player and stock `psp2ctrl`
  both replayed the extended CTRL v3 test file. All 512 records were
  accepted in both runs, and the fixture observed the expected Cross,
  front and rear contacts and their release. The fixture observed Cross
  for 186 polls at 10 ms intervals with the direct USB Linux player.
  Stock `psp2ctrl` sent one record per request through the SSH relay and
  the same hold lasted 1,572 polls.
- [x] Query controller ports and both touch panels and control native
  extended pad state and rapid-fire rules. IDA confirms the firmware 3.65
  request and reply layouts. On `memoryhunter`, all five port records
  and both panel descriptors match direct VitaSDK queries. A fixture
  reads 420 controller samples. It observes the expected offsets on all
  four axes and 16 complete cycles of two samples pressed and four
  released. Clearing the rule stops Square pulses while Cross remains
  held. The DevKit returns `0x2c00b` when the extended input command
  filters the built-in pad by its reported enumeration type. The default
  type wildcard works. Verify DevKit power off.
- [x] Send independent ordinary and wide axis groups to the handheld
  controller in a single native CTRLP command. A running fixture on
  `memoryhunter` switches sampling modes and verifies all eight axis
  offsets against the per-mode baselines. Match both wire groups and
  verify that neutral input restores the baselines before power off.
  `controller/independent-axes-live.Q5gVBq/retrieved/verification.json`
- [x] Compile D with the Vita SDK's libdtrace and run the DOF over the
  existing DTRACEP host. Verify a syscall entry probe filtered on its
  argument on the DevKit. The 12 records matched `count()` and
  `sum()` returned 780,000 microseconds, with zero errors or drops.
- [x] Compile D natively on Linux with Oracle libdtrace 1.2.1 against
  the ILP32 model. The resulting DOF ran on the remote DevKit and recorded
  nine matching syscall events. The count was nine and the sum was
  585,000 microseconds, with zero errors or drops.
- [x] Enumerate and filter native DTrace probes and render `printf()`
  records with Linux libdtrace. IDA confirms the 3.65 DTRACEP probe,
  enabled-probe and format descriptor requests. On `memoryhunter`, match
  the entry and return probes for `sceKernelDelayThread`. In each of two
  runs, compile the D source on AArch64 Linux and verify 12 events and
  all 36 formatted messages, including signed arguments, strings,
  dynamic width and precision, and literal text. Both runs count 12
  delays and sum 761,124 microseconds without drops. The second run
  fetches all 81 records in the clause after the first 64-record reply.
- [x] Render native `printa()` with the SDK's snapshot-first ordering.
  Verify default and formatted joins, linear histograms, and the
  effects of `normalize()`, `denormalize()`, `clear()`, and `trunc()`.
  On `memoryhunter`, run the same fixture with DOF from AArch64 Linux
  libdtrace and the SDK's `libdtrace10.dll`. Re-decode both saved native
  streams on x86-64 and match the live text and final aggregation rows.
  Both runs report zero errors or drops.
- [x] Resolve `%a` against exact loaded Vita ELF ranges. In both DevKit
  runs, match the runtime address of `main` independently in the fixture's
  console and render `main+0x4` with its module name. An unmapped address
  stays hexadecimal.
- [x] Resolve process-scoped `%A` records against live DBGP module maps.
  Three launches on `memoryhunter` record the same address
  `0x81000254` under distinct PIDs. Two exact ELF maps resolve it to
  `alpha_mark+0x4` and `bravo_mark+0x4`. The third remains hexadecimal.
  A joint x86-64 replay of the native buffers preserves all three
  PID/address pairs and reproduces the formatted rows and four hits per
  PID. The fixture uses Linux libdtrace 1.2.1. The SDK 3.570 compiler
  reports `undefined function name: uaddr` for the fixture's source.
- [x] Decode and symbolize native DTrace user-stack actions and aggregation
  keys. Translate the Vita PID and PC words to the Linux consumer's ABI
  and preserve the captured key bytes. On `memoryhunter`, verify six
  `ustack(4)` syscall records and their `printa()` result against the
  loaded `sceKernelDelayThread+0x4` import stub. Preserve 50 profile PCs
  with empty native stack records. The x86-64 replay matches every live
  event and aggregation. Kernel `stack()` and stack-keyed aggregation
  return `DTRACEFLT_KPRIV` on the 3.65 DevKit, matching the SDK support
  table. Verify DevKit power off.
- [x] Transfer large compiled DTrace programs with native multipart
  DTRACEP. On `memoryhunter`, compile an 86,688-byte program with Oracle
  libdtrace 1.2.1 on AArch64 Linux. Reassemble the relay's 65,496-byte and
  21,192-byte chunks and match the original DOF byte for byte. The DevKit
  acknowledges both chunks and reports 17 expected events and a count of
  17 for the selected probe.
- [x] Stop on native DTrace `exit()` and drain `END`. On `memoryhunter`,
  `BEGIN` calls `exit(7)` after emitting its value. Verify both records and
  the actual CLI exit code of 7 after 0.617 s with a 25 s time limit.
- [x] Read native DTrace buffer policies and sizes from compiled pragmas
  and the command line. On `memoryhunter`, a 1 KiB fill buffer from the
  options DOF stops after 42 selected events and emits its `END` record.
  A 1 KiB ring set with `-b` and `-x` retains the latest 63 consecutive
  values, 5193–5255, in order. Verify zero errors and drops and power off.
- [x] Verify a nonzero native DTrace user caller on `memoryhunter`.
  A syscall import thunk under `EXIDX_CANTUNWIND` yields zero in all
  four samples. With the same thunk instructions and an EHABI finish
  entry, all four `ucaller` values and second stack PCs match the
  logged caller. Both traces report zero errors and drops.
  `cpu/dtrace-ucaller-backtrace.A3HuzE/live/retrieved/verification.json`
- [x] Compile and capture with a native DTRACEP process selection.
  The 28 syscall records match the launch PID and preserve a quoted
  `$target` literal. A request for an exited PID is refused before
  running the compiler. Confirm power off after both device runs.
  `cpu/dtrace-target-macro-live.f3u5vhde/quiet-retry/retrieved/verification.json`
  and `cpu/dtrace-ucaller-backtrace.A3HuzE/live/retrieved/negative-target.stderr`.
- [x] Capture native DTrace `fill_hw` records through PAMP. Reassemble
  records by PA master and core and verify event fields and counts against
  the same controlled workload captured through software buffers.
  `cpu/dtrace-fill-hw-live.ofADD0/verification.json`
- [x] Generate native ARM USDT probe objects and verify a fixture's
  provider, firing count and register-passed arguments on the DevKit.
  `cpu/dtrace-native-link-live.rza57I/retrieved/verification.json`
- [x] Verify reordered and selected USDT arguments on `memoryhunter`.
  The ARM fixture registers `[1, 0]` and `[1]` maps. All eight probe
  firings report the expected values. Native descriptors report both
  probes' arguments in output order, with the matching probe IDs and
  types. The capture reports zero errors and drops.
  `cpu/dtrace-named-arguments-live.2d4qkz70/confirmed/retrieved/verification.json`
- [x] Register static and dynamic scalar-to-struct USDT providers on
  `memoryhunter`. Both advertise `unsigned int` and
  `struct transformed_value` as the native and translated types. Each
  delivers the four original argument values. An independent stock
  consumer returns 42 from the translator's arithmetic. The traces
  report zero errors and drops and the DevKit powers off.
  `cpu/dtrace-translator-load-live.tgcyie8y/retrieved/verification.json`
- [x] Run compiler-backed integer and conditional USDT translator
  fixtures on `memoryhunter`. The static and dynamic providers both
  register and deliver four original values per run. Separate D programs
  return 128 and 171 for the two-member arithmetic fixture and 9, 11,
  0xfffffffd, 5 and 5 for the branch fixture. No errors or drops occur,
  and both runs end with the DevKit powered off.
  `cpu/dtrace-two-member-live.a3vhgelx/retrieved/verification.json`
  and `cpu/dtrace-conditional-live.luki207o/retrieved/verification.json`.
- [x] Run signed and unsigned division, remainder and integer complement
  from the compiler-backed translator fixture on `memoryhunter`. The
  native linker accepts positive literal divisors in the tested DIF.
  Both provider variants deliver four raw arguments. The detached D
  consumer returns 19, 1, 0xfffffffa, 0xfffffffb and 0xeeddccbb with
  zero errors and drops. Confirm power off.
  `cpu/dtrace-integer-live.vbxp3_cv/retrieved/verification.json`.
- [x] Run compiler-backed translators whose four division and remainder
  operations select positive literals on different branches. Static and
  dynamic providers deliver four raw values each. The separate native
  consumer returns all eight expected branch results with zero errors
  and drops. Confirm power off.
  `cpu/dtrace-branch-divisor-live.edhs_wkj/retrieved/verification.json`.
- [x] Run core dump scripts, export an ARM core for GDB and use the two
  format-specific analyzers. Verify CPU analysis and GDB on a real DevKit
  dump. Verify GPU dispatch using a GPU dump format fixture.
- [x] <a id="saved-core"></a>Run PSP2CoreView scripting commands for thread and module selection,
  fault analysis, saved console output and raw memory export. Verify the
  shipped 3.60.1.2 command handlers in IDA. Export four ranges totaling
  20,624 bytes and match them byte for byte against the saved full DevKit
  snapshot. Recover 1,527 and 1,299 bytes of console text from native notes
  with leading zero padding. Match the crash PC and undefined-instruction
  code from the saved minidump, resolve `report_test_fault`, and verify
  the `udf` opcode against its exact ELF.
- [x] <a id="live-snapshots"></a>Take native mini and full snapshots of a running process, report
  progress and cancel by the native task ID. On `memoryhunter`, write a
  named mini dump and a full dump beneath `host0:`. Match the PID and
  thread records in both, and match every byte of the full dump's 24 MiB
  fixture allocation. Verify that legacy `pdump` leaves a stopped process
  paused and writes to the host root. The fixture resumes after both live
  snapshots and a cancelled full dump. Native cancellation returns
  `0x200e2` and leaves a `.psp2dmp.tmp` file. Verify DevKit power off.
- [x] Expose the native system-selected and memory-card core dump
  destinations. Verify selector 0 chooses `host0:` and writes a
  70,160-byte gzip ELF on this DevKit. Selector 2 writes 71,056 bytes
  under `ux0:data/`. The resumed fixture reads both native completion
  paths and their gzip signatures. Confirm power off.
  `core/native-destinations-live.cfVe7k/retrieved/verification.json`
- [x] <a id="gpu-sidecar"></a>Detect and analyze a standalone DevKit GPU sidecar. A native dump
  from the remote DevKit yields four GPU cores and the same depth/stencil
  fault report as the firmware console and the upstream analyzer.
- [x] Identify GPU process dumps by the firmware's `GPU_INFO` ELF note.
  Exercise plain and gzip-compressed renamed cores through `parse_core.py`.
  Build controlled GPU_INFO notes from the saved DevKit sidecar. The real
  analyzer reports consistent, mismatched and inconclusive ownership for
  the three cases. A real CPU-only core produces an explicit pairing
  error when supplied with the sidecar.
- [x] Select a unique GPU sidecar from a capture directory. Use two
  byte-verified native DevKit sidecars with controlled GPU_INFO notes.
  Select the matching sidecar for each note, coalesce a byte-identical
  copy, and refuse selection if ownership is inconclusive. Exercise an
  ambiguous match and a changed candidate in host tests.
- [x] Collect and retrieve a real DevKit minidump through the local crash
  service. Read back identical bytes and group the crash by its module,
  segment and offset.
- [x] <a id="automatic-dump"></a>Collect automatically from a native DBGP crash notice on
  `memoryhunter`. Upload a 67,056-byte minidump to the local service,
  retrieve identical bytes and match the grouped module offset to the
  fixture's fault PC. Upload the exact ELF for the same title and version
  and resolve the group to `report_test_fault (fixture.c:6)`.
- [x] Receive an automatic upload from the stock DevKit corefile uploader.
  IDA confirms the multipart boundary, leading CRLF and HTTP 200 success
  check. On `memoryhunter`, the stock uploader sends a 71,616-byte fixture
  dump. Verify the full multipart body digest, the source file in `host0:`,
  the stored blob and the HTTP readback. The process ID matches LOADP and
  the report groups at `fixture.elf` offset `0x1b4`. Exercise optional UTF-8
  comments, malformed framing and duplicate submissions in the host test.
  Restore the original DevKit settings and verify power off.
- [x] Submit a manual crash report with an optional comment.
  With Auto Upload disabled, the DevKit's system prompt opens Report
  This Problem. Portable touch input enters `Vita` and confirms the
  report. The private receiver returns HTTP 200. The stored 68,752-byte
  blob and its authenticated readback match the independently retrieved
  `host0:` dump. The native process note matches the launched fixture PID.
  Restore all changed settings and confirm the DevKit is off.
  `live-manual-crash-report.TbHIfN/verification.json`
- [x] Verify the stock 3.650 uploader settings offline. SceShell gates the
  manual report control on Enable Uploader for ordinary dumps. Auto Upload
  independently queues those dumps and reached the NPXS10077 launch stub
  in both Enable Uploader states. CAF output takes the manual route.
  Eleven stock ARM cases used local registry, UI and launch stubs.
  The device preflight found an existing destination and ended without
  setting changes, a fixture launch or an upload. Final power was off.
  `core/stock-uploader-gate.bohRvr/verification.json` and
  `core/native-uploader-gate.31wAEi/live.3ll4Ki/phase-0/retrieved/preflight.json`
- [ ] Correlate a native GPU sidecar with its matching GPUCRASH process
  dump. The archived sidecar for rendering PID `0x52e33` matches the
  original remote capture by SHA-256. Its capture directory contains
  only the sidecar for this incident. A read-only check on `memoryhunter`
  found no plaintext process dump in `ux0:/data/`. The one encrypted dump
  predates the incident. `sd0:/` is unavailable, and `ur0:/temp/core/` and
  `ux0:/temp/core/` do not exist.
  CP readback reported `force_dump_on_devmode=0`, mini dump, and an empty
  host path. IDA shows that AppMgr checks for a nonzero value before
  starting an automatic process dump in development mode. The GPU sidecar
  has its own writer. A GPU process dump can use a PID-based filename.
  The capture setup and paired analysis command are in the root README.
  In the 3.65 HUD, `sceRazorGpuLiveTriggerDebugDump` writes a PMON trace
  buffer. The crash sidecar is emitted by the GPU lockup path.
  A signature-based scan of the parity archive found 48 distinct usable
  process dumps and two distinct original GPU sidecars. Ownership and
  capture-time checks found no pair, including renamed files. The NBA
  incident remains report-only within this archive.
  `core/native-gpu-pair-inventory.6jSN8G/pair-verification.json`
  A wider filename census checks 6,830 retained paths and compares
  eight distinct process dumps with GPU notes against 13 distinct
  native sidecars. Only the two authored controls pair successfully.
  The additional genuine process dump is from a retail run and has
  no matching sidecar. The public CLI preserves the four core reports
  and raw firmware text for all 13 sidecars. Directory selection
  accepts both controls and refuses the other six process dumps.
  `core/native-gpu-pair-retained-census.d5LXlC/{verification,cli-verification}.json`
  A read-only audit of 19 candidates in the remote test archive finds
  three native sidecars and no process core with GPU_INFO. Two sidecar
  hashes match retained inputs. The public CLI decodes all four core
  reports from the newly retained sidecar. It mismatches each of the
  three genuine retained process dumps.
  `offline-parity-native-evidence.EYkoWe/remote-gpu-verification.json`
- [x] Read and write native Event Viewer files with their typed headers,
  provider schemas and raw payloads. Sony's Event Viewer opens the authored
  three-event fixture and reports all three records loaded.
- [x] Interpret provider-specific properties using the active title schema
  at each event index. Verify nested values, endian conversion, padded DECI
  strings, enums and bit sets against an SDK test schema. Sony's offline
  Event Viewer opens all three events in the schema-versioned fixture.
  Repack the decoded fixture byte for byte.
- [x] Capture and filter live native DevKit Event Viewer notifications over
  CP USB. Decode TSMP 6/12 records and embed provider definitions from
  TSMP 7/5. Apply ordered category and type filters on the host, as Target
  Manager does. On `memoryhunter`, the recorded `process_spawn` payload
  matched the fixture PID reported independently by LOADP. Sony's Event
  Viewer loaded six process, Wi-Fi and network events from a separate raw
  boot capture.
- [x] Capture native host file-serving events under `_TMSERVER_` and
  merge them with CP events. On `memoryhunter`, verify the paths and
  results of a real create, write, read, rename, directory scan, and
  removal. The fixture verifies all 147,456 bytes it reads. Sony's
  Event Viewer loads the combined 82 file and 2 process events.
- [x] Record relay server notifications for local CP presence, unit
  selection and release, and client connection and disconnection.
  Verify the connection and release on `memoryhunter`. Exercise the
  unplug notice with a removed USB descriptor in the host test.
- [x] Decode inline TSMP 6/11 schema revisions at their position in the
  event stream, with a regression fixture that changes a field's
  definition between two notifications. On `memoryhunter`, the
  revised recorder captured six typed boot and launch events with a
  TSMP 7/5 provider snapshot. The fixture PID matched LOADP and the
  native file repacked byte for byte. This boot emitted no 6/11
  notification.
- [x] Request a native Event Viewer schema refresh with
  `event_capture.py record --boot`. On `memoryhunter`, send TSMP 6/4
  with flag 4 when the target announces
  TSMP on node `0xa000`. The CP emits a native 6/11 notification for
  `NPXS19999`. Its definition matches the earlier 7/5 snapshot.
  The capture decodes five typed events and repacks byte for byte.
- [x] Record CP Event Viewer data over a shared SDK network relay.
  Verify that the relay forwards schema notices and event batches in
  order. On `memoryhunter`, match the recorded process-spawn PID to the
  separate TCP debug host's LOADP reply. Merge six CP events with
  29 host file events and repack the resulting EVNT file byte for byte.
- [x] Reassemble multipart TSMP 7/5 snapshots before applying schemas.
  The relay keeps the original fragment flags and matches the target and
  request tag. In a `memoryhunter` run, split its 9,508-byte CP reply at
  the host relay, match the reconstructed body byte for byte, and decode
  the fixture process-spawn PID. The 35-event capture repacks identically.
- [x] Preserve an inline schema update when an older multipart snapshot
  completes later. Replay the two distinct `_TMSERVER_` schemas bundled
  in PSP2 Target Manager with a saved DevKit read payload. Event ID 24
  stays a read after the old snapshot finishes. The previous recorder
  decoded that event as a directory read. The new EVNT file repacks
  byte for byte, and three saved native CP streams produce identical
  captures before and after the fix.
- [x] Record cold-boot Event Viewer data through the shared SDK TCP relay.
  On `memoryhunter`, select the powered-off unit while only CP is present.
  Refresh the event schema over native SDIO TSMP and receive its inline
  `NPXS19999` definition with the same XML hash as direct CP capture.
  In a concurrent run, a USB debug client launches a fixture and leaves
  while the CP subscriber continues recording. Match the process-spawn
  PID to LOADP, decode eight CP events and 29 host events, and repack the
  file byte for byte. Verify DevKit power off.
- [ ] Verify changes to an existing provider's definition during a
  live CP capture. This check needs two distinct native versions of
  the same provider definition. The 3.65 TSMP publisher reads the fixed
  product-specific `vs0:/tool` definition from RegMgr and identifies it
  as `NPXS19999`. The live snapshot and refresh contain the same XML.
  Its serial selects the Vita licensee file. All 114 archived provider
  definition files across 30 available DevKit firmware releases from
  2.100.081 through 3.730.011 normalize to the same CP schema.
- Connect and manage a DevKit over the SDK network transport.
  - [x] Implement native UDP host discovery and TCP unit enumeration,
    selection, connection, route queries, disconnect, and release.
    Match management request bytes captured from the SDK's `psp2ctrl`.
  - [x] Start and stop SDK-compatible Ethernet PCAP logging from the
    running relay, including two-file rotation. Replay all 182 records
    from a stock Target Manager session and reproduce the 30,908-byte
    file exactly. Match a separate live capture on `memoryhunter` to
    every byte observed by the TCP client and both UDP discovery
    datagrams. Verify that stopping capture keeps the file unchanged
    across further requests. Exercise rotation across its byte threshold
    and verify DevKit power off.
  - [x] Relay an attached USB DevKit over this transport. On
    `memoryhunter`, discover the relay, launch a workstation-hosted SELF
    through an SSH-forwarded TCP connection, observe the controller
    fixture receive Cross, then release the unit and connect again.
  - [x] Relay the SDK's board and runtime properties, power state, and
    registry reads over the genuine CP USB link. Sony's `psp2ctrl find`
    reports the real CPID, CP package 1.3.0.1, and kernel version 3.650.
    The reported hardware ID matches the SDK's reversed-byte formatting
    of the CPID.
  - [x] Register the remote DevKit with Sony's `psp2ctrl pop` and verify
    its entry with `psp2ctrl list`. Remove the temporary registration and
    verify that the original target list is restored.
  - [x] Persist Linux target registrations by native hardware ID and emit
    add, delete, and default-change notifications. On `memoryhunter`,
    launch a SELF through the saved default with a stale unit hint.
    Reject a saved hardware ID that is absent from the relay. Verify
    the watcher sees every committed event and that deleting the
    default selects the remaining registration.
  - [x] Verify stock SDK live connection and process enumeration through the
    relay. Match NETMP register and unregister reply layouts, and derive
    the live protocol routes and aliases from the DevKit's DCMP notices.
    Stock `psp2ctrl connect` succeeds on `memoryhunter` and `plist` returns
    the running `SceShell` over DBGP. Release the connection and restore the
    SDK target list.
  - [x] <a id="process-snapshots"></a>Expose native process snapshots from Linux without a preselected
    PID. Match the four-byte stock request and decode the saved 148-byte
    response. On `memoryhunter` over the shared TCP relay, list SceShell
    and match the fixture's PID, path and entry to LOADP. Observe the
    fixture while debug-suspended and running, then verify its removal.
  - [x] <a id="app-suspend"></a>Expose native AppMgr application suspend and resume as managed
    operations over DBGP. On `memoryhunter`, the fixture's heartbeat
    stayed at sample 22 across suspend and debugger detach, then advanced
    to 32 on the same PID after resume. Observe the firmware's application
    notices `0xd0` and `0xd1` and the title's resume event. Preserve
    `0x20080` and `0x20081` for duplicate requests, and wait for detach
    before releasing the managed operation. Kill the fixture and verify
    DevKit power off.
  - [x] Forward the CP expiry, clock, and event log XML read operations.
    The stock connection receives the board's event-log response and its
    expiry result. A separate CP query reads the clock while VitaOS is off.
  - [x] Report native USB link information. Stock `psp2ctrl info` displays
    both links at high speed and its four counters per link match the relay's
    wire reply. A separate query with VitaOS off reports the CP at high speed
    and the direct USB link absent.
  - [x] Read current and boot-time CP settings through TSMP 5/0 and 5/2.
    On `memoryhunter`, both views returned 797 settings and a separate
    named read matched the enumerated value in each view.
  - [x] Reassemble the native TSMP 5/9 settings-layout reply. The TCP
    client exported 78,462 XML bytes with 825 elements, matching the
    two-part raw CP USB reply byte for byte with VitaOS off.
  - [x] Read the native software information collection over TSMP
    3/4. `memoryhunter` returned `SdkVersion` and `ScVersion`. The
    separate named query agreed with the captured collection.
  - [x] Read network stack statistics, resolver addresses, interface
    data and emulation settings over native DBGP. On `memoryhunter`,
    the relay opened the initially closed DBGP protocol once and
    decoded four network responses. The CLI reported `lo0` at
    `127.0.0.1` and read both sets of 64 policy flags for `wlan0`
    profile 0. A subsequent debug host enumerated `SceShell` through
    the same relay.
  - [x] Apply native network emulation parameters. On `memoryhunter`,
    confirm that VitaOS lists only loopback and Wi-Fi, then change the
    version field of the disabled Wi-Fi profile from 0 to `0x0104`.
    Read back the new value with all policy flags disabled. Restore
    the original record and compare all 512 bytes. Exercise SDK preset
    selection with the offline wire fixture.
  - [x] Submit typed target setting writes over TSMP 5/4 and preserve
    the native acknowledgement and change notification states.
    On `memoryhunter`, change the integer time format and the UTF-8
    DevKit name. Read both new values, restore the originals and
    observe both native 6/1 applied notifications on the CP stream.
    Verify exact binary payload serialization in the host regression.
  - [x] Observe native DevKit name changes on a separate shared TCP
    subscription. A nonempty test name produces a name callback.
    Restoring the empty name produces its applied setting event. Both
    current and boot values return to their original state before power off.
    `network/name-observer-live.qskMGC/retrieved/verification.json`
  - [x] Read the combined stock-format settings report through a
    registered control socket. Check the integer time format and string
    DevKit name against separate boot and latest queries. In the same
    boot, run an Oracle-compiled DTrace aggregation and verify that the
    source's 64 KiB pragma takes precedence over the 128 KiB argument
    in the kernel option readback. Confirm one BEGIN event and zero drops.
    `network/settings-dtrace-aggregation-live.HQSNan/retrieved/verification.json`
  - [x] Read the stock-format software report through the registered
    socket and match independent SDK and SysCon version queries. In the
    same boot, compile D source with a fill-buffer pragma and a ring-buffer
    argument. Verify fill and the 4 KiB buffer in the kernel readback,
    capture one BEGIN event with zero drops, and power off.
    `network/swinfo-dtrace-policy-acceptance.JnMXLU/retrieved/verification.json`
  - [x] Verify fixed DTrace string record widths from source compilation
    through native readback. `-x strsize=128` sets the compiler,
    companion and native record to 128 bytes. A source pragma using 64
    replaces that argument at all three points. Capture both BEGIN
    records in one boot with zero errors or drops, then power off.
    `cpu/dtrace-strsize-source-live.T02wcJ/retrieved/verification.json`
  - [x] Request the native settings cache refresh. The trigger read
    0 before the request, 128 after acknowledgement and 0 after reboot.
    The CP emitted both 6/8 sync phases and 1,432 applied setting
    records. The sampled time format and DevKit name matched baseline.
  - [x] Install and remove a native SDK package over LOADP and wait
    for the final CP notification. On `memoryhunter`, Promoter's
    independent title-query result for the SDK sample changed from
    `0x80101005` to 0 and back. Open, activate, close and reopen its
    LiveArea successfully in the same session.
  - [x] Verify native app-data mount and file reads for a known title
    passcode. Build a new fixture with the SDK package tool and install
    it on `memoryhunter`. The file is absent before mounting and after
    unmounting. The mounted read returns all 147,456 expected bytes.
    Remove the fixture and verify its absence with Promoter.
  - [ ] Import a native test save with LOADP and monitor DCMP progress
    through completion. Verify the fixture's save bytes and exercise the
    RDRFP savedata-area mount and unmount.
  - [x] Use native RDRFP for remote filesystem management. On the
    `memoryhunter` TCP relay, enumerate both reported roots, page through
    a directory and round-trip a 196,611-byte file. Verify exclusive
    creation, interrupted upload cleanup and empty files. Queue five
    writes before waiting and recover each reply after an interleaved
    metadata query. Rename and truncate by path, and truncate and update
    timestamps by descriptor. A VitaSDK fixture independently reads all
    257,900 retained bytes and confirms both changed modification times.
    Remove the scratch directory and verify DevKit power off.
    Verify read-only path scope through the same service. `ux0:/data/`
    lists successfully. `ur0:/` and `ur0:/data/` return `0x1200d` on
    metadata and directory requests. The CP-only route list contains no
    RDRFP service.
  - [x] Mount the DevKit filesystem on Linux through FUSE3 and the
    native RDRFP connection. On `memoryhunter` through the SDK TCP relay,
    verify directory access, exclusive creation, positional reads and
    writes, append, rename with an open descriptor, descriptor truncate
    and permission and timestamp changes. Confirm the `ux0` and `Memory Card`
    views and enforce read-only access. A separate VitaSDK app checks all
    180,127 resulting bytes and the modification timestamp. Unmount both
    views, remove the scratch directory and verify DevKit power off.
  - [x] Implement PFS on-access power-on over the SDK TCP relay.
    On `memoryhunter`, discover the powered-off kit by its CP hardware ID.
    Mount, query root metadata and capacity, and unmount while the kit stays
    off. The first directory read sends one TSMP power-on request with mode
    `0x100`. Cycle power with the mount still open,
    reject the old descriptor with `ESTALE`, and read back all 131,073 bytes
    through a new descriptor on the same mount. An already-on kit answers
    with no power-on request. Verify cold wake through both relay modes
    and resume from standby through the shared relay. Verify unmount and
    DevKit power off.
  - [x] Use the SDK development-mode power completion check for PFS.
    IDA shows Target Manager waiting for a CP DCMP `2/4` completion
    before the PFS client connects and builds its device list. A passive
    cold boot on `memoryhunter` reports completion 11.65 seconds after
    direct USB enumerates and within one millisecond of `shell ready`.
    Forward startup and completion through both relay modes. Across
    three cold boots and a standby resume, verify every first RDRFP
    request follows both the CP notice and USB availability. Retain the
    25-second fallback for TCP hosts that omit the notice.
  - [x] Verify the SDK lock-screen power-on, reboot and force-reboot
    sequences. On `memoryhunter`, read back the lock screen with VCP
    after all three operations. Both reboots reached off after the
    `0x8001` request before the `0x40000100` power-on request.
  - [x] Control power through the SDK TCP relay. On `memoryhunter`, verify
    cold power-on, standby, resume, reboot and shutdown with the exclusive
    relay. With the shared relay, verify Syscon cycle, reset, force-off,
    shutdown from standby, and all three lock-screen operations by native
    CP replies and VCP screenshots. Standby completes with RDRFP in use
    after the power client disconnects. The original RDRFP connection
    closes and the DevKit ends powered off.
  - [ ] Verify successful controller pairing on a Dolce target. The
    handheld DevKit returned native LOADP result `0x30040` for the
    pairing request. Verify the SDK command and this platform check.
  - [x] Support shared unit connections, notification-only sessions,
    per-protocol ownership, forced unregistration and client disconnection.
    On `memoryhunter`, two observers and a DBGP client share one USB link.
    The DBGP owner receives its replies, a competing registration returns
    `0x1007`, and a new owner can query DBGP after forced unregistration.
    Both observers receive the native settings notices and two simultaneous
    CP queries with the same client tag receive their own replies.
  - [ ] Serve multiple DevKits on one SDK TCP relay and verify that
    unit selection, protocol ownership and events stay scoped to each kit.
  - [x] <a id="network-pamp"></a>Register the TCP debug host's core and on-demand protocols with
    the SDK connection manager. On `memoryhunter`, launch through LOADP
    while the Event Viewer client records on the shared relay. Open PAMP
    through the debug host and decode 1,660 scheduled intervals and
    391 paired syscalls from the 133,632-byte native capture.
  - [x] Receive later settings notifications through the shared relay.
    On `memoryhunter`, the notification-only CLI receives the time format's
    applied records for the change and restore. Both are absent from their
    respective write acknowledgements. The final value matches the baseline.
  - [x] Implement and verify current and per-client cancellation for
    managed LOADP operations. On `memoryhunter`, cancel two queued
    process requests before dispatch and leave the unrelated client's
    LiveArea command queued. Interrupt the active install and uninstall
    waits with `0x80040280`, retain both native completions, and verify
    that current-only cancellation preserves the same client's queued
    launch. Promoter verifies installation and final removal.
  - [x] Interrupt a managed DBGP core-dump wait on `memoryhunter`.
    Retain the native dump completion and detach result. Match the
    dump's process ID to the test process and verify all 2,728,320
    bytes on readback. The queued LOADP kill runs after DBGP detaches.
  - [x] Match the SDK's host command cancellation for queued CP requests.
    On `memoryhunter`, both controls interrupt the active host wait
    with `0x80040280`. A cancelled write remains unsent. The other
    client's read succeeds, and current-only cancellation preserves
    the same client's queued read. Both late layout responses match
    all 78,462 bytes from the native TCP path. Verify a managed setting
    change and restore through the native applied notices, and compare
    the managed and native layouts again with VitaOS off.
- [x] Verify native Battery Monitor telemetry and emulation. Read the board
  and package versions through PMEP, and read all nine SDK battery fields,
  the channel configuration, rail currents, rail voltages, local
  temperature, and AC state through the CP Battery Monitor service.
  On `memoryhunter`, VIN rises from 0 mA with the Vita off to about
  401 mA after boot. Change the emulated charge from 100% to 99% and
  disconnect the reported AC state, then verify both original
  values after restoring them. The CP rejects a temperature write
  with result `0x5`.
  - [x] Record and inspect native `.psp2battery` XML time series. IDA
    confirms the version 1 writer and reader, raw channel values, and UTC
    timestamps. A 38 s `memoryhunter` capture matches the CP replies at all
    1,216 saved values over 76 samples per stream. VIN measures 0 mA off,
    398.3 mA (1,660.6 mW) while booted, then returns to 0 mA. The CP confirms
    power off. The current CLI also records three samples with VitaOS off.
  - [x] Run Sony's Battery Monitor 3.60.1.12 XML reader and writer
    headlessly on the generated capture. Verify all eight channel
    definitions, 228 timestamps, and 1,216 raw readings in the native
    model. The SDK writer rounds five channel scales to six significant
    digits. Its output preserves the raw readings and opens in the Linux
    CLI. A second native read and save produces the same 55,246 bytes.
  - [x] Run Battery Monitor through the SDK TCP relay over SSH. On
    `memoryhunter`, verify direct and forwarded CP replies with VitaOS
    off. After boot, two TCP clients read through the shared CP link
    while a target session is connected. Change the emulated charge
    100% → 99% → 100% and verify each value. Capture three samples per
    stream. Sony's native reader and writer preserve all 48 raw readings
    from the network capture. Verify DevKit power off.
  - [x] Verify the SDK remaining-capacity setter over direct USB CP
    and shared TCP while VitaOS is off. Both accept 2,212 → 2,211 →
    2,212 mAh. Independent reads verify the coupled state of charge
    100% → 99% → 100% and unchanged virtual AC. The corrected native
    selector and request sequence also support eight direct watch
    replies and two per concurrent TCP client, all with result zero.
    `power/battery-rm-live.XniWii/retrieved/verification.json`
- [x] Capture Sulpha over DECI4p and decode raw .sul and SDK .sulpha files.
  The live NGS fixture reports six agents, 562 typed events and 11,584 stereo
  48 kHz PCM frames. The SDK datastore and original raw capture produce
  byte-identical WAV files from the saved PCM sink.
  - [x] Stream Sulpha's typed events and evolving NGS graph while
    recording on `memoryhunter`. All 864 live typed events match an
    independent decode of the native saved SUL, and ten progress
    reports carry the graph state.
    `sulpha/live-ngs-device/retrieved/verification.json`
  - [x] Reconstruct the NGS synth graph and voice state at a selected event.
    IDA confirms that the SDK resolves patch destinations by voice instance
    ID within the source synthesizer. Match the graph at all 633 event
    positions in the saved raw and SDK datastore pair. On `memoryhunter`,
    capture 1,184 events as a player routes to one output bus, pauses,
    resumes, disconnects and routes to a second bus. Verify the routes and
    pause changes. Check signal and silence on both buses in steady
    windows from all five phases, and match both 56,320-frame WAV exports
    byte for byte to the captured PCM. The trace removes all 28 nodes.
  - [x] Author native Sulpha v1.0.3 datastores from Linux. Match the SDK
    reference capture's 633 event records and seek index byte for byte.
    The captured agent catalog matches after normalizing NRBF null runs.
    On `memoryhunter`, convert a fresh DevKit recording and use stock
    Sulpha to seek and read all 1,186 events and 5,399 typed properties.
    Both 56,320-frame stereo WAV exports match the raw capture byte for
    byte. Verify DevKit power off.
- [x] Complete native Sulpha capture filters and trailing-window retention.
  - [x] Match the stock filter packets and select live events and properties
    by their advertised names. Verify ReturnCode-only API events and PCM
    packets with their sink ID, sequence and audio bytes.
  - [x] Retain a two-second capture window with 11 initial graph nodes
    in a separate stock snapshot. The SDK reader matches all 463 events,
    six seeks and both 119,808-byte PCM payloads. Confirm power off.
    `sulpha/capture-control-verification.dEneuk/live/retrieved/verification.json`
- [x] Write native GPU RZR archives for standalone PMON traces and SGX
  snapshots, and attach, select, extract and remove replay trace slots.
  - [x] Run the SDK 3.60.0.5 archive indexers and PA dataset reader with
    shimmed file I/O and heap decompression. Recover all 17,927,244 bytes
    of a standalone M36 PMON, all 6,634,192 bytes of the SGX, and both
    embedded M53 PMON files. Repeat SDK readback after removing slot 0.
  - [x] On `memoryhunter`, render a REP compiled from the authored RZR
    and match all 2,088,960 reference bytes at draw 38. Archive the fresh
    33,555,148-byte M53 PMON as slot 1, extract it byte for byte, then
    remove slot 0 and read the retained trace from its new slot 0.
    The fresh ring wrapped. The archived and standalone PMON summaries
    match. Verify DevKit power off.
  - [x] Exercise preservation of existing opaque shader association bytes
    across a heap block boundary and verify that a removed trace's data
    is absent from the repacked heap.
- [x] Author and append indexed Cg associations in a GPU RZR.
  The stock reader recovers the stage, program and association
  indices, name and XML bytes from both authored archives.
  `gpu/cg-association-authoring.a12tiY/verification.json`

- [x] <a id="protocol-owners"></a>Verify protocol registration ages and forced disconnection on the
  `memoryhunter` relay. NETMP 8 reports the two TTY registrations and the
  DBGP registration with the expected protocol IDs and owners. All three
  ages advance from zero to one second over 1.25 seconds. NETMP 12 leaves
  the requesting client connected, sends both peers DCMP 2/5 with the
  exact requester name and removes their registrations. Both peers then
  receive `0x1001` when querying registrations. The requester acquires
  DBGP and reads live system information. A fresh client can reconnect
  after release. Verify DevKit power off.
  `network/method-verification.0HDymp/verification.json`

- [x] <a id="gxm-markers"></a>Verify GXM markers and deferred command-list inspection on
  `memoryhunter`. The 6,751,512-byte SGX contains 43 draws and 11 marker
  calls. Two scenes reuse the same immediate string-table address with
  different contents. The deferred list contains two draws, one inline
  label truncated to 63 bytes, and a return to the immediate context.
  Run the original Razor 3.60.0.5 string indexer, VDM link decoder,
  context assignment and API formatters with captured memory and
  host shims. Match the marker names, labels, draw positions and both
  command-list calls. Check the active scopes against the fixture.
  Verify identical API reports from SGX and RZR, byte-identical REP
  output and DevKit power off.
  `gpu/gxm-user-markers.j1wWhN/verification.json`

- [x] Verify native replay requests 4, 8, 11 and 12 on `memoryhunter`.
  Match all three power-mode replies on both players and measure GPU
  clocks of 111, 166 and 166 MHz through the instrumented player. Verify
  the nine-scene clear mask, short-final rollback and interrupted request
  by comparing 16,384-byte scene readbacks. Change overlap on a running
  trace and observe the finish count change from 1 to 9 and back to 1.
  Relocate GXP pointers in retained USSE trailers. Both players capture
  39 draws and the same display surface. All five GXP hashes match the
  source capture. The replacement player also captures a 64×64 offscreen
  scene. Both reject the snapshot request during repeated tracing.
  Verify DevKit power off.
  `gpu/replay-controls.SqZ5oY/display-final.vv44x2/verification.json`

- [x] <a id="manual-stop"></a>Stop an untimed PAMP capture manually and save its prefix.
  On `memoryhunter`, start native events mode with `--seconds 0` and send
  SIGINT after 1.2 s. The stop returns code 0 with a clear full-buffer flag.
  Download 1,601,664 bytes and decode 65,918 records. Confirm DevKit power
  off after the normal shutdown timed out and the force-off fallback ran.
  `cpu/pamp-manual-live.Pm5DxH/retrieved/verification.json`

- [x] Verify DTrace bulk probe and enabled-probe queries, process and module
  descriptors, provider stability and runtime option readback on
  `memoryhunter`. Bulk and scalar enumeration both returned IDs 3767 and
  3768 for the delay syscall. The SDK-compiled macro fixture reported
  231705 and `hello world` from BEGIN. SIGINT stopped the capture and saved
  the summary with zero drops. The two live syscall probes returned empty
  native argument descriptor lists.
  `cpu/dtrace-sulpha-live.aBpwJ9/dtrace/verification.json`

- [x] Verify Sulpha event and property selection on `memoryhunter`.
  The target honored the event selection and still supplied both API
  properties. The host kept only ReturnCode in all 220 SystemUpdate
  events and preserved 450,560 PCM bytes. Trim the saved stream to its
  last two target-time seconds. The resulting native datastore has
  362 events and 237,568 PCM bytes, including both sink teardown events
  in the retained trace. Confirm DevKit power off.
  `cpu/dtrace-sulpha-live.aBpwJ9/sulpha/verification.json`

- [x] Preserve native Occam frame boundaries and export archived PFT in
  one command. Match four Custom Sync frames and one Dummy Sync frame
  from five saved DevKit sync edges. The stock and Linux XML and SQLite
  exports agree on frame IDs, timing and all six frame type names.
  Separately, direct OpenCSD export matches the staged call-file XML byte
  for byte for a fixture with five `frame_work` calls and 2,500
  `increment` calls. Its function and frame tables also match SQLite.
  `cpu/occam-frame-sync.fXMMZS/verification.json`

- [x] Verify live Sulpha rolling retention on `memoryhunter`. Capture
  the NGS fixture with a two-second target-time window. Retain 362 events
  and both sink teardown records. Compare the 237,568 PCM bytes against
  the offline trim of a full capture from the same boot and match the
  PCM hash. Export two WAV files and author the native datastore.
  Confirm DevKit power off.
  `sulpha/retention-live.OnLuMS/retrieved/verification.json`

- [x] Generate, link and trace ARM and Thumb USDT probes. The SDK-backed
  adapter matches the stock USDT header body, patched objects and
  registration object. On `memoryhunter`, the Sony-linked fixture
  registers both probes with typed arguments. Match all 64 events and
  their ordered register values, with zero drops and errors.
  `cpu/dtrace-usdt-header.h0560a/verification.json`
  and `cpu/dtrace-native-live.Vgy3QK/verification.json`

- [x] Verify native DTrace hardware buffering with the stock PA reader.
  Save two `fill_hw` traces of 21,376 and 50,304 PA bytes. Reconstruct
  264 and 16 DTrace record bytes and match them byte for byte against
  the SDK reader. The captures report no PA gaps or incomplete CPU lanes.
  Verify speculation commit and discard and the five expected aggregation
  values in both switch and hardware-buffer modes. The timed tick clause
  matched a probe without emitting a record in the tested idle sessions.
  Confirm DevKit power off.
  `cpu/dtrace-fill-hw-live.ofADD0/verification.json`

- [x] Extract native screenshots and callback data from DevKit core
  dumps. A running full snapshot, a stopped-process full dump and an
  automatic full crash dump each retain all 522,240 pixels of the
  960×544 fixture. Their PNG bytes match the independent live VCP
  capture. The automatic dump retains all 38 binary and text bytes from
  two calls to the SDK user-data writer. The two requested DBGP
  dumps omit the callback note. Use Forced Dump on Devmode with uploads
  disabled for the automatic test. Read back every restored setting and
  confirm power off.
  `core/callback-screen-live.ndVY9T/retrieved/verification.json`
  and `core/automatic-callback-live.hMz0ES/retrieved/verification.json`

- [x] Match stock multipart replay draw-mask handling. On `memoryhunter`,
  apply the nine-draw mask in two fragments and compare the two
  16,384-byte scene readbacks. Match the `0x40003` short-final rejection
  and `0x40011` cancellation on a new request. Both players preserve the
  committed mask after each rollback. Confirm DevKit power off.
  `gpu/replay-controls.SqZ5oY/draw-mask-live.snV6w4/retrieved/verification.json`

- [x] Verify native DTrace ERROR probe and diagnostic output. Match the
  user clause's EPID, action, DIF offset and fault to the typed divide-by-zero
  record, identify BEGIN as the reported faulting probe, and drain END
  with one error and zero drops. The separate tick fixture listed
  `profile:::tick-10hz`, but native ENABLE matched only BEGIN and END even
  with a running title. Keep tick verification open. Confirm power off.
  `cpu/dtrace-error-tick-live.eMY2gV/verification.json`

- [x] Compare a Linux Sulpha CSV export to the shipped exporter. For the
  633-event reference, the complete 91,782-byte file matches after
  normalizing LF from the exporter host to Windows CRLF.
  `sulpha/csv-stock.LGhtTi/verification.json`

- [x] Verify both native DTrace timer spellings on `memoryhunter`.
  Provision `tick-10hz` or `tick-10` on the session that enables the
  script. Each run matches BEGIN, the timer and END, and emits 13 timer
  records on core 3. The ID and enabled ID match the record metadata,
  timestamps increase, and the count aggregate equals 13. Both runs
  report zero drops and errors. Confirm DevKit power off.
  `cpu/occam-tick-live.LEGmeW/retrieved/tick-verification.json`

- [x] Reconstruct stock selection metadata for new GPU RZR replay traces.
  Run the SDK's selector packer, group lookup and replay attachment
  routines. Match 54 stock groups, the alternate group 45 selector
  combination, unknown selectors and four replay ID allocations. With
  two real M53 PMON captures, read back the initial IDs `0,1`, the
  repacked IDs `1,2` after removing slot 0 and attaching a trace, and
  IDs `-1,0` when appending to an older project archive. The stock
  reader recovers the original SGX and exact PMON bytes in every case.
  `gpu/replay-selection.bPJx8v/verification.json`

- [x] Verify `occam.py config` lists, sets and resets ten supported
  capture and export defaults in an isolated XDG directory. Replay a
  capture with a 94 MiB native allocation and wrapping from saved
  settings. Override both with an 8 MiB unwrapped XML export and retain
  all 262,144 witness calls. Select the sole running debuggable title
  with `occam.py cpu-trace` in recorded-wire replay. Verify VitaSDK
  conversion of the matching local ELF into an 81,154-byte staged SELF.
  `cpu/occam-config-proof.Q6Gp7q/`

- [x] Run `occam.py load` against a staged VitaSDK SELF on `memoryhunter`.
  The packet log orders suspended LOADP, PAMP START and DBGP resume.
  The timed capture downloads 17,039,616 PTM bytes and 508,032 event
  bytes with the full-buffer flag clear. The command writes a
  2,837,688-byte RZR and the XML export recovers `main` and calls from
  both test threads. The title writes independent checksums for 131,072
  calls per thread. The initial export reports 131,072 and 131,071 calls.
  Verify power off.
  `cpu/occam-startup-calls.T9OglM/verified-calls.json`
  - [x] Recover the final return when an executed PTM return is followed
    by an IRQ with the same confirmed caller address. Re-export the
    unchanged archive and match all 427 XML and SQLite function rows,
    with 131,072 leaf calls per thread and 25 cycles for the recovered call.
    `cpu/occam-startup-calls.T9OglM/verified-calls-fixed.json`
  - [x] Run the same workload from a local VitaSDK ELF. Verify SELF
    staging, suspended LOADP, PAMP start before resume, all 262,144
    witness calls, and cleanup of the staged executable. Verify power off.
    `cpu/local-elf-provider.orXP2q/verified-calls.json`

- [x] Verify the complete native bulk DTrace probe query, `-Z`, library
  faults, dynamic drop reporting and CPU selection on `memoryhunter`.
  Enumerate 4,072 unique probe IDs. With `-Z`, drain a zero-match program
  without an error. An invalid runtime buffer resize emits a library fault
  and preserves BEGIN value 47 and END value 53. At 1 KiB dynamic storage,
  five typed drop reports total 1,404, matching native STATUS. All 13
  ticks with `cpu=3` report core 3. Confirm DevKit power off.
  `cpu/dtrace-runtime-live.YFDaI9/verified-runtime.json`

- [x] Match programmable DTrace records to independent title witnesses.
  A host0 fixture emits process creation, start and exit, plus worker
  thread creation, start and exit. All ten scheduler probes fire for the
  title. Aggregate 23,576 interrupt entries, 23,579 returns and 420
  VBlanks during the capture. Match the delay argument, return code,
  the four copied path bytes and the string operations. The five-frame
  stack action returns one PC. The SDK-compiled fixture matches CPU,
  affinity, priority, worker name and kernel classification, and emits
  six raw hardware parameter values. Native DTrace time deltas still
  need elapsed-time calibration for this firmware and clock setup.
  `cpu/dtrace-provider-retry.fXM14C/verified-providers.json`
  and `cpu/local-elf-provider.orXP2q/verified-sony-values.json`

- [x] Decode both GPU RZR Cg association formats with `rzr.py`.
  Run the stock SDK archive reader on two fixtures containing legacy,
  indexed and filename-only associations. Match the descriptors, UTF-8
  paths and raw SDB data at its model callbacks. Extract the embedded SDB
  and keep SGX, PMON and association bytes intact across replay edits.
  `gpu/cg-associations.5AsR4B/verification.json`

- [x] Write native indexed path-only Cg associations. The original GPU
  archive body and Cg serializer emit five staged records, including a
  duplicate path, an external path and embedded Japanese filenames.
  The project CLI matches all descriptor, filename and payload bytes,
  including the four-byte empty payload in each path-only row. Appending
  one reference to the stock archive preserves its SGX and all original
  records. The stock reader accepts the resulting six associations.
  `gpu/native-cg-save.WRQ59W/verification.json`

- [x] Upgrade legacy Cg associations when appending to a GPU RZR.
  The first-frame compiled-program registry and both embedded GUID words
  resolve the old entries to the same 8 fragment and 10 vertex slots as
  the original reader. The two retained SGX frames match all 30 program
  GUID pairs. The stock archive reader accepts all 22 upgraded and added
  rows. The original SGX, embedded SDB and filename bytes are preserved.
  Eight bad identities or slot conflicts leave no output file.
  `gpu/legacy-cg-upgrade.0v3yQP/verification.json`
  An authored combination of two retained frames also matches all eight
  first-frame GUID pairs and excludes two pairs found only in the second.
  `gpu/legacy-cg-upgrade.0v3yQP/two-frame/verification.json`

- [x] Export native Occam static-analysis tables. Round-trip the stock
  SELF XML and SQLite exports, preserving each format's documentation
  and data rows. Use a matching VitaSDK ELF to export the same 302
  function names, addresses and sizes from the ELF or its packaged SELF.
  `cpu/occam-static-analysis.TpVgMK/verification.json`

- [x] Run `occam.py load` without an output path on `memoryhunter`.
  A staged SELF reaches the display checkpoint. A local VitaSDK ELF is
  packaged and staged, and its workload writes both expected checksums.
  The packet log has two normal launches. PAMP starts only in the
  separate query test between launches. The staged SELF remains available
  to the title. Verify power off.
  `occam-launch-pamp.Tc7loP/retrieved/verified-launch-pamp.json`

- [x] Verify native PAMP bookmark configurations and uncompressed range
  reads. Read back the channel-4 and channel-6 masks routed to unit 1 and
  all 20 known host bookmarks. Compare 65,664 uncompressed bytes from
  offset 128, across two packets, to the same window in the compressed
  91,136-byte secondary trace. The idle GPU query returns four zero words.
  `occam-launch-pamp.Tc7loP/retrieved/verified-launch-pamp.json`

- [x] Verify native Sulpha file capture and bookmark IDs on `memoryhunter`.
  A title opens and closes its own 551,608-byte `.sul`. The file writer
  uses typed attribute `0x8a` for bookmark IDs. Read back IDs `0x1234`
  through `0x1238` with the five expected phase names, and convert the
  file to 1,186 datastore events. Resolve `Named fixture tone` to the
  512-byte active PCM buffer. Verify power off.
  `sulpha-ult-rebuilt.cTqpw5/verified-native-file.json`

- [x] Verify saved ULT and fiber notes in a running DevKit snapshot.
  With the SDK's `libult.suprx` staged beside the title, capture one
  waiting ULThread. Match the exact waiter and semaphore addresses
  printed by the app, the wait-pool reference and the saved fiber
  context. The core file is 1,608,800 bytes. Confirm native snapshot
  completion, successful detach and DevKit power off.
  `ult-native-notes.z5I7cS/verified-ult-notes.json`

- [x] Reconstruct a suspended fiber stack from a native full snapshot on
  `memoryhunter`. Match the three fixture calls and exact resumed PCs
  through SceFiber using its 400 captured unwind-table bytes and the
  matching title ELF. Verify unavailable registers and an unstarted
  fiber. Use a separate native ULT dump to match a running fiber's
  worker registers and PC. Compare both dumps' four fiber records
  against the stock Target Manager note reader. Confirm power off.
  `core/native-fiber-stack.ei5JT1/retrieved/verification.json`
  `core/native-fiber-stack.ei5JT1/stock-note-verification.json`
  `core/native-fiber-stack.ei5JT1/linux-verification.json`

- [x] Unwind the suspended fixture fiber in live GDB 16.3. Match
  the saved PC, SP, LR, R4 and the three application frames using the
  matching ELF and current SceFiber unwind ranges. The wire shows
  184 memory reads and zero register, memory or breakpoint writes.
  In the same boot verify DTrace source overrides for speculation size,
  stream count and automatic resizing, then power off.
  `debug/live-fiber-buffer-acceptance.3NMWB1/retrieved/verification.json`

- [x] Select a running application fiber and its owning thread during
  the same GDB stop. Compare all 17 ARM core registers and three exact
  user-code frames. Independently match the fixture's native identities,
  confirm 216 DBGP memory reads and zero register, memory or breakpoint
  writes, detach, check the resumed process, then power off.
  `debug/live-running-fiber-acceptance.v4kOm6/retrieved/verification.json`

- [x] Verify interactive Sulpha recording on `memoryhunter`. Hold after
  negotiation, press Enter, observe live LoopCount values 4, 10, 16,
  21 and 27, enter `bookmark first-pass`, and stop before the time limit.
  Reopen the resulting native datastore and recover all 218 reported
  events plus the user bookmark at its capture timestamp. Verify power off.
  `sulpha/interactive-live.KU9wnw/verified-interactive.json`

- [x] Query native open file descriptors through `monitor files` on
  `memoryhunter`. Match two handles and the owner PID against fixture
  output. Verify positions 17 and 37, lengths 4,097 and 6,503, and both
  original and resolved paths, including the `app0:` alias to `host0:`.
  The query also reports the kernel-owned TTY descriptors. Detach and
  confirm DevKit power off.
  `dbgp-files-clock-retry.OWPo2r/retrieved/verified-files-clock.json`

- [x] Verify Occam AppMgr path options on `memoryhunter`. A fixture
  reads its default app0 file, the redirected file via `-d` with a
  Vita path and a host path, and the mapping-file override with both
  `-d` and `-M`. Match the four witness files and the native file requests.
  Confirm DevKit power off after the force-off fallback.
  `occam-paths-live.UMg06b/retrieved/verified-launch-paths.json`

- [x] Measure paired DTrace clocks on `memoryhunter`. The same 60
  syscall entries preserve native `timestamp`, `walltimestamp`, and
  independent title monotonic brackets. The wall and title spans
  agree within 12 microseconds over 3.503 seconds. The native span is
  0.875 seconds. The same-capture model fits a scale of 4.00134 with
  a 16.225 ms maximum residual. Calibrated output preserves the raw
  fields. Earlier captures have different rates. Confirm power off.
  `dbgp-files-clock-retry.OWPo2r/retrieved/verified-clock-pairs.json`

- [x] Verify native DTrace `vtimestamp` and `walltimestamp` on
  `memoryhunter`. An SDK-compiled D program records two tagged delay
  syscalls from the exact fixture PID and TID. Both virtual clock samples
  fit the title's independent thread run-clock bounds and both epoch
  samples fit its independent RTC bounds. The capture has zero drops
  and errors. Confirm power off.
  `cpu/dtrace-tagged-clocks.MPCF76/live.95sCXm/retrieved/combined.verification.json`

- [x] Test `ucaller` with two verified ARM call sites on `memoryhunter`.
  Both SDK-compiled programs record tags 41 and 42 for the fixture's
  thread. The firmware supplies zero for all four caller fields. The
  depth-four request retains a single raw PC, `0x00c90040`, for each
  event. The positive caller check remains open. Confirm power off.
  `cpu/dtrace-user-caller-witness.mWoCfj/live.BhMlCt/retrieved/`
  `cpu/dtrace-ucaller-offline.RhMM6A/raw-verification.json`

- [x] Verify native DTrace buffer sizing in automatic and manual modes
  on `memoryhunter`. Both modes round a 1,031-byte request down to 1,024,
  retain both markers and report zero drops and errors. In isolated stock
  3.65 ARM execution, the automatic mode retries at 512 bytes after a
  mocked allocation failure. The manual mode returns ENOMEM.
  `cpu/dtrace-buffer-alignment.WH7VIC/live.vW5hjW/retrieved/verification.json`
  `cpu/dtrace-buffer-alignment.WH7VIC/emulation.json`

- [x] Verify ten declared ARM USDT arguments on `memoryhunter`. The
  SDK-linked fixture supplies distinct nonzero values to all ten slots
  on two calls. Both native records match R0–R3 and return zero for all
  six stack-supplied values. Both records match the fixture PID and TID
  and the capture reports zero drops and errors. The repository's native
  `-G` linker build independently produces the same argument values.
  `cpu/dtrace-high-args.x4Rh39/live.xGZ2wi/retrieved/verification.json`
  `cpu/dtrace-native-arity.zhAJQw/live.wPacFL/retrieved/verification.json`

- [ ] Witness native DTrace `proc:::exec-failure`. The bare missing-file
  spawn on `memoryhunter` returned DRFP `0x11002` followed by LOADP
  `0x30083` with detail `0x80010058`. All five probe clauses enabled.
  The capture contains both boundary markers and no image-load probe
  event. Confirmed power off.
  `cpu/dtrace-high-args.x4Rh39/live.xGZ2wi/retrieved/deci-exec-failure.log`
  A same-owner `app0:` comparison observes LOADP `0x3000a` for the
  missing replacement, with neither image-load probe. A present
  replacement and a second image with an unprovided, unused import
  each produce `exec` and `exec-success`. The second image reaches
  `main` and exits zero. All three captures have zero errors and drops.
  `cpu/exec-ordinary-link-error.h2BhRY/combined-verification.json`
  A later 3.65 run opens an original, unconverted development ELF
  and reports AppMgr LOADP `0x30028` without either exec probe. An
  installed SDK package executes through AppMgr with `exec-success`.
  Bare normal launch and bare create-only at the tested `ux0:` path
  both return `0x3000a` without image-load probe traffic. Promoter
  verifies the disposable package was absent before and after the run.
  `cpu/exec-image-qualification.SQBl3l/image-route-verification.json`

- [x] Verify positive native `proc_system` on `memoryhunter`.
  Query the running stock shell PID and trace the exit of a disposable
  stock SDK package at its confirmed LOADP PID. Both return system 1
  and game 0. A positive `proc_game` result still requires a title
  classified as a game by the firmware. Confirm package removal and
  power off. `cpu/dtrace-process-classes.mNHdVq/live.zeceo5/retrieved/observed-classification.json`

- [x] Verify `progenyof` on `memoryhunter` with an ordinary AppMgr
  replacement. A rooted process returns 0 for its own PID in all 23
  samples. The replacement returns 1 for its direct parent in all 12
  samples. DBGP and DTRACEP agree on both PIDs and parent PIDs. Both
  captures report zero errors and drops. Confirm fixture removal and power off.
  `cpu/dtrace-progenyof.xDALMG/attempt2/retrieved/live/verification.json`.

- [x] Compile mixed DTrace selectors through the AArch64 Linux adapter
  and execute them on `memoryhunter`. The numeric `-i` and textual `-n`
  BEGIN clauses emit 41 and 43. A filtered `-P` clause emits 47 at END.
  The firmware reports five matched enablings and zero drops or errors.
  Confirm power off.
  `dbgp-resource-retry.9v1wLD/retrieved/mixed.jsonl`

- [x] Verify DBGP memory blocks, extended thread records and stack
  usage through the GDB bridge on `memoryhunter`. Match both allocation
  IDs, base addresses and sizes (8,192 and 20,480 bytes). Decode the
  main thread's delay wait at 14,000,000 microseconds. Its peak stack
  use of 4,360 bytes exceeds current use by the fixture's 4,096-byte
  local array. The instrumented fiber reports current use 184 and peak
  use 4,120, matching 8,192 context bytes minus the SDK margin of 4,064
  and the first 8-byte fill word omitted by that margin. A disabled
  check preserves unavailable values. Detach and verify power off.
  `dbgp-fiber-measured.TrMSYU/retrieved/verified-resources.json`

- [x] Capture startup PFT through Occam's registered default DevKit.
  On `memoryhunter`, resolve the stored hardware ID to live unit 1
  despite stale unit 99. Start capture and archive a fixture with all
  262,144 expected leaf calls. Verify the control socket is removed,
  reopen native DBGP over the relay and confirm power off.
  `cpu/occam-default-live.w2wVQ2/verified-default.json`

- [x] Exercise Occam's integrated startup capture controls. Verify the
  three native buffer allocations, a no-deadline capture stopped after
  191,279 PC hits, and direct XML and SQLite exports with the exact ELF.
  A wrapping 1 MiB startup capture retains 81,107 hits. The headless
  fixture preserves two empty screenshot slots after VCP refuses the
  framebuffer queries. Confirm power off.
  `cpu/occam-load-controls-live.I1URhx/retrieved/verification.json`

- [x] Save a native startup-capture screenshot from a display workload.
  Match all 522,240 pixels to the final blue frame and retain 124,820 PC
  hits. The initial screenshot slot is empty because VCP returns
  `0x2b002` while the title is still at its initial stop. Confirm power
  off.
  `cpu/occam-startup-display.Ap9xm1/retrieved/verification.json`

- [x] Evaluate native Occam CPU warnings and capture metadata. Match
  warning definitions, values and order across 13 stock RZR fixtures.
  Check the utilization rule against 48 saved exports, include the exact
  90-percent boundary and missing scheduler data, and preserve 116 bytes
  of PSCI metadata through PC-sample archive conversion. Fifteen comparable
  native capture metadata fields match stock. The local content-derived
  capture ID and local file path depend on the exporter.
  `cpu/occam-warnings.ee1TbX/verified-stock-warning-analysis.json`

- [x] Compare native GPU metric ranking arithmetic and correlation.
  Run the SDK routines under Unicorn with the CRT square-root call
  supplied by the host. Match 10 scores, 100 coefficient pairs, and
  90 timestamp boundary cases. For a real M0 capture, match all 188
  full-series scores and 188 selected-window scores, and each
  correlation coefficient across 490 aligned samples.
  `gpu/metric-analysis.WmJypd/verified-device-file.json`

### Attached Occam and PAMP verification

- [x] Run the integrated Occam startup hooks with `load --cpu-trace`.
  Verify a 350 ms title-start timeout before PAMP START, a 700 ms
  elapsed capture, both title hooks and a two-frame stop. The latter
  two archives contain 120,672 and 60,234 PC hits respectively.
  Match all four typed DBGP process-start events and their native
  timestamps to the corresponding LOADP creates, and observe the
  subsequent managed kills. Confirm power off.
  `cpu/occam-startup-trigger-relinked.wuINL5/retrieved/occam-verification.json`
  `cpu/occam-startup-trigger-relinked.wuINL5/retrieved/typed-process-events.json`

- [x] Discover matching local VitaSDK VELFs for startup and attached
  Function Sampling. The startup run skips a modified first candidate
  and embeds 168 functions. Export the saved RZR without a local ELF
  and resolve `pc_sample_hot`. An invocation-local clear and wrong-only
  search save a runtime-only archive. An attached run reuses the saved
  directory, resolves the same function and leaves the title running.
  Confirm power off.
  `cpu/occam-local-elf-live.X4oELd/verified/verification.json`
  `cpu/occam-local-elf-proof.3JOrPY/stock-elf-path-semantics.json`

- [x] Capture title-triggered PFT from the only eligible running title on
  `memoryhunter` with `occam.py cpu-trace`. Run once with the matching
  ELF and once with only the SELF staged. In the second run, store 13
  runtime executable regions in the archive and decode by address. Both
  runs match the expected 131,072 calls per thread, preserve the same
  running PID and stop at the title hook with no buffer overflow. The
  runtime-only export uses no ELF. The stock Occam clipping behavior
  remains an open compatibility issue. Confirm DevKit power off.
  `cpu/occam-attach-live.me62Vi/verified-attached.json` and
  `cpu/occam-runtime-only.CeEejv/verified-runtime-calls.json`

- [x] Verify native PAMP ARM, counter and GPU trace creation and removal.
  The DevKit emits 3,491 PTM records, 913 native counter packets at an
  exact 33,300-tick interval, and 1,828 nonzero GPU samples. Each stream
  returns zero bytes after its removal. The CPU fixture produced zero
  counter values, so the trace test verifies cadence and removal.
  `pamp-remove-arm-live.eBRkgH/retrieved/verified-native-types.json`

### Saved analysis and DevKit checks

- [x] Run stock PDS heatmap draw queries across 24 M53 scene ranges from
  Sony and VitaSDK replay. Match 7,274 draw rows over 5,243 tiles, including
  each tile's draw count and PDS time. Run the SDK image compositing routine
  with 144 combinations of mode, MSAA, microtile setting and background
  visibility. All 1,327,104 pixels match. Verify an exported 960×544 SGX
  overlay, selected draw coverage and both numeric label modes through the CLI.
  `gpu/heatmap-presentation.r1UlsF/`

- [x] Reconstruct front and back GXM visibility-test indices and vertex
  fences in a native SGX from `memoryhunter`. Verify both index updates
  per face, deferred state restoration and fences before draws 2 and 4.
  Relocate each fence's PDS and USSE addresses. Five color readbacks match
  across both players for 10,444,800 bytes. Confirm power off.
  `gpu/gxm-fence-visibility.UwvD0K/verified-fence-visibility.json`

- [x] Reconstruct vertex texture bindings and usage from captured vertex
  GXP sampler metadata and PDS DMA. The live fixture switches slot 3 after
  two draws use the first texture. Query both allocations and relocate the
  descriptors for replay. Two vertex-output experiments match all 256 bytes
  across both players and all eight positions agree with the shader's expected
  offsets. Confirm power off.
  `gpu/gxm-vertex-texture.gk3pNR/vertex-output.km2DiZ/verified-geometry.json`

- [x] Export BMP, GIF, JPEG and PNG texture previews with optional flips.
  Verify four captured texture levels in each format and preserve their
  original byte hashes. A four-color fixture verifies both flip axes in
  all 16 format/flip combinations. JPEG uses its lossy encoder.
  `gpu/texture-image-formats.VHFuzB/verification.json`

- [x] Verify DTrace flow labels, probe reports and stack indentation on
  `memoryhunter`. The flow witness emits 242 records, with 60 exact sets of
  entry, duplicate, duplicate and return. The USDT report names both probe
  descriptions and resolves three argument types. The stack fixture verifies
  all 180 records at 3, 0 and default 14 spaces. Both captures show zero
  errors and drops. Confirm power off.
  `cpu/dtrace-flow-live.EKWqRS/` and `cpu/dtrace-probes-stackindent.TnCfyT/`

- [x] Compare standalone compiler and buffered DTrace output with stock.
  The compiler listing matches four native DIF instruction and operand rows
  and both return types. Verify native API version and preprocessor dispatch.
  Buffered output matches all 58 callback blocks from saved DevKit data,
  preserving aggregate flags, raw previews and literal NULs. Verify all ten
  stock drop message formats.
  `cpu/dtrace-standalone-reports.Ucc8wu/` and `cpu/dtrace-buffered.e5hY4N/`

- [x] Compare Occam ranking, source, summary and hierarchy queries. Match
  140 stock rank rows, 302 EXEM function identities and two relocated source
  groups. Verify five captured summary datasets and both native core/idle
  denominators. Forward and reverse queries match the stock function tree,
  three reverse waiter paths and six nested marker rows. Whole-capture
  exported marker context switches retain the SDK's inclusive alias.
  `cpu/occam-function-report.Vzd9nC/`, `cpu/occam-summary.cAD24G/` and
  `cpu/occam-hierarchy-ranges.luOnnx/`

- [x] Compare Sulpha capture-clock PCM, typed queries and native Save
  Selection. Match 440 packet boundaries, 1,448,540 reconstructed audio bytes,
  frame placement, indexed event seeks and the saved voice route timeline.
  A 1–2 s selection opens in the SDK with 28 starting nodes and 275 events.
  Raw PCM export matches both buses and retains the complete crossing packet.
  `sulpha/audio-time-query.ftB4pR/`

- [x] Convert a filtered late-attach Sulpha capture with a matching schema.
  The original raw capture omits the PCM profile and retains three
  source teardown events. The existing `--schema-raw` option supplies
  the exact recorded definition. The SDK reader accepts all 383
  events and six seek checks. Event and index bytes match the
  control with the same profile present in its raw stream.
  A separate census checks 31 ordinary raw conversions and 36
  byte-identical datastore copies. The missing-profile refusal
  publishes no output when the companion is omitted.
  `sulpha/retained-capture-roundtrip.3RNXHV/{verification,stock-late-attach/verification}.json`
  `sulpha/schema-fallback-writer.bOkkV3/verification.json`

- [x] Save a selection directly from a raw capture with a companion schema.
  `--save-as --capture-range` uses the existing exact wire-profile
  fallback when paired with `--schema-raw`. Five independent
  direct exports match their explicit two-step archives. The original
  reader accepts 1,051 events and 22 seeks. The teardown range keeps
  nodes 31, 26 and 12. Three refusal cases leave no output and a
  separate control preserves a pre-existing destination.
  `sulpha/late-attach-direct-selection.4U6Vdb/verification.json`
  `sulpha/raw-schema-save-selection.YkaQmH/verification.json`

- [x] Inspect raw Sulpha captures with companion agent profiles.
  Raw queries use the matching companion when the capture omits an
  agent profile. Embedded profiles take precedence. The retained
  late-attach capture matches 378 typed events, including PCM
  teardowns for nodes 31, 26 and 12, across eight views and both
  cursor directions. A second control matches 915 raw events, four
  NGS graph snapshots and a PCM property history.
  `sulpha/raw-view-profile-fallback.yntRrd/verification.json`
  `sulpha/raw-view-profile-fallback.yntRrd/cursor-verification.json`
  `sulpha/raw-view-schema.97tSeu/verification.json`

- [x] Save and trim stable UTC and Local Sulpha time selections.
  Sixteen tagged outputs match their untagged selection controls
  across 4,522 events and 252 snapshot nodes. The original reader
  agrees on event identity, binary timestamps and 96 seek checks.
  Event and index records retain the native timestamp kind. Local
  snapshot records preserve CLR wall-time date data.
  UTC and Local outputs also pass reselection and NGS cursor
  checks. Twelve of 13 headless original writer comparisons match
  the full event and index sections. The portable writer preserves
  source order among equal timestamps. The original queue reorders
  those records in the engineered tie case.
  `sulpha/retained-tagged-selection-roundtrip.Em82w1/verification.json`
  `sulpha/retained-tagged-selection-roundtrip.Em82w1/reselection-verification.json`
  `sulpha/stock-tagged-selection.9WYoei/verification.json`

- [x] Save and trim chronological mixed UTC and Unspecified Sulpha clocks.
  Ten paired selections match the untagged controls while keeping
  the original per-event binary timestamps and snapshot creation
  date data. The original reader accepts 4,672 events and 60
  seeks, and the paired comparison covers 112 snapshot nodes.
  Eight independent original Save Selection windows match 3,067
  event records and 35 seek entries byte for byte. Mixed Local
  clocks and backward wall times leave the destination absent.
  `sulpha/retained-mixed-selection-roundtrip.Rk9d12/verification.json`
  `sulpha/stock-mixed-selection.WsNX71/verification.json`

- [x] Preserve later teardown times in Sulpha selection snapshots.
  The snapshot keeps the graph and properties at the cursor and
  records the first later teardown of each verified incarnation.
  Nine headless original-analyzer windows match all 208 node
  timestamps and 2,095 selected records. The independent paired
  check restores 111 missing teardown fields across four selections
  with identical event and index bytes. Reselecting from a saved
  output preserves all 28 known lifetimes. Retention trim passes
  its previous byte comparison.
  `sulpha/stock-snapshot-lifetimes.0eehOi/verification.json`
  `sulpha/retained-snapshot-lifetimes.s80Wv9/verification.json`

- [x] Save and trim chronological Local time across a forward offset change.
  Eleven original-analyzer windows match 3,874 event records,
  47 checkpoints and 308 node lifetime fields. An independent
  wall-time comparison covers eight exports, 3,271 events and
  140 snapshot nodes with 46 original seek checks. A Save Selection
  stop inside the skipped hour includes the first crossing event.
  Starts in the skipped hour and backward wall clocks fail before
  publication.
  `sulpha/stock-forward-selection.gNkuKV/verification.json`
  `sulpha/retained-forward-transition-selection.yTbIZv/verification.json`

- [x] Save a Local fall-back selection within one recorded occurrence.
  The original cursor date data and per-event binary timestamps
  survive selection when the capture proves one occurrence of
  the repeated hour. Nine stock windows match 2,848 events and
  252 node lifetimes. Seven independent selection and trim
  controls verify 1,750 events and 38 original-reader seeks.
  A capture spanning the actual rollback still refuses. The
  original cursor clamp emitted the first event for four different
  requests on that capture.
  `sulpha/stock-fallback-selection.hurhp8/verification.json`
  `sulpha/retained-fold-selection-roundtrip.DayNeb/verification.json`

- [x] Verify Sulpha Brief, Detailed without negotiation and group/property
  filters on `memoryhunter`. Compare outgoing frames and acknowledgements.
  The saved projection keeps the requested Rack, Voice, API, Module, Named
  Object and five message events with their specified fields. The disabled
  PCM agent emits three empty teardown notices and zero PCM sample bytes.
  Confirm power off.
  `sulpha/filters-live.EWVWSp/verification.json`

- [x] Capture native Function Sampling at startup and during attachment
  with only the title's SELF staged. Both captures save 13 executable regions.
  Later ELF symbolization finds 133,742 startup hits and 233,189 attached hits
  in `pc_sample_hot`. A third capture matches every raw address and hit count
  against its authored RZR. Confirm power off. An offline stock reader
  comparison separately preserves 188,297 hits.
  `cpu/occam-pc-runtime-live.tGIGzt/verified-native-pc.json` and
  `cpu/occam-pc-runtime.N5qYOm/verified-pc-runtime.json`

- [x] Compare PFT hierarchy selection over a complete scheduler slice.
  Stock Occam and Linux agree on one `frame_work`, 500 nested `increment`
  calls and 108,918 scheduled ticks. A blocking-call pair verifies membership
  using PTM endpoint anchors.
  `cpu/occam-hierarchy-ranges.luOnnx/pft-selection/verified-range.json`

- [x] Replay DTrace aggregates by CPU from a two-core SDK-compiled native
  capture. Verify counts and sums alongside combined clear, truncate,
  normalize and `printa` results. Match the native zero-initialization
  behavior of per-CPU min/max and linear histogram slots.
  `cpu/dtrace-aggpercpu.B5m39C/verification.json`

- [x] Verify a Sulpha registered command and late attachment on
  `memoryhunter`. The read-only command receives the exact witness value.
  Missing profiles are rejected before sending. For an already-active
  NGS graph, normal `StartTracing` recovers three named voices and racks,
  the active route, the 48 kHz player and the named sample. Confirm power off.
  `sulpha/status-attach.1OgLjt/verification.json` and
  `sulpha/sulpha-command-live.u5LbdX/verification.json`

- [x] Compare the texture range operation with the Windows SDK color
  matrix and GDI renderer. Match all 4,608 RGBA pixels across nine ranges,
  including half-step rounding and premultiplied alpha.
  `gpu/texture-display-range.gexQ6S/verification.json`

- [x] Compare frame statistics with native Razor on 16 complete fragment
  brackets from three saved DevKit captures. Match duration, idle and active
  time, four-core phase averages, overlap, utilization rankings and frame
  means. Both calculators receive the same observed boundaries and job kicks.
  `gpu/frame-overview.y5RjMO/stock-comparison.jsonl`

- [x] Compare the last native GPU frame's fragment boundary with the stock
  Razor scanner at `PSP2Razor.dll+0x202fcb`. Standalone scans verify that
  a matching kick needs the same PID, both native tags and the next
  unsigned frame number. Feed decoded kicks from three saved DevKit
  captures to the stock scene and frame builders at `+0x2044a0` and
  `+0x202990`. Match all 31 complete scene identities and all 16 frame
  numbers and exact fragment endpoints. Mask the final next frame's
  scene eligibility while retaining the kick and match the same 16 frames
  through the fallback. The stock scene builder and the decoder leave
  the initial partial frame unnumbered at the scene level.
  `gpu/frame-last-bracket.ThPMBZ/`

- [x] Verify the stock `ENABLE_RAZOR_GPU_CAPTURE` and `ENABLE_RAZOR_HUD`
  build switches. Preprocess all 18 SDK 3.570 libgxm sample sources that
  carry both flags as ARM in all four combinations. Verify module load
  and unload calls and snapshot trigger presence in all 72 variants.
  This comparison exercises the compiler definitions at preprocessing.
  `gpu/sdk-sample-flags.iH67wd/preprocess.jsonl`

- [x] Verify the native GPU histogram data model. Match the integer average,
  maximum and column ranges of 842 bars across 35 synthetic and captured
  metric views. Match the selected-range unsigned sum in every case.
  `gpu/metric-envelopes.ClVEwd/verification.json`

- [x] Compare stock Sulpha waveform, filter and bookmark data. Match 972
  waveform columns in both saved buses and boundary-impulse fixtures.
  Match call and trace filters by event index and verify 14 adjacent
  bookmark steps, including two rows with the same capture tick.
  `sulpha/waveform-and-logs.OSzETt/`

- [x] Match the stock Sulpha voice meter on saved and long signed 16-bit
  PCM fixtures. Compare 212 channel results from saved captures and
  494 long-duration channel results, including incomplete blocks, unwritten
  ranges and both endpoints of each meter window.
  `sulpha/long-voice-output-meter.Xv9JGt/verification.json`

- [x] Match Sulpha's combined inactive filter and typed scalar histories.
  Compare 537 filtered trees and 2,151 points in 1,149 property histories.
  Check native bypass, active paused voices, snapshot creation points and
  teardown channel values.
  `sulpha/graph-filters.PBZfqb/verification.json`

- [x] Preserve Function Sampling's recorded timing separately from the
  scheduler's `CaptureLength`. Both stock Occam and Linux retain a zero
  length for empty scheduler data. The retained standalone PA and its
  authored RZR agree on a 249,969,069-tick recorded interval. Verify a
  no-timestamp archive preserves every hit and reports an unknown interval.
  `cpu/occam-pc-time.z88deD/verified-pc-timing.json`

- [x] Change host0 case mode and root during one live session. Verify the
  device's mismatched-case open fails in exact mode and succeeds in folded
  mode. Switch to a root with spaces in its path and read both a newly opened
  file and the original held descriptor. Observe both case notifications and
  the root notification. Confirm power off.
  `network/host0-settings.jtAmOd/retrieved/verification.json`

- [x] Launch a DevKit fixture with the stock native mapping sample. Verify
  AppMgr opens the mapping file, reads one app0 file from the base directory,
  selects a second through a translucent patch and reads the scratch
  savedata0 directory. The packet log identifies every backing file. Confirm
  power off.
  `network/native-path-mapping.xgyxrk/verified-native-mapping.json`

- [x] Match the stock core-object summary and collections. The x64 SDK
  note reader decodes 457 records from 11 saved DevKit dumps. Two format
  fixtures cover all 21 collections and five older layouts. Both Linux
  summary entry points match all 13 original SDK tables byte-for-byte.
  `core/object-summary.EKZmiX/verification.json`

- [x] Compare anonymous DTrace enable artifacts from the Linux compiler
  and detached SDK DLL. Match the program, ERROR and options properties
  after normalizing opaque action IDs. Verify that 3.65 has no anonymous
  initial state to acquire with `-a`.
  `cpu/dtrace-anonymous.oNqbuD/verification.json`

- [x] Verify title-owned ScePerf CPU and marker buffers. Capture 12 CPU
  activity records across four cores. Load ScePerf and start PMON on the
  emitting thread, then recover two six-record nested marker batches from
  alternating buffer offsets. Confirm both fixtures exit cleanly and the
  DevKit powers off.
  `cpu/title-buffers-live.TXd1pV/verified-activity.json` and
  `network/console-cache.XHXz1w/verified-marker.json`

- [x] Replay multiple captured controller clips and generate seeded input.
  Observe ordered button transitions, analog LX 80, a front touch and the
  final neutral state on the DevKit. Match two seeded 18-record CTRL files
  and verify shuffle order independently with a host fixture.
  `controller/playlists-and-random.7hp5Bl/retrieved/verification.json`

- [x] Record and play controller files on standard streams. Decode
  56 legacy and 32 extended records emitted to stdout. Replay all three
  CTRL versions on stdin and verify that a v1 input reaches the title
  before the producer closes the pipe.
  `controller/stdio-live.NjyNjU/retrieved/ctrl-verification.json`

- [x] Compare controller dead-zone, analog noise and touch reduction to
  the original recorder callbacks. Match bytes across 26 cases and 8,926
  captured and synthetic input records, including controller ports and
  final duplicate handling.
  `controller/record-filters.PwleEZ/verification.json`

- [x] Stop unbounded controller capture with Ctrl+C. Wait for native
  sample packets before interrupting. Verify the firmware STOP
  acknowledgment, final CTRL v1 data and a v3 bundle with two VCP frames.
  `controller/manual-stop-live.TcGk7C/retrieved/verification.json`

- [x] Verify the pad, touch and combined controller capture masks in both
  legacy and extended modes. All six native captures contain exactly the
  requested record types. Touch records cover both panels. Confirm six
  native STOP acknowledgments and power off.
  `controller/channel-masks-live.HFuNzk/retrieved/verification.json`

- [x] Verify target DTrace rate forwarding and native schedule behavior.
  Query 75 ms aggregation, 140 ms switch and 250 ms status intervals from
  the target's raw native options DOF. Retain two events and one aggregate
  with zero reported drops. Compare delayed polling to the stock scheduler.
  `controller/stdio-live.NjyNjU/retrieved/rates/verification.json` and
  `cpu/dtrace-schedule.9ThGqA/verification.json`

- [x] Exercise console retention on the local control socket with native
  TTYP packet bytes. Verify capacity, index, eviction, retrieval and clear.
  `network/console-cache.XHXz1w/loopback-verified.json`

- [x] Send a line, a file and piped stdin to a DevKit title's standard
  input. Read 31 bytes across the three calls, including two UTF-8
  characters. Match three TTYP0 acknowledgments and independently replay
  the four typed output packets. This firmware advertises TTYP0 on the
  CP link. Confirm power off.
  `network/console-input-live.oJWVnj/retrieved/verification.json`
  `network/console-input-live.oJWVnj/retrieved/typed-console-verification.json`

- [x] Publish acknowledged TTYP0 input through the selected console
  and cache subscriptions. IDA confirms the stock server echoes after
  ACK, estimates the PA timestamp at 333 MHz, and calls the regular
  console-cache writer. On `memoryhunter`, two subscribers, JSONL and
  the cache agree on the UTF-8 bytes and timestamp. A quiet line reaches
  the title with no synthetic echo, and scoped cache clear is observed.
  `network/console-routed-echo.THWrqM/retrieved/verification.json`

- [x] Route fixed streams into named logs and write per-PID logs alongside
  the port logs. On `memoryhunter`, compare 1,695 stdout/stderr bytes,
  8,656 grouped kernel bytes and the fixture's 168 process bytes against
  the source JSONL. `console_output.py --socket --channel stdonly --pid`
  also reproduces the four retained packets for the selected process.
  `network/console-routed-echo.THWrqM/log-routing/retrieved/routing-proof.json`
  `network/console-routed-echo.THWrqM/retrieved/routed-view.json`

- [x] Filter and replay live native console output on `memoryhunter`.
  On the merged CP route, a raw-device launch exits zero. The filtered
  CSV preserves the PID, TID, multibyte text and punctuation in the
  original XML packet. A cache subscription then returns the cached
  first launch before the same native payload from a second PID.
  Confirm power off.
  `network/console-cp-backfill.o10xL9/retrieved/verification.json`
  `network/console-cp-backfill.o10xL9/retrieved/backfill.json`

- [x] Observe a registered DevKit's stdout while its debug host is active.
  The observer registers only TTYP0 over the shared CP relay. Its CSV
  matches the launcher transcript's native PID and stdout text. After the
  observer exits, the original LOADP control socket still answers.
  Confirm power off.
  `network/registered-console-view.kUKjkz/retrieved/verification.json`

- [x] Verify native kernel console retention and scoped clearing on
  `memoryhunter`. The CP-backed cache returns 12 port-147 packets with
  all 744 bytes and identities matching the live event log. Clear that
  port and verify the other cached packets are unchanged. Confirm power
  off.
  `network/target-discovery-runner.imq3AP/extra-console-cache-live.uQleGf/retrieved/verification.json`

- [x] Verify the six native process reports through `tm_reports.py`
  on `memoryhunter`. Match the fixture PID and main TID, enumerate all
  four idle core threads, and match its four owned loopback sockets and
  29 queued receive bytes. The wire shows exactly two scoped read
  snapshots. The fixture resumes and detaches after each and retains
  its identity. Verify interactive help and process listing, then
  terminate the owned fixture and confirm power off.
  `network/tm-report-dispatch.PuIm6Z/live.fePecT/retrieved/verification.json`

- [x] Run `fsinfo` and `pmemory` through `tm_reports.py` on the
  owned DevKit session. The 35-byte options text matches stock. Both
  process selectors read the fixture's four initialized bytes, and its
  independent counter advances after detach. Confirm power off.
  `network/tm-reports-more.dNAxpI/live-retry.8F6tVQ/retrieved/verification.json`

- [x] Verify the native heap bin checker on `memoryhunter`. Both
  private mspaces match the fixture's SceLibc statistics. The first
  has three small-bin members and the second has five tree-bin members.
  Both checks complete with zero findings. The exact process is running
  before and after the read-only snapshots. Confirm power off.
  `core/heap-tree-check.jaM2jx/live.HU1JZo/retrieved/heap-results/verification.json`

- [x] Verify SDK heap text through the live inspector. Both captured
  heaps produce stock chunk tables and exact system sizes of 131,072
  and 262,144 bytes with zero errors. After the report, the native
  process query reports the same PID running. Confirm power off.
  `core/heap-tree-check.jaM2jx/live-sdk-text.JVASvQ/retrieved/heap-results/sdk-text-verification.json`

- [x] Verify the combined registered monitor on `memoryhunter`. The
  read-only observer receives 72 records across 10 kinds, including
  native CP Vita mode and the fixture's console and normal exit. Its
  timed exit preserves the debug host's exact registered session.
  Confirm power off.
  `network/registered-monitor.X4w7nI/live.KRWhs7/retrieved/verification.json`

- [x] Verify the combined monitor's Event Viewer and registry fan-in
  on `memoryhunter`. Match the fixture's native process-spawn record by
  payload PID. Receive exactly the two new records from a disposable
  registry and preserve the original debug host identity. The passive
  schema notification is covered by retained wire evidence.
  `network/registered-monitor.X4w7nI/fan-in-witness.7ULZJ1/live.5DuaVt/retrieved/verification.json`

- [x] Verify duplicate-socket monitoring against the same physical
  DevKit. Two operands resolve to one observed unit. The monitor returns
  one copy of each expected native target, console and Event Viewer
  spawn record, tags those rows and preserves LOADP ownership. Independent
  units are verified by the two-unit loopback fixture.
  `network/registered-monitor.X4w7nI/fan-in-witness.7ULZJ1/duplicate-live.4UdpWD/retrieved/verification.json`

- [x] Follow a new registration for an already-owned target on
  `memoryhunter`. With an empty scratch registry, the monitor reports
  additions and emits one native mode observation only after the owned
  DevKit is registered. Deletion and re-addition preserve that observer
  and the original debug session. Confirm power off.
  `network/monitor-registry-live.4r82cv1t/retrieved/registry-follow/verification.json`.

- [x] Verify read-only CP firmware mode while VitaOS is powered off.
  The five native PMEP words report board 4, package 1.3.0.1, recovery
  package 1.0.0.2 and flags 0. Battery Monitor reports normal CP mode.
  `network/cp-firmware-mode-live.1eW5D4/retrieved/verification.json`

- [x] Verify read-only package target selection on `memoryhunter`.
  Default, name wildcard, `*`, sole `@` and exact-title removal plans
  resolve the owned registered unit and served root. The package hash
  stays identical. The wire contains zero install or uninstall
  requests and no managed package submission. Confirm power off.
  `network/package-target-selection.YqqHxO/live.ZTBU7c/retrieved/verification.json`

- [x] Execute managed package install and uninstall through one registered
  TCP socket on `memoryhunter`. Publish a fresh disposable package with
  the stock SDK tool. Its exact-title Promoter query reports absent,
  installed and absent. Both forwarded DCMP completions report zero
  status and tool result, with progress at 100%. Confirm power off.
  `network/native-package-witness.25xJ7S/live.P0XB8i/retrieved/verification.json`

- [x] Compare the typed loader action to the physical LOADP header.
  Both process-created and process-exit callbacks match the first
  header byte for the same fixture PID. The process exits zero and
  the DevKit powers off.
  `debug/loader-callback-actions.RhRtoi/live.mJe7O7/retrieved/verification.json`

- [x] Match the launcher request for `sd0:` to the original client and
  server. All eight normal and suspended requests match their complete
  LOADP bytes, including root-relative and explicit-root paths, Unicode,
  spaces, arguments, priority, stack size and mapping data.
  `network/loadp-sd0-serializer.5VZpog/verification.json`
- [ ] Verify a launcher run from a mounted `sd0:` volume. On
  `memoryhunter`, RDRFP listed `ux0:` and `Memory Card:` and refused
  `stat sd0:/` with `0x1200d` (EACCES). The preflight ended before
  staging or launching a fixture. Confirmed power off.
  `network/target-discovery-runner.imq3AP/sd0-executable/live.pwKCrZ/retrieved/sd0-preflight/verification.json`

- [x] Verify an ordinary ordered shutdown with the fallback notification
  enabled. The fixture exits normally, graceful power-off completes in
  4.4 seconds and the final CP state is off. The session produces no
  forced-off notification. The fallback branch has stock and host-test
  evidence.
  `network/target-discovery-runner.imq3AP/ordered-power-live.Hw5OwG/retrieved/verification.json`

- [x] Verify console process modes against the stock classifier and the
  DevKit. Execute 108 SDK predicate cases and match the three CLI modes
  on an emulated wire. On `memoryhunter`, `--usb --cp-console` matches the
  DBGP process path to native TTYP, resolves `fixture.self`, and retains
  its game log while excluding a known non-game PID from per-PID logs.
  `network/console-process-classification.Ar5npA/classifier-comparison.json`
  `network/console-process-classification.Ar5npA/live/retrieved/verification.json`

- [x] Follow one typed monitor stream on `memoryhunter` without a log
  file. Receive 81 file, launch, console and managed-queue records over
  the same subscription. Match the native process creation and console
  output for the owned fixture PID.
  `network/console-process-classification.Ar5npA/monitor-live/retrieved/verification.json`

- [x] Launch a title with combined console, file and keyboard input.
  On `memoryhunter`, convert UTF-16 input and mixed line endings into the
  exact 21 UTF-8 bytes read by the title. Preserve its exit code 23 in
  the XML log and emit 15 CSV records to stdout. A separate PTY launch
  delivers a keystroke before Enter, reads ten expected bytes and
  restores the terminal when the title exits.
  `network/console-process-classification.Ar5npA/combined-runner/live-retry/retrieved/verification.json`

- [x] Verify the combined launcher's no-wait and timeout behavior on
  `memoryhunter`. Spawn returns with its title running. Create-only
  returns with its title debug-suspended. Idle expiry reports Timeout
  before the absolute deadline and leaves the owned title available
  for scoped cleanup.
  `network/console-process-classification.Ar5npA/combined-runner/wait-parity/live/retrieved/verification.json`

- [x] Verify the launcher's owned native debugger lease on `memoryhunter`.
  Refuse a busy DBGP channel before LOADP. Attach with flag 4 and resume
  the returned main TID. Follow the matched AppMgr replacement to exit 23,
  and kill only the owned PID in a separate native undefined-instruction
  stop.
  `network/console-process-classification.Ar5npA/combined-runner/debug-parity/live/retrieved/verification.json`

- [x] Save the owned launch's native stop report on `memoryhunter`.
  Match process and fault context against the original DBGP event,
  retain two thread records and the fault thread's 44 registers,
  and confirm termination of the same stopped PID.
  `network/console-process-classification.Ar5npA/combined-runner/stop-report-parity/live/retrieved/verification.json`

- [x] Compare managed title and CP queue transitions on `memoryhunter`.
  Observe `target_busy` followed by `target_idle` and read an idle queue
  afterward. The CP test uses a read-only property query while the Vita
  stays powered off.
  `network/console-process-classification.Ar5npA/combined-runner/wait-parity/live/retrieved/busy-proof.json`
  `network/target-discovery-runner.imq3AP/cp-queue-live/retrieved/verification.json`

- [x] Disconnect and restart the project hardfp replay player on
  `memoryhunter`. Match the native and CLI spelling of its host0 path,
  refuse a different player path, and preserve the running fixture
  after that refusal. Both successful disconnects leave the player
  absent from a fresh DBGP process list.
  `network/console-process-classification.Ar5npA/combined-runner/wait-parity/live/retrieved/replay/verification.json`

- [x] Forward three terminal keystrokes before Enter over the CP link.
  Verify native acknowledgments, backspace on the target and restored
  terminal mode after Ctrl+C. The title reads exactly `79 0a`.
  `gpu/replay-load-progress.P35WDd/retrieved/verification.json`

- [x] Verify native DTrace syscall return words against the same title's
  recorded PID, thread ID and console. A read returns seven bytes and a
  missing file open returns `0x80010002` with zero trace drops or errors.
  Match a saved `sceKernelDelayThread` return independently.
  `gpu/replay-load-progress.P35WDd/retrieved/dtrace/verification.json`
  `cpu/dtrace-syscall-return.hkeNV4/saved-verification.json`

- [x] Decode native REP load progress on both players. The stock player
  sends four notices and the project-built player sends eight. Both reach
  100 before the successful completion reply and then return identical
  2,088,960-byte color surfaces at draw 38. Graceful power-off timed out
  and the forced power-off completed.
  `gpu/replay-load-progress.P35WDd/retrieved/verification.json`

- [x] Track a draw within its scene while reading either an earlier or later
  surface. The project-built player uses a separate later allocation and
  leaves it zero when rendering the earlier scene first. A 39-draw image
  gives different tracked-through and selected-only surfaces. Compare
  native masks and 16,384-byte surfaces on the stock player's supported
  nine-scene image. A modified fixture caused a stock GPU fault before
  tracking, so stock verification uses the previously verified image.
  `gpu/replay-track-scene.5S81E6/retrieved/verification.json`
  `network/console-formats.Kfy5bv/retrieved/live-verification.json`

- [x] Apply a whole-frame draw mask and a scene-local update. Both players
  return 16,384 zero bytes with all draws disabled. A later enabled draw
  remains visible after replacing the earlier scene from a supplied
  bitmap. Verify the matching complete surface and power off.
  `gpu/replay-scene-mask.ikulBf/retrieved/verification.json`

- [x] Replay the NBA 2K16 `crowd1-a` frame through scene 2, draw 159.
  The old compiler split its vertex shader after 160 bytes. Replay then
  fetched skinning instructions that read the draw's float uniform as
  an address, matching the saved GPU fault. Keep each shader and its
  phase targets within a contiguous native allocation. Verify all 630
  shader launches offline, then match the bounded prefix and full-image
  draw-159 surfaces on `memoryhunter`. Render all 237 draws, start and stop
  native repeated replay with default and serialized submission, and
  match all 2,088,960 bytes of the repeated final readback. Confirm
  power off.
  `gpu/nba-replay-usse-span.dRQXDp/offline-verification.json`
  `gpu/nba2k16-replay-live.gOdIWU/retrieved/verification.json`

- [x] Repeat the NBA 2K16 run on `memoryhunter` with the exact player
  binary from the original fault. The recompiled REP matches the
  validated image. Render through draw 159 and all 237 draws, execute
  both `prepare-trace` submission modes, and match all 6,528,000 color
  bytes from the source SGX. Confirm power off.
  `gpu/nba2k16-replay-provided-player.LQokRp/retrieved/verification.json`
  `gpu/nba2k16-replay-provided-player.LQokRp/retrieved/original-color-verification.json`

- [x] Match all four original SGX color surfaces after native replay of
  both NBA frames. Compare 6,528,000 bytes per capture, including each
  arena scene and the final framebuffer. In `crowd1-b`, render all 190
  draws and verify both repeated submission modes and exact final
  readback. Confirm power off.
  `gpu/nba2k16-replay-live.gOdIWU/retrieved/original-color-verification.json`
  `gpu/nba2k16-b-replay-live.9wZJ3I/retrieved/original-color-verification.json`

- [x] Read back the post-transform vertices at the original NBA fault
  draw. Verify 625 vertices and all 47,500 bytes of named output across
  two renders. The remaining output slot is padding and can vary.
  Confirm that all 2,088,960 color bytes match the uninstrumented draw,
  export the 1,152-face mesh and verify power off.
  `gpu/nba2k16-vertex-output.E88zrD/retrieved/verification.json`

- [x] Launch the replay player and load a compiled SGX with one
  `replay.py start` command. Verify native slot-0 load completion,
  refusal to replace an existing replay service, and 2,088,960
  final color bytes matching the original capture. Kill the
  returned process and confirm power off.
  `gpu/replay-start-live.f9QoQO/retrieved/verification.json`

- [x] Match clear-each-frame on stock and project players with and
  without scene serialization. Both zero the 16-byte marker inside
  the recorded color clear range only when asked, retain the adjacent
  marker, and restore the previous draw and clear masks. Verify
  unloaded prepare, duplicate prepare, and idle stop responses.
  Confirm power off.
  `gpu/replay-clear-each-frame.ntJab1/retrieved/verification.json`

- [x] Request maximum clocks from the project-built replay player in
  interactive and single-render modes. Build the hardfp SELF in the
  default and Release configurations. The live NBA replay PMON reports
  CPU 444, GPU 222, bus 222 and GPU crossbar 166.5 MHz. An explicit
  SDK mode A request changes the measured CPU and GPU to 333 and
  111 MHz. Both replay modes match the original final color surface
  across all 2,088,960 bytes. Confirm power off.
  `gpu/replay-max-clocks.M9JGQS/retrieved/verification.json`

- [x] Reconstruct the two-sided enable flag and six named viewport
  arguments in the SGX API report. Match the stock emitter's front
  ISP bit and viewport register order against 88 front ISP updates
  and nine viewport updates from three captures. Verify both toggle
  values and suppression of unchanged two-sided state.
  `gpu/replay-clear-each-frame.ntJab1/viewport-two-sided-verification.json`

- [x] Query and change the native Razor HUD display state on the
  DevKit. Verify startup from `host0:/hud_settings.ini`, the enabled
  flag and frame-count change from 17 to 19. The host mode matches
  the SDK getter as it switches from HUD to trace and back. Save
  the native PMON and confirm power off.
  `gpu/hud-display-native.YVgkCW/retrieved/verification.json`

- [x] Run native M37 instrumentation during repeated replay of the fixed
  NBA 2K16 image. The retained 33,555,148-byte PMON yields 457 draw rows
  with 914 measured USSE averages. The capture wrapped and reports 25
  loss records. The projected draw-only decoder and full decoder produce
  identical reports. Stop repeated replay and confirm power off.
  `gpu/nba-usse-metrics-live.n9vxYl/retrieved/verification.json`

- [x] Report per-scene kick counts, native draw counts, early flush causes
  and macrotile state. Match 48 phase durations with the stock SDK
  routines across three captures. Match the original NBA frame's
  2, 2, 230 and 3 draws to the native master draw bookmarks.
  `gpu/scene-details.hdL80R/verification.json`

- [x] Compare the integer draw and scene ranking times with the stock
  Razor routines. Match 119 draw durations from 14 saved frames.
  `gpu/scene-details.hdL80R/verification-v2.json`

- [x] Synchronize libgxm and display events with GPU jobs on the native
  PA clock. Match the raw endpoints of all 168 retained events, including
  14 GPU notification waits and six display queue/Vblank cycles. Link
  both GPU phases for 12 CPU scene spans and verify seven native
  mid-scene flush kicks. Confirm power off. The trace wrapped and
  records three loss entries.
  `gpu/cpu-display-bookmarks.wFV8Nl/retrieved/verification.json`

- [x] Identify recorded resource binding updates and inherited uses
  in saved SGX. Match the slot-3 texture changes at draws 4 and 6 and
  inheritance at draw 5. For the NBA capture, verify 16 resource rows
  and both bound program addresses at scene 2, draw 159.
  `gpu/resource-binding-provenance.noX1cH/verification.json`

- [x] Read Cg source and diagnostics from the native SDB dialect.
  Trace the compiler's XML writer and Razor's GZip reader in IDA.
  Extract the source from the writer-format fixture, attach the
  metadata to its GXP analysis with both matching GUIDs, and reject
  a mismatched binary GUID before publishing the report.
  `gpu/shader-sdb-reader.frrznA/verification.json`

- [x] Flatten Cg source from an SDB with nested includes, two identical
  basenames and a duplicate source entry. Verify all three rewritten
  include operands and compile-time macro expansion with the host
  preprocessor on the SDK writer-format fixture.
  `gpu/flattened-cg-source.sJQSS1/verification.json`

- [x] Match the native GPU trace ring capacity on the DevKit after the
  configuration settles. Both the host and the title's SDK getter report
  8 MiB and 32 MiB. Cancel restores HUD mode and leaves no capture file.
  The following trace stops normally, restores HUD mode and saves a complete
  PMON with the 32 MiB capacity. Confirm power off.
  `gpu/native-ring-capacity.CTFFnq/retrieved/verification.json`

- [x] Verify restoration to native live metrics mode after GPU trace stop
  and cancel on `memoryhunter`. The title's SDK getter and host agree on
  the sequence `3 → 2 → 3 → 2 → 3`. Cancel leaves no file. Stop saves a
  group-36 PMON with an intact footer and 8 MiB of retained PA data from
  the wrapped ring. In a separate TTY trial, cancel restores mode 4 and
  CSV report rows resume. Power is off after both trials.
  `gpu/live-mode-restore.hzFJtk/retrieved/verification.json` and
  `gpu/tty-mode-cancel.2StMc7/retrieved/verification.json`

- [x] Verify the stock compressed VCP screenshot stream on
  `memoryhunter`. Inflate native reply `0x17` to the captured extent and
  check the terminal compressed byte count. Compare all 2,088,960 bytes
  with row reads from the same held 960×544 system framebuffer. Release
  it and capture two further system frames through the CLI. Confirm
  increasing VCounts and power off.
  `network/vcp-compressed-stream.mf64HG/retrieved/verification.json`

- [x] Verify both VCP planes on both native display heads. With the
  fixture active on `memoryhunter`, selectors 0 and 2 return its native
  PID. With the shell active, selectors 1 and 3 return the shell PID.
  Compressed and row reads match all 2,088,960 bytes for each held
  frame. The inactive planes return `0x2b002`. The guarded CLI also
  captures selector 3 and saves its pixel format and dimensions.
  `network/vcp-display-heads.P1GLp1/retrieved/verification.json`
  `network/vcp-display-shell.Xp4sc2/retrieved/verification.json`
  `cpu/pamp-observer.04gxRv/live.9270Uh/retrieved/head3-verification.json`

- [x] Verify independent target-level PAMP observers on `memoryhunter`.
  Two subscribers receive the same native sequence and stop reason 0 as
  the capture caller for the 88,064-byte elapsed capture. Close one
  subscriber, then receive stop reason 3 on the remaining subscriber
  for the 1 MiB full capture. Both captures download explicitly.
  Confirm power off.
  `cpu/pamp-observer.04gxRv/live.9270Uh/retrieved/verification.json`

- [x] Verify exact non-MiB PAMP allocation on `memoryhunter`.
  The native free-space query decreases by the requested aligned
  1,048,704 bytes. The short capture retains 54,400 bytes and stops
  with reason 0. The full capture stops with reason 3 and both STATUS
  and download report the exact requested capacity. Confirm power off.
  `cpu/pamp-exact-bytes.5OY9m1/live.ksghG6/retrieved/verification.json`

- [x] Verify both exact-byte PAMP buffers and custom ARM sampling on
  `memoryhunter`. The native request independently allocates 1,048,704
  and 262,272 bytes and sets counter period 1,200 for the fixture PID.
  STATUS and both downloads agree on 710,656 and 92,160 retained bytes.
  The free-space difference equals the combined reservation and returns
  to baseline on close. Confirm power off.
  `cpu/pamp-aligned-both.IGEaJ6/retrieved/verification.json`

- [x] Read all five native GPU Buffers graph histories on the DevKit.
  Each series grew from two to eight samples with the earlier prefix
  intact. The four GXM capacity values match the HUD's own context sizes
  in the firmware. The fixture's app context uses different sizes.
  Validate chronological order after wrap with a controlled host fixture.
  `gpu/native-buffer-history.hsaGio/first-retrieved/verification.json`

- [x] Read vertex, fragment and total frame durations from the native
  GPU Frametime history. On the DevKit, all three series grow from two
  to eight entries with the earlier values intact. Read the buffer
  history in the same title and confirm power off.
  `gpu/native-frametime-history.rkNQGQ/retrieved/verification.json`

- [x] Configure the native TXT, CSV and XML performance reports for
  both host0 and the console. All three files agree on the first 211
  complete rows. The file writer leaves a buffered tail and the XML
  record extract remains readable. Verify TTY report output resumes
  after stopping a native PMON trace and confirm power off.
  `gpu/native-hud-reports.7Bpzvz/retrieved/verification.json`

- [x] Read the native GPU frame capture flag before, during and after a
  managed frame snapshot. The host and SDK getter both observe
  inactive, active, inactive. Decode the three-scene, 6,495,504-byte SGX
  and confirm power off.
  `gpu/native-capture-status.70pU0f/retrieved/verification.json`

- [x] Configure an automatic frame-34 PMON save and test the three
  native sampling-rate and ring-size presets. The saved low, medium and
  high headers report 3,330, 999 and 333 PA ticks and 8, 32 and 96 MiB.
  All three preset captures wrap. The 96 MiB file needs a longer
  host0 transfer timeout than the smaller captures.
  `gpu/native-timed-trace.hXHlsv/retrieved/verification.json`

- [x] Stage a three-digit capture counter and make one automatic and
  two in-title GPU trace saves. The native module writes `numbered000.pmon`
  through `numbered002.pmon`. Two triggers in one frame produce one
  file. All three PMON footers validate. Confirm the existing prefix
  collision is detected and power off.
  `gpu/native-numbered-trace.8FTRMH/retrieved/verification.json`

- [x] Start, swap and stop the native SDK GPU live collector in all four
  groups, sequentially in one title. Decode 4,990 entries from four
  windows with 64 KiB caller buffers and no overflow. A fifth window
  with 80-byte caller buffers records its 860 dropped entries and
  reports incomplete coverage. Confirm power off.
  `gpu/native-sdk-live-buffers.jVi3CU/retrieved/live-verification.json`

- [x] Search compiler-cache and explicitly named SDBs against all 11 GXP
  records in a saved native SGX. Match the vertex shader by both GUIDs,
  reject the mismatched cache file, coalesce identical XML and report
  differing valid copies as ambiguous.
  `gpu/cg-cache-associations.hcTsvC/verification.json`

- [x] Check the Cg cache size warning on both sides of 80 percent and
  confirm aggregate size with overlapping search roots. Clear Cg
  associations in the legacy and current archive formats. The stock
  reader sees the unchanged SGX and no association section. Embedded
  PMON bytes also match and an indexed replacement set is readable.
  `gpu/cg-cache-verification.WhVst3/verification.json`

- [x] Verify 145 frame-wide draw indices across two aligned replay frames
  and leave 74 rows from the incomplete initial frame unnumbered.
  `gpu/draw-overview.wSyBi4/frame-numbering.json`

- [x] Preserve frame-wide draw numbering and shader associations when
  sampling misses a complete scene and the remaining scene's terminal
  draw. Complete native master counts match the archived SGX. Verify
  all 33 retained draw references in the sparse fixture.
  `gpu/sparse-replay-alignment.W2r7PQ/verification.json`

- [x] Follow typed stdout and stderr from a DevKit title and export both
  in stock console formats. Confirm native PID, thread ID and PA ticks
  and the user and numeric port selections. Compare exact CSV bytes for
  the live rows and exact text, CSV and XML output in six stock formatter
  fixtures.
  `network/console-formats.Kfy5bv/retrieved/live-verification.json`
  `network/console-formats.Kfy5bv/verification.json`

- [x] Retrieve native DTrace probe stability and argument descriptors.
  Match three argument types across two saved USDT probes and empty
  descriptor lists for two syscall probes. A protocol refusal preserves
  the probe row and its result in JSON.
  `cpu/dtrace-probe-introspection.GLszgS/verification.json`

- [x] Apply DTrace aggregation sort options to saved native snapshots.
  Compare JSON row order and joined `printa` output for key and value
  positions and reverse sorting. Exercise option changes in record order
  over 1,104 bytes of aggregation data and 224 bytes of principal data.
  `cpu/dtrace-aggregate-sort.w5xBPL/verification.json`

- [x] Generate DTrace USDT probe objects on a native host and link a
  VitaSDK title. Compare the patched ARM/Thumb functions, DOF sections,
  registration relocations and enabled sites with the SDK. The DevKit
  registers both probes and emits 64 events with exact arguments and
  zero errors or drops. Confirm power off after the graceful timeout.
  `cpu/dtrace-native-arm-link.MlEVri/verified-native-link.json`
  `cpu/dtrace-native-link-live.rza57I/retrieved/verification.json`

- [x] Match SDK compiler options and standalone reports. Verify optional
  macro defaults and references, four diagnostic tags, named preprocessing
  and library paths, both translator modes, an ILP32 program with no ECBs,
  the syntax tree and all 1,477 bytes of C and D type reports.
  `cpu/dtrace-compile-options.5HxRSn/verification.json`

- [x] Discover an exact local VitaSDK ELF for native DTrace symbols. Match
  packaged code segments and use the observed executable mapping, including
  independent text and data slides.
  `cpu/dtrace-local-elf.4Vv0aa/verification.json`

- [x] Compare saved SceLibc heap reports against the stock checker.
  Match one- and two-segment totals, split saved memory and three adjacent
  chunk diagnostics. Eleven actual dumps expose no native SceLibc heap
  export and the full VitaSDK Newlib heap fails the native-state check.
  `core/saved-scelibc-heap.IetOcn/verification.json`

- [x] Compare saved allocator bin membership and size classes with stock
  check mode. Match three small-bin and five tree-bin members plus 4,144
  size classification inputs. Confirm unavailable counts when a
  corresponding heap segment is missing.
  `core/saved-heap-bins.Cc7ChP/verification.json`

- [x] Match the stock heap text for a truncated single-segment capture
  when the first chunk header is unavailable. Both saved commands match
  the diagnostic and summary in view, check and combined modes. The
  structured report marks its totals unavailable.
  `core/saved-heap-truncation.AuvchM/verification.json`

- [x] Match the stock text for three adjacent-chunk findings in saved
  heaps. These cover both previous-in-use flag mismatches and the lower
  address bound. Check and combined output stop accounting at the
  failing chunk. JSON retains the complete segment totals and findings.
  `core/saved-heap-adjacent-cases.IHNImm/verification.json`

- [x] Decode native saved application, external-process, budget and device
  ownership notes. Compare 16 application rows, 30 related-process
  records, 24 budgets, 64 partitions and segments, and eight device notes
  from 11 dumps with the stock Target Manager reader. Verify absent
  notes, Unicode, nonzero limits and preservation of the original stop
  reason when the SDK maps it to another value.
  `core/saved-target-metadata.UmnYU6/verification.json`

- [x] Compare saved module headers and opaque metadata with the original
  Target Manager reader. Match 145 native records and a populated
  reference-count and metadata fixture. IDA confirms that the live 3.65
  producer leaves the corresponding reference-count word unfilled.
  `core/saved-module-metadata.hYvj66/verification.json`

- [x] Match the saved module load address and span size to the stock
  DebugServer calculation, module-info reply and Debug API getters on
  145 modules from 11 native dumps. In 91 records the lowest address
  differs from the first recorded segment. In 134 records the span
  differs from the sum of segment sizes. Check the viewer and empty
  and zero-base vectors. The process note supplies the path of the
  uniquely fingerprint-matched main module in all 11 dumps.
  `core/saved-module-span.OsFScP/verification.json`
  `core/saved-module-span.OsFScP/path-availability.json`

- [x] Compare process time and formatted module versions from 12 saved
  dumps against the stock implementations. The 158 module strings match
  the stock English formatter. On the DevKit, the fixture reports
  604,112 and 1,537,272 microseconds around a native snapshot which saves
  966,589 microseconds. The live DBGP process record ends before this
  field. Its separate configuration reply advertises zero software and
  three hardware watchpoints. Confirm power off.
  `debug/native-saved-process-time.yjnskA/stock-comparison.json`
  `debug/native-saved-process-time.yjnskA/retrieved/verification.json`

- [x] Match the saved exception title and description to the stock
  English DebugServer renderer. Compare six native dumps and 53
  cases across stop-reason families, including prefetch aborts on
  ARM and Thumb breakpoint instructions, reserved immediates and
  absent instruction bytes. Preserve the raw GPU stop reason beside
  its normalized SDK code.
  `core/saved-exception-description.ggXGog/verification.json`

- [x] Match the stock Target Manager's saved exception-thread selection
  on 11 native dumps and nine fixtures. The selector skips ordinary
  suspends while looking for an exception, preserves the order of
  competing exceptions, and uses the first thread as a fallback.
  Verify the initial thread, the `#` selector, the analysis report and
  the first exported GDB thread. Check crash classification with
  the same selected thread.
  `core/saved-exception-thread.Lyk8nB/verification.json`

- [x] Verify the saved stack metadata and navigation in the Linux core
  viewer. Compare frame annotation rows with the original DebugServer
  on five controlled frame lists, including missing symbols, an
  unmapped frame and the 1,024-frame limit. With a native dump and
  matching ELF, verify module metadata, frame selection, unavailable
  indexes, a debug frame without a source line, and the local source
  window.
  `core/saved-stack-frames.0HcsNk/annotation-verification.json`
  `core/saved-stack-frames.0HcsNk/linux-verification.json`

- [x] Navigate saved instruction streams with `psp2coreview.py`.
  Match 20 boundaries and instruction values across three dumps,
  including a loader-patched ARM import and an ELF-backed Thumb fault.
  A move across an uncaptured gap preserves the original position.
  `core/saved-disassembly.K0WJiw/verification.json`

- [x] Inspect indexed saved Core View properties and script control.
  Match six child fields to native structure bytes and select array
  item 199. Compare seven lines of SDK expression text byte for byte.
  Exercise nested script echo and quit, recursion protection and PTY
  pause with terminal attributes restored.
  `core/saved-properties.3IGKYO/verification-final.json`

- [x] Verify shared Occam output controls. Compare 22 stock command
  cases for quiet, verbosity, pause, log and option aliases. Quiet,
  verbose and logged exports produce matching XML hashes in Linux.
  `cpu/occam-global-options.2D8laQ/verification.json`

- [x] Exercise the title's native ScePerf PMU controls on `memoryhunter`.
  Reset, select the software-increment event, set and read two seeds,
  start, increment and stop. Verify `0xfffffff0 + 32` wraps to 16 and
  `100 + 7` reaches 107. Both runs report nonzero cycle counts and
  increasing PA ticks. The title's 333 MHz reading matches PAMP.
  `cpu/title-pmon-controls.PY0jd8/clock-mhz.Da3NhE/retrieved/verification.json`
  Repeat both seeds on a separately owned worker thread. Native results
  preserve the worker ID and report 12,012 and 11,712 cycle counts.
  `network/console-process-classification.Ar5npA/combined-runner/live/first/pmon-worker-proof.json`

- [x] Match native CPU HUD thread selection and marker buffer state.
  On `memoryhunter`, read the 6,144-byte buffer registered by the title.
  Match its initial per-thread override and verify native state after
  disabling that thread and enabling all threads again.
  `cpu/hud-thread-filter.71GsHj/retrieved/live-verification.json`
  Register a 6,144-byte buffer from the host, read it back, reject a
  second registration and confirm the thread controls still work.
  `cpu/hud-thread-filter.71GsHj/host-registration.LB70tR/retrieved/live-verification.json`

- [x] Read the live CPU HUD utilization and framerate history. On
  `memoryhunter`, each of four cores and the aggregate publishes two
  complete samples. User, system and idle sum to one in each sample.
  The framerate history carries the native 60 Hz reference.
  `cpu/hud-utilization.McoiAp/retrieved/verification.json`

- [x] Reboot a registered DevKit before Occam capture. On `memoryhunter`,
  resolve a stale unit selector, witness the native on-to-on reboot and
  retain 207,244 PC sample hits. Verify the scoped socket is removed and
  a new DBGP connection confirms the captured process has gone.
  `cpu/occam-reboot-managed.AePgMD/verified/retrieved/verification.json`

- [x] Keep registered Occam launch-only sessions serving host0 through
  their owned title lifetime. On `memoryhunter`, return the fixture's
  native status 37, and return 130 on a separate interrupted run. Verify
  each scoped socket is removed and each PID is absent from a new DBGP
  connection.
  `cpu/occam-launch-managed.ZAUZJU/retrieved/verification.json`

- [x] Capture title-triggered start and end screenshots when a framebuffer
  exists. On `memoryhunter`, match both native 960×544 images against the
  expected solid red and blue frames, then verify power off.
  `cpu/occam-boundary-screens.SxntUq/retrieved/verification.json`

- [x] Infer PFT executable map windows from same-capture native module
  events and PA clock witnesses. On `memoryhunter`, verify two distinct
  mapped code images occupying the same virtual address. Decode 164
  matching returns in each independently inferred window.
  `cpu/pft-loader-windows.Gl6ILy/runtime-acceptance.LRo6yX/retrieved/notice-verification.json`

- [x] Match stock captured depth and stencil display ranges. Check
  1,171,200 native converter samples in a saved DevKit frame and
  5,856,000 RGBA pixels across 80 previews against the SDK renderer.
  `gpu/depth-display-range.Ss0Qj1/verification.json`

- [x] Read two native SceLibc mspaces on the DevKit. Match current and
  peak system and allocation sizes on both spaces to the title's native
  allocator-statistics API. Resolve the exported default mspace address
  and confirm that the process resumes after the snapshot. Confirm power
  off.
  `core/native-heap-live.tzRmD8/retrieved/live-heap-retry/verification.json`

- [x] Read live DBGP module and library tables. Verify the fixture's entry,
  fingerprint and unwind fields independently from the process snapshot.
  Decode 15 modules and 60 libraries, including the SceLibc native export,
  and exercise the optional metadata query. The fixture reports a zero-byte
  metadata block and returns to running after detached library collection.
  Confirm power off.
  `debug/module-library-tables-live.1VhPdI/retrieved/verification.json`

- [x] Query native kernel thread names through the DBGP kernel PID.
  Compare the Linux JSON with all 92 records in the 3,316-byte native reply.
  Verify the idle thread on each of the four cores and confirm power off.
  `debug/kernel-thread-names-live.tkcmMr/retrieved/verification.json`

- [x] Enumerate native debugger points. On a stopped fixture,
  `monitor breakpoints` reads a Thumb software point and a write watchpoint
  whose IDs, addresses and control fields match the original requests.
  Clear both and verify the empty lists, the CLI's PID and exact name
  selectors, process resumption and final power off.
  `debug/breakpoint-enumeration-live.Holoy6/retrieved/verification.json`

- [x] Clear all native software breakpoints and hardware watchpoints
  independently. On `memoryhunter`, clear two entries of each type,
  including entries created outside GDB's cached list. Check that the
  first clear restores the original instruction bytes and leaves both
  watchpoints armed. Verify empty native lists, resume and power off.
  `debug/child-load-stop.9bWEBX/clear-points-live/retrieved/verification.json`

- [x] Verify read-only and read-or-write GDB watchpoints on a VitaSDK
  fixture. The read-only point lets the preceding write complete.
  Independent load and store instructions trigger the access point.
  All three stops match the native point ID and control bits, and
  the fixture resumes after detach. Confirm power off.
  `debug/watch-access-live.3XGY1r/retrieved/verification.json`

- [x] Verify partial-width write-only GDB watchpoints. Reads of the
  selected bytes and stores to adjacent bytes leave each point armed.
  A byte store and a halfword store stop at the requested address,
  matching native masks `0x22` and `0x2c` and their point IDs.
  Clear, detach, verify the fixture finishes both operations and
  confirm power off.
  `debug/watch-width-live.a1OD7I/retrieved/verification.json`

- [x] Inspect a live mutex deadlock through GDB `monitor deadlock`.
  Verify the two edges between the fixture's kernel and lightweight
  mutex owners, including native thread IDs, object IDs and timeouts.
  Detach and verify process resumption, then confirm power off.
  `debug/deadlock-live.hfDe7O/retrieved/verification.json`

- [x] Reconstruct deadlocks from two native dumps on `memoryhunter`.
  Compare the saved wait-target and owner edges to the live DBGP records
  for mutex/lightweight-mutex and mutex/RW-lock writer cycles. Execute
  the stock wait-chain walker on both graphs and fixtures for an
  acyclic chain and a thread blocked behind a cycle. Verify the saved
  15-second wait settings and confirm power off after both runs.
  `debug/saved-deadlocks.Qdjy7j/native-verification.json`
  `debug/saved-deadlocks.Qdjy7j/stock-verification.json`

- [x] Search live memory through GDB using typed patterns, wildcards,
  custom stride and timings. In a VitaSDK fixture, match all four
  8-, 16-, 32- and 64-bit queries and each 16-byte context, including
  a pattern that crosses the read boundary. Save 16,384, 108 and 60
  exact bytes using start-only, length and exclusive-end ranges.
  Confirm resumption after detach and power off.
  `debug/memory-search-live.YSg4Aa/retrieved/verification.json`

- [x] Load binary files into a stopped fixture on `memoryhunter`.
  Read back the complete 81,920-byte buffer after each whole-file,
  short-file, exclusive-end or empty-range case. The whole-file
  write spans two native requests. Restore the baseline, resume
  the title and verify power off. Compare ten cases with Sony's
  managed range parser. Verify evaluated GDB symbol bounds and
  quoted filenames through the GDB command and monitor transport.
  `debug/live-load-mem.gdrMXX/retrieved/verification.json`
  `debug/live-load-mem.gdrMXX/stock-range-results.json`
  `debug/live-load-mem.gdrMXX/gdb-verification.json`

- [x] Replace ARM, Thumb16 and Thumb32 instructions on `memoryhunter`
  with the stock width-preserving NOP encodings. Verify original and
  patched bytes, run the patched probes, then restore and rerun them.
  Match the stock decoder and NOP generator in five controlled cases.
  Verify ARM and Thumb GDB symbol addresses and the default PC command.
  Confirm power off.
  `debug/live-nop-instructions.Z2M1Vz/retrieved/verification.json`
  `debug/live-nop-instructions.Z2M1Vz/stock-verification.json`
  `debug/live-nop-instructions.Z2M1Vz/gdb-verification.json`

- [x] Search saved memory with byte, 16-, 32- and 64-bit patterns.
  Match the SDK search and page cache on a native full dump and
  fixtures for split PT_LOAD pages, holes, partial pages, and a
  short result context. Verify saved stack-expression bounds and
  look-ahead bytes on Linux using the matching ELF.
  `debug/saved-memory-search.E5aTL6/verification.json`
  `debug/saved-memory-search.E5aTL6/linux-verification.json`

- [x] Copy a manifest of files and directories in both directions over
  native RDRFP. Verify all 201,074 bytes, an empty directory and names
  with spaces or a leading dot. A collision preserves the old bytes.
  With explicit replacement, verify the staged 492-byte file by
  readback, remove the fixture tree and confirm power off.
  `network/cpio-roundtrip-live.cLdTy0/retrieved/verification.json`

- [x] Filter native Target Manager UDP discovery by IPv4 range.
  Verify derived broadcasts across two subnets in the host fixture.
  Send the native discovery request over a real loopback socket,
  retain the in-range responder and omit it when outside the range.
  `network/discovery-range.iu7dKt/verification.json`

- [x] Verify the session idle deadline and progress suppression on
  `memoryhunter`. Three one-second console markers reset the timer.
  The runner ends after three idle seconds, keeps the LOADP result
  visible and suppresses routine boot and launch progress. When the
  inferred title ID is refused, it kills the exact owned launch PID
  and confirms the native kill notice and power off.
  `network/target-discovery-runner.imq3AP/live/retrieved/`

- [x] Stream sequenced Battery Monitor readings through the selected
  relay unit on `memoryhunter`. Read ten power and ten voltage replies
  with native success and exact sequence values 0 through 19. Confirm
  power off after the read-only session.
  `network/target-discovery-runner.imq3AP/battery-live/retrieved/verification.json`

- [x] Select an explicitly mapped DevKit USB pair on the relay. On
  `memoryhunter`, announce the physical CP and Vita as unit 9. Read its
  power state and 20 sequenced battery replies through that selector.
  The separate two-unit protocol test uses simulated devices.
  `network/target-discovery-runner.imq3AP/usb-path-live/retrieved/verification.json`

- [x] Verify RDRFP recursive copy, wildcard selection, touch and removal
  on `memoryhunter`. Copy four fixture files totaling 43,440 bytes in
  both directions, preserve an empty directory, and select the two
  expected files with a quoted wildcard. Match host UTC atime and mtime
  after native touch. Remove only the generated fixture tree.
  `network/target-discovery-runner.imq3AP/rdrfp-cp-live/retry/retrieved/verification.json`

- [x] Launch a host SELF from a newly selected file-serving root on
  `memoryhunter`. The initial root lacks the fixture. Native file input
  opens it from the new root, LOADP starts it, and the title emits three
  expected markers before cleanup of its exact PID.
  `network/target-discovery-runner.imq3AP/fsroot-live/retrieved/verification.json`

- [x] Acquire and release a registered foreground launcher connection.
  On `memoryhunter`, the new scoped host returns native exit 23 and
  separately reports Timeout for an idle title. Reconnect through a new
  host and confirm both fixture executable paths are absent from DBGP.
  `network/target-discovery-runner.imq3AP/owned-launch/live/retrieved/verification.json`

- [x] Forward native CP console I/O through the registered relay on
  `memoryhunter`. With `--shared --cp-console`, send 21 UTF-8 input bytes,
  match the title's readback in CSV and XML, and return native exit 23.
  Verify the device powers off after the relay closes.
  `network/target-discovery-runner.imq3AP/relay-console-live/retrieved/verification.json`

- [x] Verify two same-named DTrace USDT probes in separate providers.
  On `memoryhunter`, ARM and Thumb local-function probe sites emit
  the expected 32 values each under distinct probe IDs. There are no
  buffer drops, aggregation drops or errors.
  `cpu/dtrace-adapter-options.W5xS7R/live-fixture/retrieved/verification.json`

- [x] Validate built-in DTrace scalar and string values in the 64-event
  native capture. Match probe identity, PID, parent PID, executable
  basename, `NULL`, and thread and clause variable results. The leading
  zero-length native records account for the two assignment actions.
  `cpu/dtrace-adapter-options.W5xS7R/variable-fixture/verified-retained.json`

- [x] Bound native DTrace fill behavior on `memoryhunter`. The isolated
  1,024-byte buffer reports `filled` with 42 data records, END value
  4242 and zero errors. The capture uses the SDK's automatic resize policy.
  `cpu/dtrace-symbol-clock.XmmyyQ/fill-only/retrieved/verification.json`

- [x] Bind a DTrace user symbol to the exact loaded address. On
  `memoryhunter`, transfer the aligned staged DOF, resolve the fixture's
  `main` from its ELF and LOADP segment, and match all 300 native records.
  `cpu/dtrace-symbol-clock.XmmyyQ/symbol-only/retrieved/verification.json`

- [x] Verify the native CPU capture state getter across title-controlled
  capture. On `memoryhunter`, the title reports `0 → 1 → 0` and the host
  confirms inactive state on each side. The capture contains 10,028 hits.
  `debug/live-debug-offline.UVuZko/resource-user-stop/live/retrieved/cpu-capture-proof.json`

- [x] Verify independent CPU title triggers. On `memoryhunter`, the
  start-only capture stops by elapsed time with 10,163 hits. Stop-only
  stops on the title event with 10,410 hits. An absent start times out
  before native START and leaves no archive.
  `cpu/occam-single-listen.QhvAMN/live/retrieved/verification.json`

- [x] Stream native PAMP notices during capture. Match all four
  start and stop notices byte for byte against the DECI4p log.
  An events capture stops on host request with reason 0. The
  1 MiB Function Sampling capture stops when full with reason 3.
  Confirm power off.
  `cpu/pamp-notices-live.pV7e2J/retrieved/verification.json`

- [x] Enumerate individual compiled DTrace statements and export the
  native ERROR helper DOF. Match the Oracle statement iterator and
  saved SDK action groups. Match the 1,398-byte loadable helper prefix
  after normalizing opaque statement addresses.
  `cpu/dtrace-statement-error.tEh2AB/verification.json`

- [x] Query the complete native debugger register bank through GDB.
  Read all 44 register IDs and their full 128-bit values, compare R0
  and CPSR with individual GDB register reads, and verify a subset that
  includes FPEXC, TPIDRURO and a NEON vector. Confirm clean detach, process
  resumption and power off.
  `debug/sdk-register-bank-live.k5yUsl/retrieved/verification.json`

- [x] Read all ten SDK system registers through GNU GDB 16.3 on
  `memoryhunter` with `--system-registers`. Both forms of
  `info registers` match `monitor registers` for the same thread.
  The wire records 12 reads and zero writes. Verify the original
  PID resumes after detach, then confirm power off.
  `debug/gdb-system-registers.uT696N/live.rZnN2K/retrieved/verification.json`

- [x] Verify native event flag and simple event metadata on
  `memoryhunter`. The live event count matches the independent DBGP
  word. Both waiter TIDs match the fixture's console, and the same
  PID resumes after detach. Confirm power off. `debug/event-object-fields.U4mj9a/live.4JEKsg/retrieved/verification.json`

- [x] Save a normal mini snapshot of the running ULT fixture on
  `memoryhunter`. All seven saved object kinds decode identically in
  the stock reader and both Linux tools. Match 52 fields to the same
  PID's live DBGP report, both queue entries and the v17 write-lock
  owner. The fixture resumes after capture. Confirm power off.
  `core/native-ult-object-witness.8YIVlu/verification.json`

- [x] Write CPSR and FPSCR through GDB on a stopped VitaSDK thread.
  Verify single-register writes and a 328-byte bulk register update
  covering both ARM and VFP. Restore all 44 native register records,
  resume the fixture and confirm power off.
  `debug/register-write-busy.0zBQOd/retrieved/verification.json`

- [x] Single-step through 14 ARM and Thumb control-flow boundaries.
  Verify a predicated branch, a direct branch, `POP`, literal `LDR`,
  `LDM`, register-dependent `ADD`, an ARM-to-Thumb exchange and the
  fixture's result of 14 after detach. Confirm power off.
  `debug/arm-dependent-step-live.KVnNLS/retrieved/verification.json`

- [x] Verify the 3.65 DTRACEP REPLICATE response. The stock request
  acknowledges success. Rematching reports one retained enabling and
  still returns BEGIN alone. Explicit END enables a second probe.
  The test closes the DTrace session before GO and confirms power off.
  `debug/arm-dependent-step-live.KVnNLS/retrieved/verified-replicate.json`

- [x] Stop before initializing a PRX loaded by a VitaSDK title. Confirm
  native reason `0x20006`, the module ID and a real GDB thread ID. A first
  run exposed a loader wait if the debugger detached directly. Verify
  native resume releases the loader before detach, the module returns
  its expected entry result, and the DevKit powers off.
  `debug/prx-load-stop-live.f9JauL/retrieved/verification.json`

- [x] Follow AppMgr replacement through the GDB bridge. Match native
  replacement and process-start notices, confirm the replacement PID
  and initial PC, then resume, interrupt and detach. The DevKit
  reaches power off after the graceful timeout.
  `debug/gdb-appmgr-follow.q7rxPV/retrieved/verification.json`

- [x] Trace a gated AppMgr replacement on `memoryhunter`. The DTrace
  program records native `proc:::exec` and `proc:::exec-success` in
  order on one kernel thread with zero errors or drops. Concurrent
  LOADP notices give the original and replacement title PIDs. The new
  title reports the same replacement PID independently. Confirm power off.
  `cpu/dtrace-appmgr-success.FJ5QuY/retrieved/verification.json`

- [x] Publish typed DBGP thread and module lifecycle notices. Match
  native PID, module ID, populated metadata and timestamps against
  the corresponding LOADP events. Two fixture threads each produce
  create and exit records with exit code zero. Confirm power off.
  `debug/typed-dbgp-notices.1g0Jag/retrieved/verification.json`

- [x] Verify the managed AppMgr `Loading` callback on a ready link.
  Observe the 0, 50, 100 sequence for an ordinary launch and a
  create-only launch. The former reaches 100 from its native reply.
  The latter reaches 100 from its separate native loading notice.
  Match each operation ID, successful LOADP result and fixture PID.
  Confirm power off. `network/appmgr-sdk-progress.L0IP9Q/live.bzpgpu/retrieved/verification.json`

- [x] Verify SDK Loading progress on registered `host0:` launches from
  off and standby through a local relay. The cold run projects 70 CP
  percentages into 39 stock-matching rows. Standby sends only start and
  completion and yields 0, 2, 50, 100. Both fixtures exit 23 and the CP
  confirms power off after each run.
  `network/cold-managed-loading-live.gzgwbi66/retrieved/verification.json`
  and `network/resume-managed-loading-live.cisojlz9/fixed/retrieved/verification.json`.

- [x] Verify native intermediate LOADP loading progress on a ready link
  and through a cold registered launch. A valid uncompressed fixture
  with paced host0 reads emits native 16 and 100. The ready link maps
  them to 58 and 100 after readiness at 50. The cold report matches 40
  rows, including the intermediate 58 and 39 boot/completion rows. The
  managed title exits 23 and the remote DevKit powers off.
  `network/loadp-progress-producer.GXXZe6/live/verified/verification.json`
  and `network/loadp-progress-producer.GXXZe6/cold/retrieved/verification.json`.

- [x] Verify SDK Loading progress through a remote TCP-only connection.
  Stock NetworkManager replay forwards phase-2 packets unchanged to the
  active NETMP roster for the source unit. The Mac client uses only TCP
  and reports 46 rows, matching 70 CP and eight LOADP percentages. The
  paced title exits 23 and the DevKit powers off.
  `network/stock-tcp-power-progress.011TNN/verification.json` and
  `network/tcp-loading-acceptance.qkn6b96q/verification.json`.

- [x] Stream SDK `Loading` progress during a cross-host launch. The Mac
  reader observes CP progress before LOADP submission and a LOADP value
  before the create-only operation completes. The live 100 row appears
  before the fixture exits 23. All 46 rows match the completed report
  and the CP confirms power off.
  `network/tcp-loading-stream-live.523myje0/verification.json`.

- [x] Verify a cold boot and graceful DTrace cancellation on the same
  shared TCP session. The relay emits all 70 native CP progress values
  with one request tag. Sending SIGINT and SIGTERM to the Linux
  consumer preserves its separate BEGIN and END records, with zero
  errors or drops. The exit codes are 130, 143 and the explicit
  program status 17. Confirm power off. `network/cold-power-progress.wjjeVb/live.ddQdkJ/retrieved/verification.json`

- [x] Subscribe independently to live LOADP and DBGP notices on the
  control socket. On `memoryhunter`, two loading listeners receive
  identical process-create and module-load records. The debug listener
  matches the native module ID, path, fingerprint and timestamp while
  a debugger owns the DBGP pipe. Closing a loading listener leaves
  the other two active. Confirm native unload, kill and power off.
  `debug/loading-subscriptions.FBI0ps/retrieved/verification.json`

- [x] Match live exit and core dump callbacks and SDK load properties.
  On `memoryhunter`, the debug subscription receives 20 progress
  updates, followed by the same completion task and path as the
  managed snapshot. The test title exits normally with code 37. LOADP
  and DBGP match the PID, exit code and timestamp. The launch result
  matches the stock zero-valued application ID and affinity getters.
  A DBGP process snapshot reports the title's actual affinity mask `0x7`.
  `debug/loading-subscriptions.FBI0ps/exit-dump/retrieved/verification.json`

- [x] Decode the complete native DBGP stop notice. During the pre-PRX
  stop, verify the process fingerprint, timestamp, module ID and two
  thread records. The native event has no specific faulting thread and
  the bridge selects a valid thread from the reported process. Detach,
  verify the module initializer runs and confirm power off.
  `debug/typed-stop-live.t4TKxH/retrieved/verification.json`

- [x] Query live synchronization objects from the standalone process CLI.
  Read 56 records by PID and print the SDK summary by process name.
  The original psp2ctrl helper prints the same 560 bytes, with 55 objects
  in the summary, one shared and 54 exclusive. The fixture resumes
  after each snapshot. Confirm power off.
  `debug/object-summary-stock.dtjLDl/retrieved/verification.json`

- [x] Select a DevKit socket table by native PID and by process name.
  Compare four records through the control socket and SDK TCP relay,
  including the 29-byte queue independently sent by the title. Release
  each native protocol owner in sequence and confirm power off.
  `network/socket-name-selection.h1BJvL/retrieved/verification.json`

- [x] Replace host Event Viewer filters during a DevKit workload.
  The watcher sees both revisions for the selected target. The native
  log contains 7, 17 and 39 fixture opens across three rule intervals.
  The resulting EVNT contains the 17 enabled opens and five events
  recorded before the first filter was set. Confirm power off.
  `network/event-filter-live.d5XY7A/retrieved/verification.json`
  Repeat over the SDK TCP relay with live CP notifications. The raw
  stream contains all three launched PIDs. The filtered EVNT retains
  only the middle launch, while its matching rule is active.
  `network/event-filter-cp-live.SUNcUd/retrieved/verification.json`

- [x] Export pre- and post-transform meshes from captured draws. Match
  nine vertices across three instances and verify the native
  viewport against a rendered 960×544 fixture. The projected bounds
  are within one pixel of the saved raster output. For NBA scene 2,
  draw 159, recover 625 input vertices and 1,152 nondegenerate faces.
  `gpu/geometry-mesh.xe6YwV/verification.json`

- [x] Step through saved Sulpha events by time and event profile.
  Match 42,168 cursor and step results with the stock managed search
  and rules. Verify the CLI playback cursor, pause/resume/quit and
  byte-identical default playback for all 275 saved rows.
  `sulpha/cursor-navigation.nV3M03/verification.json`

- [x] Rank sampled GPU draw timings from native PMON. Match 119 draw
  rows and 476 core durations with an independent interval sweep.
  Aggregate 145 draw bindings into ten GXP totals from the attached
  replay trace in a GPU RZR. The report skips the initial partial
  frame and rejects a second trace with mismatched scene layout.
  `gpu/draw-overview.wSyBi4/verification.json`

- [x] Run the managed PRX lifecycle and inspect memory. The native loader
  returns the same PRX ID for all four operations, and the title prints
  its start and stop callbacks. Verify states 0, 2 and 4, then removal.
  Read 65,553 exact bytes by PID and 45 displayed bytes by name. Confirm
  resumption and power off.
  `debug/managed-prx-live.4ah4Cu/retrieved/`

- [x] Verify psp2run's pre-main PRX initialization on the DevKit. LOADP
  rejects module requests while the entire process is stopped with
  `0x3003e`. The launcher holds the main thread while the process runs,
  loads both modules, and starts them in order. It stops the process
  again before releasing that hold. Ordinary detach resumes atomically,
  `--debug` retains the attachment, and `--suspended` hands off the main
  thread at its original entry PC. A missing second module returns
  `0x3000a` and terminates the acknowledged PID before main can run.
  All five CLI variants preserve the registered owner. Final power is off.
  `debug/prx-main-thread-release.DRELgI/retrieved/prx-verification.json`
  `debug/prx-public-atomic.e1mIZF/combined-verification.json`

- [x] Decode native PRX load details and typed loader callbacks. Verify the
  attached process receives load and unload notices, with matching PID,
  module ID, path, fingerprint, segment and timestamps. The native loader
  also reports start, stop and unwind addresses in its managed reply.
  `network/loader-notices-savedata.o1IDSN/retrieved/loader-notices.json`

- [x] Send native save data install and format requests with their stock
  mode and slot fields. Verify all four DCMP progress and completion
  selectors on the DevKit. The install tool returns `0x80106b22` for a
  missing `savedata.psvimg`. The formatter reports progress and returns
  `0x80106b52` for a test title that wrote and read back a 41-byte save.
  Verify test-title uninstall and power off.
  `network/native-save-data.v9H9F9/empty-import-retrieved/verification.json`
  `network/native-save-data.v9H9F9/format-retrieved/verification.json`

- [x] Verify save-data erase for the current user and explicit slot zero.
  Read all 41 test bytes before each operation and verify the file is absent
  afterward. The stock formatter interprets an invalid title ID as a path
  and returned `0x80106b52` for the earlier fixture. Use a title ID with
  four letters and five digits. Remove both fixtures and confirm power off.
  `network/native-save-format-audit.qcx9DQ/valid/retrieved/verification.json`
  `network/native-save-format-audit.qcx9DQ/retrieved/host.log`

- [ ] Restore a valid native backup and verify its bytes on a disposable
  title.

- [x] Verify package uninstall with `--quiet` on an absent title. Compare
  exit 1 and exit 0 while preserving DCMP 0x103 and tool result 0x80103a07.
  Test package dispatch across multiple managed sockets offline, including
  deduplication and a per-target transport failure.
  `network/quiet-uninstall-live.2f2hgg/retrieved/verification.json`

- [x] Expose the native filename limit in RDRFP device info. Match the
  stock server parser at `0x1400f6830` and the API getter at
  `0x18003ef60`. Both retained `ux0:` and `Memory Card:` records hold
  1024. Verify a different value in the wire fixture.
  `network/pfs-mount.LmK2u4/final/deci4p.log`

- [x] Select a registered target by the SDK's live availability rule.
  Compare the NETMP 8/9 owner scan with Target Manager in IDA. On
  `memoryhunter`, verify availability while off without waking the kit,
  availability with a console-only watcher, in-use while DBGP is owned,
  and availability after release. Confirm power off.
  `network/target-connection-state.V92PnN/retrieved/verification.json`

- [x] Match the SDK's registration filters for target name and hardware
  ID. Both SDK collection methods call `PathMatchSpecW`. Compare 8,823
  results with that function, including case, trailing wildcards,
  semicolon alternatives, bracket literals and UTF-16 names.
  `network/target-connection-state.V92PnN/name-matcher/verification.json`

- [x] Read the SDK Network Manager version from TCP greeting offset 16.
  Check a nonzero synthetic greeting and the shared relay's zero word
  with VitaOS off. The Windows DLL/service build tuples, local revision
  gate and feature number are separate automation fields.
  `network/target-software-versions.4Z0hyf/retrieved/verification.json`

- [x] Match the SDK's runtime version display against four stock reports
  and six packed version words. On `memoryhunter`, compare SDK 3.650.000
  and SysCon 1.0.6.d over TCP and managed CP control. The three named
  system and VSH revision queries return `0x00000002`. Confirm power off.
  `network/target-software-versions.4Z0hyf/stock-report/stock-versions.json`
  `network/target-software-versions.4Z0hyf/retrieved/verification.json`

- [x] Expose the CP version flags from extended PMEP replies. Verify
  the flags word and the stock zero default for legacy replies.

- [x] Report the native managed process-load details. Compare both
  default and overridden main-thread priority and stack size with
  DBGP thread state. Match SDK build, fingerprint, module name, entry,
  populated segment records and unwind ranges with native DBGP
  queries. Verify the path, zero TLS fields and unspecified parent in
  the 3.65 LOADP reply. Confirm power off.
  `debug/loadp-process-info-live.P51mmX/retrieved/verification.json`

- [x] Bound native LOADP notice times in a same-capture PA clock interval.
  During PFT, retain 66 paired clock witnesses inside 132 PA thread
  markers. Join the token-bearing module's load and unload notices to
  inclusive PA intervals of about 50 ms each. The firmware samples notice
  time after the module operation. Confirm power off.
  `cpu/pa-clock-anchors-live.ybGuxC/retrieved/same-capture-verification.json`

- [x] Set and read all seven SDK logging levels through the Linux relay's
  local control socket. In a loopback TCP run, max produces the session
  notice and none suppresses it. Reject an out-of-range level.
  `network/relay-logging-level.Nva5WE/verification.json`

- [x] Match protocol availability fields with a DevKit announcement and
  read the whole user-process thread list. An independent relay subscriber
  sees the DBGP owner, USB node and both announced version words. A
  second native query matches all 105 SceShell threads, and the device
  powers off.
  `network/protocol-info-and-threads.RlsQVj/retrieved/verification.json`

- [x] Decode the documented RDRFP options reply. Replay the captured
  INT4 concurrent-write limit of eight through both JSON and the stock
  `fsinfo` text layout.
  `network/rdrfp-options.fpps4A/verification.json`

- [ ] Verify a successful stock RDRFP savedata-area mount against a
  configured fixture. The first run returned `0x12002` for stat, then
  the same result for mounting the temporary empty directory. The
  follow-up AppUtil save returned `0x80100604` before the mount request.
  Both runs restored directory absence and confirmed power off. A
  successful witness requires an AppMgr launch with `savedata0:`
  mapped to the shared area.
  `network/mount-savedata-live.yA8YcF/retrieved/verification.json`
  `network/ux0-savedata-mount-witness.8BUhZ2/live.1CTwJR/retrieved/verification.json`

- [x] Export typed Event Viewer rows as CSV, HTML and text. Compare 13
  selected native read events across all formats, with ordinal range,
  category and event type rules, free-text search and nested fields.
  `event/report-formats.fjxfIa/verification.json`

- [x] Persist four Event Viewer bookmark rows and use them to select
  report rows. Reject a bookmark file against a different capture digest.
  `event/bookmarks.8bPVVq/verification.json`

- [x] Read a process's native socket inventory. Match four descriptors
  and their loopback addresses, local and remote ports, states and
  the accepted socket's 29 queued bytes to known VitaSDK fixture calls.
  Verify the raw 444-byte DBGP reply and confirm power off.
  `network/process-sockets-live.48KuAF/retrieved/verification.json`

- [x] Encode VCP screenshots as PNG, BMP and JPEG. Verify the formats and
  RGB orientation on a 960×544 saved framebuffer and an odd-width image.
  BMP and PNG preserve the exact RGB pixels.
  `debug/screenshot-formats.f6a0Hy/verification.json`

- [x] Export saved-core screenshots through the same PNG, BMP and JPEG
  formats as live VCP. Check three native dumps at 960×544. The PNGs
  match the prior output byte for byte and BMP preserves every RGB pixel.
  `core/snapshot-image-formats.FinzOl/verification.json`

- [x] Select processes by the case-insensitive name reported by DBGP.
  On the DevKit, suspend and resume the fixture's heartbeat, kill it,
  then dump and kill a newly launched stopped instance using the same
  name. Verify the two selected PIDs, the mini dump and power off.
  `network/named-process-controls.e0GU9C/retrieved/verification.json`

- [x] Match stock `psp2ctrl plist` output on a saved DevKit process
  snapshot, a UTF-16 padding fixture and an empty process collection.
  Run the shipped command implementation on all three inputs.
  `network/plist-stock.hFj4mV/verification.json`

- [x] Launch the same SELF with its default and explicit working
  directories. Opening `app0:/witness.txt` returns the file beside the
  SELF in the first run and the one in the configured host0 directory
  in the second run. Verify the native process path and power off.
  `network/launch-work-directory.3sAC3e/retrieved/verification.json`

- [x] Consolidate UDP discovery with unit enumeration and CP identity
  queries. On the remote relay, match the DevKit ID, DevKit name,
  on state, CP package 1.3.0.1 and native SDK version against separate
  requests. Confirm power off.
  `network/discovery-inventory.MNOaHz/retrieved/verification.json`

- [x] Report discovery inventory progress as host queries finish. A
  two-host fixture emits 50 and 100 percent with the corresponding
  inventory rows. An empty search emits completion with an empty list.
  `network/target-find-progress.NmuduV/verification.json`

- [x] Delete several named target registrations or all registrations
  with the SDK's wildcard selectors. Verify one default change,
  duplicate suppression and transaction rollback on an invalid name
  in a temporary registry.
  `network/registry-batch-delete.97keLX/verification.json`

- [x] Match the host-side SDK process-lock requests and callbacks.
  Compare the managed interface signatures and the stock server's
  owner stack, pending transfer and reclaim branches. On memoryhunter,
  transfer a lock on a launched title between two relay sessions,
  reclaim it after release, then cancel a pending request on the real
  LOADP process-exit notification. Loopback checks cover denial,
  multiple PIDs, unsubscribe and disconnect. Verify DevKit power off.
  `network/process-locks.nfKno7/retrieved/verification.json`

- [x] Decode PMON owner metadata from every trace group. Compare 366
  fields across 61 native captures with the SDK parser. Check a debug build
  record, UTF-8 name and truncated field independently.
  `gpu/pmon-target-info.tDB3j8/verification.json`

- [x] Check sampled-only and counted-only GPU tracing. Acquire both
  modes from native PAMP on the remote DevKit. Decode them in PMON
  wrappers with distinct periods and compare 2,428 sampled and 1,210
  counted records against the stock reader. Confirm power off.
  `gpu/isolated-pmon-modes.1yL0G8/verification.json`

- [x] Match the GPU metric Range pane's utilization and arithmetic.
  Compare the original SDK routine in 424 captured and 16 synthetic
  series-window cases. Check count-series scaling, percentage scaling,
  zero-count values and duplicate timestamps.
  `gpu/metric-utilization.mzzx2e/verification.json`

- [x] Export GPU metric series across columns with per-epoch sample axes.
  Match native tile and job cells in 36 formatter cases. A saved
  group-53 window yields 191 counted and 192 sampled columns, 116 metric
  rows and 17 job or tile rows. A complete stock document comparison
  remains open.
  `gpu/timeline-csv.2yr2JR/verification.json`

- [x] Export replayed vertex varyings by captured MTE semantics. Match
  the original reader on 80 generated and 121 native draw layouts.
  Check POSITION and COLOR0 across all 72 float components in a saved
  instanced replay. The selected draw uses three instances and 32-bit
  indices above 65,535.
  `gpu/geometry-varyings.n2e6MC/verification.json`

- [x] Export captured vertex streams to CSV. Match every typed value,
  attribute identity and element index for 5,783 records and 15,414
  components. The saved capture contains all ten supported formats.
  `gpu/vertex-stream-csv.ZBxyw9/verification.json`

- [x] Expose loop starts and texture query classes from the SDK shader
  model. Match nine loop positions and their costs and distinguish
  nondependent, conditional and unconditional queries. Run the updated
  report across ten saved GXP files and 158 compiled DevKit USSE stages.
  `gpu/shader-model-fields.APEBhv/verification.json`

- [x] Run the standalone 32-bit SDK `psp2shaderperf.dll` exports.
  Analyze all 76 distinct recovered NBA 2K16 GXPs in English and Japanese.
  The numerical results agree across languages. Read disassembly up to
  16,786 bytes, verify nine loop starts and costs, and check both parallel
  mode values. Verify the native error for a rejected GXP version in
  both languages.
  `gpu/standalone-shaderperf.zSuftQ/verification.json`

- [x] Match all three shader analyzer version aliases to the original
  executable's version routine. Its English and Japanese modes print
  the same SDK 3.5 build 13276 line.
  `gpu/standalone-shaderperf.zSuftQ/cli-version.json`

- [x] Match metric core, phase and verification filtering. Compare 75,136
  visibility decisions from all 587 stock definitions with the native
  Razor routine, including simultaneous vertex and fragment affiliation.
  `gpu/metric-visibility.xVuCYM/verification.json`

- [x] Apply the native selected sample ranges to counter CSV. Choose
  counted and sampled intervals independently and compare six real
  capture windows, including a single timestamp and 11,712 output rows.
  `gpu/counter-csv-range.EcRGSN/verification.json`

- [x] Match GPU shader spill bytes and parallel mode to the SDK. Compare
  182 captured metadata records and six synthetic spill cases. Verify
  mode on 20 GXP and four compiled-metadata cases. For selected GPU CSV
  ranges, compare 1,350 relative-time headers and 702 native draw cells.
  `gpu/stock-spill-metadata.iqcAsj/verification.json`
  `gpu/stock-spill-metadata.iqcAsj/mode-verification.json`
  `gpu/stock-spill-metadata.iqcAsj/timeline-verification.json`

- [x] Compare Occam's syscall rankings and search. Match 12 native ranking
  comparisons and 5,731 stock search rows, including 3,072 with process
  kernel-object labels. Match all three orderings of saved marker stats.
  `cpu/occam-syscall-summary.VI6zng/`

- [x] Compare standalone DTrace program details, tagged drops and saved
  options. Match a 576-byte stock Oracle report and all ten SDK drop
  categories, replay four native TEST advisories, and check explicit and
  omitted values against retained options DOF.
  `cpu/dtrace-native-reports.5rd42I/verification.json`

- [x] Match four complete DTrace program reports, six numeric option queries
  and the API version against the detached Vita SDK DLL. Compare the
  `rawbytes` formatter against 48 cases. Replay typed drop, fault and
  option-change callbacks from saved DevKit records and verify abort cleanup.
  `cpu/dtrace-compat-offline.hYYe7U/verification.json`

- [x] Verify detached DTrace output modes against the stock Oracle CLI.
  Match raw provider DOF with and without stripping, a USDT header and a
  compiled stability report. No external linker participates in the
  no-object raw-DOF path.
  `cpu/dtrace-offline-output.rcbMET/verification.json`

- [x] Compare DTrace's ERROR text formatter with the original SDK
  callback. Match 1,829 bytes across 13 cases, including retained live
  divide-by-zero and library errors.
  `cpu/dtrace-fault-text.qQjgCQ/verification.json`

- [x] Compare the saved Core View status output against Sony's formatter.
  Match five native dumps and all four unloaded/no-process reports.
  Resolve `var pid` and the saved ULThread's fiber address in a script.
  `core/saved-coreview-status.owIzL0/verification.json`
  `core/ult-application-objects.AdJa31/verification.json`

- [x] Expose the stock stop reason and process completeness fields.
  Match 19 native packet prefixes with the stock converters. Verify
  nonzero attributes and GPU stop-code normalization with fixtures and
  retain the firmware's raw reason.
  `debug/saved-stop-projection.ikfbpD/verification.json`

- [x] Compare live `monitor fibers` with a native dump of the same
  stopped process. Match the runtime address, worker count and capacity,
  the waiter entry, argument and exit code, and its resolved fiber
  address. Detach, remove the test process and confirm power off.
  `debug/ult-object-fields-live.VF1d8F/retrieved/verification.json`

- [x] Compare per-warning Occam settings with stock. Match severity,
  enablement and utilization threshold settings in XML and SQLite. The
  native warning tables retain disabled triggered rows and the display
  filters them.
  `cpu/occam-warning-settings.LZb66G/verified-warning-settings.json`

- [x] Compare static Occam drilldown for an ARM/Thumb OBJ, a linked VELF,
  and a compressed SUPRX with the matching VELF. Verify the object symbol
  extents against stock and all 45 code/data rows against LLVM. Record
  stock's synthetic linked addresses and stripped-module reporting.
  `cpu/occam-warning-settings.LZb66G/static-object/`

- [x] Search exact Occam marker names within a range. Match 722 stock
  reference rows across 12 comparisons. Confirm longest-bar sorting uses
  full duration after the overlap test.
  `cpu/occam-export-options.bFMxTu/verified-marker-search.json`

- [x] Repeat the last Occam capture settings. Match the stock preference
  reader and writer's eight controls. Verify inheritance and explicit
  override, and preserve the earlier settings after a failed export.
  `cpu/occam-repeat-last.s0IJOr/`

- [x] Register the scalar-local DTrace translator on `memoryhunter` from
  both static and dynamic hardfp VitaSDK builds. Each emits the expected
  arguments 17001 through 17004 and reports the same native and translated
  argument types. A separate Linux-compiled DTrace program uses scalar
  local stores and loads in a `BEGIN` clause and emits 88, 13 and 6.
  Verify the executable and program hashes, zero errors or drops, and
  power off. The standalone program exercises scalar local execution.
  `cpu/dtrace-local-translator.gjBln7/verification.json`
  `cpu/dtrace-local-live.onj9uvp3/verification.json`

- [x] Verify DTrace source precedence for `cleanrate`. The stock Windows
  and native Linux compiler companions encode 20 Hz and 50000000 ns as
  50 ms. A competing 40 Hz source pragma takes effect at 25 ms. All
  three source captures on `memoryhunter` match the compiler results
  in native option readback and emit 41 with zero errors or drops.
  Confirm power off.
  `cpu/dtrace-cleanrate-source.jnxz32/verification.json`
  `cpu/dtrace-cleanrate-source.jnxz32/live/retrieved/verification.json`

- [x] Verify source pragma precedence for DTrace's host-managed poll
  rates. The stock and Linux compiler companions yield 50, 100 and
  250 ms for the CLI settings and 40, 125 and 200 ms for the competing
  pragmas. The capture host uses those same three intervals while tracing
  `memoryhunter`. Each trace emits 41 with zero errors or drops.
  `cpu/dtrace-host-rate-source.qz0OdN/verification.json`
  `cpu/dtrace-host-rate-source.qz0OdN/live/retrieved/verification.json`

- [x] Observe a queried Event Viewer schema over direct CP USB on
  `memoryhunter`. The schema sidecar and the resulting EVNT store the
  same queried `NPXS19999` definition without launching a title. The
  capture has one provider schema and no event rows. Confirm power off.
  `cpu/dtrace-host-rate-source.qz0OdN/live/retrieved/schema-verification.json`

- [x] Match complete interactive target collections on `memoryhunter`.
  Use one registered host over the shared relay and compare its current
  `settings` and `swinfo` output with the shipped formatter using the
  exact native fields. All 42,152 setting-output bytes and all 63
  software-info bytes match. The CP returns 797 current and 797 boot
  settings. An invalid command leaves the live LOADP session unchanged.
  Confirm power off.
  `network/interactive-live-collections.J46bsX/verification.json`

- [x] Verify stock screenshot filename behavior over direct USB.
  `--sdk-output` creates missing directories and writes one
  960×544 image to the supplied path. Verify an uppercase PNG, BMP
  fallback for an unknown suffix, and an uppercase JPEG by full decode
  and readback hash. Compare eight filename cases with the stock
  psp2ctrl writer's format selection. Confirm power off.
  `network/screenshot-naming-stock.kFkteH/verification.json`
  `network/vcp-sdk-output-live.kjB6Lx/retrieved/verification.json`

- [x] Check saved `process vmem` against the stock viewer on the
  original core. The viewer opens the dump, rejects the command, and
  reports the known PID in the subsequent `process status`. The Core
  File API exposes no full virtual memory range member. Linux exposes
  captured ELF load segments and matches all 407 records in 13 cores.
  `core/saved-vmem-sdk.Bb7FyD/verification.json`

- [x] Verify the opt-in interactive filesystem text reports on
  `memoryhunter`. One registered shared relay returns two device
  rows, 12 directory entries in native order and eight stat fields.
  Match the stat device and node against an independent RDRFP read,
  recover after a missing file, and verify unchanged LOADP ownership.
  `network/interactive-filesystem-text.DqRdea/verification.json`
  `network/interactive-live-filesystem.YRAVSg/retrieved/verification.json`

- [x] Verify DTrace presentation pragma precedence. The stock SDK and
  Oracle Linux compilers agree on the ordinary presentation values and
  resets. Verify native stack indentation through the retained buffers.
  On `memoryhunter`, the direct USB capture emits the three expected
  buffered `printa` orders for CLI settings, source override and reset,
  with zero errors and drops. Build the host formatter from the
  current source and confirm power off.
  `cpu/dtrace-presentation-source.0iwNkO/formatter-verification.json`
  `network/interactive-live-filesystem.YRAVSg/retry/final/dtrace-verification.json`

- [x] Verify DTrace display pragma precedence. Compare stock and Linux
  compiler companion options for quiet, flow indentation and raw-byte
  display. On `memoryhunter`, verify CLI values, a quiet-only pragma,
  reset, and source reenable. Quiet-only output is exactly `alpha41`.
  Both raw variants have the same text hash and flow metadata. Both
  runs power off and all four traces have zero errors or drops.
  `cpu/dtrace-display-source.xgNjA5/formatter-verification.json`
  `core/stock-authored-watch.jOaQP4/live/display-retry/verification.json`

- [x] Recover the mixed-clock PFT wait span and its child across a counted
  normal I-sync. Independently reconcile original PAMP packet counts,
  scheduler ownership and the declared rates. The parent lasts
  10,549,093 PA ticks and its child lasts 154,579 ticks. Perfetto adds
  both exact spans. Active cycles and the stock hierarchy projection
  match the previous reports.
  `cpu/pft-first-mixed-endpoint.vJ6bGL/verification.json`

- [x] Verify the explicit owner roster for stock `devices` text on
  `memoryhunter`. The implicit selection, `*`, `@`, duplicate hardware
  ID and registered name all match the legacy report byte for byte.
  Interactive `@` matches too. The two device rows use the same live
  owner throughout. Confirm power off.
  `network/interactive-devices-table.pUDbua/verification.json`
  `network/interactive-devices-roster-live.UF6EN5/retrieved/verification.json`

- [x] Verify that stock Core View resolves source addresses from a
  normal SDK 3.570 executable. Take an unchanged full DevKit snapshot
  with the original 92-byte module information and exact linked ELF.
  Stock module info confirms the loaded symbol file and fingerprint.
  Literal entries print typed declarations. Interior and odd Thumb
  addresses resolve to source lines.
  `core/stock-authored-watch.jOaQP4/stock/view.txt`
  `core/stock-authored-watch.jOaQP4/stock-thumb/view.txt`
  `core/stock-authored-watch.jOaQP4/stock-void/view.txt`
  Linux matches all seven literal results through `stack evaluate`,
  `var` and `var info`. The 13 earlier unsymbolized VitaSDK controls
  still match byte for byte.
  `core/stock-authored-watch.jOaQP4/linux-source-watch.nbhchM/verification.json`

- [x] Verify source CPU selection and default user-stack depth through
  native DTrace readback on `memoryhunter`. Stock SDK and Oracle Linux
  agree on all six companion option cases. CLI CPU 3 and depth 3 yield
  to source CPU 1 and depth 5. All 19 samples appear on core 1 with
  zero errors or drops. The live fixture uses a literal trace action.
  `cpu/dtrace-native-default-source.1sK3bH/compiler-verification.json`
  `cpu/pft-stock-authored-title.c7V7hm/live/retrieved/cpu-depth-verification.json`

- [x] Verify PFT from a stock-compiled C title on `memoryhunter`. Capture
  its gated call loop after the native PAMP start, then match the
  program's checksum, exact loaded ELF and all 37 parent and 74 leaf
  returns. Stock Occam XML and SQLite agree with Linux's archived-code
  projection. Parent inclusive and exclusive timing is 1,127 and 604
  PA ticks. The leaf total is 523 ticks.
  `cpu/pft-stock-authored-title.c7V7hm/paired-verification.json`

- [x] Report SDK thread state and the inside-syscall flag separately in
  `monitor thread-info`. Replay ten retained native records, including
  five through the monitor command. Native `0x80000008` reports WAITING
  and inside syscall. All three paired stock pobjects YAML outputs match.
  `debug/thread-state-projection.qMZB4P/verification.json`

- [x] Verify compatibility `/da` through a live opted-in registered host.
  A stock-compiled title returns 23. The host exits zero after its
  NETMP disconnect and TSMP unit-release acknowledgments. A fresh
  connection to the old listener is refused, and a separate TCP
  observer still queries the same unit. Confirm normal power off.
  `network/psp2run-da-release.YDPiFF/stock-disconnect.json`
  `network/psp2run-da-live.E2EoJJ/live/final-run/retrieved/verification.json`

- [x] Verify ordinary DTrace program exit on `memoryhunter`. The BEGIN
  and tick fixtures return shell status 7 and 9 and preserve END, exact
  output separators and zero errors or drops. Both native sessions
  acknowledge STOP, read final STATUS, drain four aggregation and four
  principal snapshots, and acknowledge CLOSE.
  `cpu/dtrace-normal-exit.5340dD/verification.json`

- [x] Plot a fully witnessed PFT leaf across one recorded same-thread
  interrupt-resume gap. Both original PTM endpoints match the SDK cursor
  and the two raw scheduler runs match stock SQLite. The full on-schedule
  bar is 186,631 PA ticks. A range spanning the gap contributes 300 ticks
  while a range wholly in the gap contributes no point.
  `cpu/occam-cross-slice-function-plot.MMTT4u/verification.json`

- [x] Distinguish the stock Target Manager registration handle from the
  hardware identifier. Replay the original SDK formatter on all 16
  retained CPID bytes and match the registered hardware ID. Verify the
  stock internal routing ID's persistence and reuse by separate wrappers.
  `network/stock-target-handle.oEuBYb/verification.json`

- [x] Verify a measured PFT plot across three recorded running slices.
  Match both timestamps against the original PAMP stream and all
  scheduler intervals against stock SQLite. Measured on-schedule time
  is 3,254,947 PA ticks. Stock Occam reports 3,257,827 because its clock
  model places entry 2,880 ticks earlier. Both yield 370,521 ticks for
  the tested selection. Removing the middle PTM slice suppresses the point.
  `cpu/occam-three-run-plot.BqEyxl/verification.json`

- [x] Match native stock inline frames and annotations on a full snapshot
  of a normal stock-linked title. The GNU-generated worker object retains
  its original DWARF inline ranges. Match 11 stock API rows, including the
  regular inline row and the physical-only exact boundary. Both workers
  resume on `memoryhunter`. Linux exposes the recovered source row and
  keeps the actual physical context for GDB expression evaluation.
  `core/stock-authored-inline.dSThB1/snc-mixed-link/paired-verification.json`

- [x] Capture a native system screenshot through interactive
  `psp2ctrl` compatibility on `memoryhunter`. A quoted path with a
  missing parent writes exactly one decoded 960×544 uppercase PNG.
  The original host retains LOADP and the DevKit powers off normally.
  `network/interactive-screenshot-live.c1rLe9/retrieved/verification.json`

- [x] Verify the native DTrace default `ustack()` action on
  `memoryhunter`. Stock SDK and Oracle Linux compile the action and
  companion option with the same depth. The CLI depth 3 yields 18
  native 32-byte records. The source depth 5 yields 17 native 48-byte
  records. Both target readbacks and all samples match their requested
  depth, with zero errors or drops.
  `cpu/dtrace-native-stack-depth-live.yRYP9l/fixture/paired-compiler-verification.json`
  `cpu/dtrace-native-stack-depth-live.yRYP9l/retrieved/verification.json`

- [x] Verify DTrace title-scope lifetime in a registered DevKit session.
  The stock-compiled title exits naturally and native LOADP reports
  status zero. DTrace receives the same PID's exit, records 32 later
  native timer timestamps, and keeps the session until timeout and END.
  `cpu/dtrace-scoped-title-retirement.MNsQ8l/retained-verification.json`
  `cpu/dtrace-native-stack-depth-live.yRYP9l/registered/retrieved/lifetime-verification.json`

- [x] Run interactive `info` and `info @` with one explicitly supplied
  live registered owner. Verify CPID, SDK version, the owner root,
  both USB descriptors and the native expiry field. Compare the
  selector rules and portable text with the retained stock replay.
  `network/interactive-info.2GCOge/verification.json`
  `cpu/dtrace-native-stack-depth-live.yRYP9l/registered/retrieved/info-verification.json`

- [x] Verify measured PFT caller and blocking-child plots across two
  original running slices. Both calls have exact raw endpoints and the
  recorded syscall covers the gap. Full inclusive/self pairs are
  185,218/178,531 and 185,760/178,929 PA ticks. The tested selected
  ranges clip to 6,987/300 and 7,131/300 ticks. Record the SDK clock
  model's distinct child-return coordinate separately.
  `cpu/occam-cross-run-caller-plot.qL8q3I/verification.final.json`

- [x] Verify saved Vita Watch `c`, `s` and `s8` formats.
  Match 23 decimal and 16 hexadecimal character results, and ten
  ordinary UTF-8 values with 62 typed children, using the original
  stock-linked dump and bound ELF. Verify the three Linux expression
  commands. The typed array preview and its children stay within the
  declared extent.
  `core/stock-authored-watch.jOaQP4/stock-watch-types.pUKRu6/char-verification.json`
  `core/stock-authored-watch.jOaQP4/stock-watch-types.pUKRu6/string-verification.json`

- [x] Verify actual GDB memory exports from a known owned buffer on
  `memoryhunter`. The default 16 KiB, 108-byte L count, page-crossing
  60-byte exclusive end and 64-byte explicit replacement all match
  the buffer byte for byte. The title exits normally after detach.
  Stock saved Core View and Linux also produce the same seven files
  in the saved-side comparison. Equal endpoints and L0 produce no file.
  `core/save-mem-stock-file-contract.EjBjbR/verification.json`
  `debug/save-mem-live-stock-title.hGQQsD/retrieved/save-verification.json`

- [x] Read all nine stock battery fields through interactive
  `psp2ctrl` on an owned registered session. Match the compiled stock
  output using the retained native report, and verify field order,
  units and stable LOADP ownership on `memoryhunter`.
  `network/interactive-battery.LNpKGt/verification.json`
  `debug/save-mem-live-stock-title.hGQQsD/retrieved/battery-verification.json`

- [x] Verify the native DTrace game-class predicate. The stock SDK
  package installs and launches, and the exact LOADP PID reports
  `proc_game=0` and `proc_system=1`. The function checks the loaded
  executable's program authority. A positive observation requires an
  already authorized game executable that this DevKit can launch.
  `cpu/dtrace-proc-game-authority.5iuHMC/verification.json`

- [x] Verify measured PFT inclusive plots across physical core migration.
  Match the original PAMP endpoints and carried blocking syscall for
  the same thread on 0→1 and 1→0. The selected ranges each contribute
  350 PA ticks and report the return core. The unresolved child timing
  remains unavailable in the self-time view.
  `cpu/occam-cross-core-function-plot.2wDCT8/verification.final.json`

- [x] Verify interactive registration listing with one live owner and one
  unobserved scratch registration. The live CPID and power state match
  the supplied owner. The saved-only row retains unknown power and
  connection fields. Registry bytes and native LOADP state match before
  and after the query.
  `network/interactive-list.YIDp6J/verification.json`
  `cpu/uregs-list-live.ip9eXu/retrieved/list-verification.json`

- [x] Verify three constant user-register reads from a live source
  program on `memoryhunter`. The exact owned syscall yields 26
  records with R0=50000, SP inside the title's own SDK-reported stack
  bounds, and PC in its independently enumerated executable module.
  All three record widths are eight bytes and the trace has zero
  errors or drops. The earlier unattached THREAD detail query was
  refused before program upload.
  `cpu/dtrace-user-register-context.h0dKN4/compiler-verification.json`
  `cpu/uregs-list-live.ip9eXu/self-reported/final-run/retrieved/uregs-verification.json`

- [x] Verify an already-suspended repeat on the same owned title on
  `memoryhunter`. Match three native stopped PCs to independent THREAD
  information and preserve the empty unsuspended ID slots. The next
  suspend reports `0x20056` and the stock already-suspended boolean.
  Native resume and detach succeed, and the title exits naturally.
  `debug/suspend-reply-stock.6b69BM/verification.json`
  `debug/console-suspend-live.sTAk2i/retrieved/verification.json`

- [x] Match the last stock mixed-clock root and its veneer return.
  Apply the SDK's recorded clock endpoints and one witnessed off-CPU
  gap. All 32 stock timing/count fields match the four SQLite rows.
  Measured call records match the previous decode byte for byte.
  `cpu/pft-stock-clock-discrepancy.tWxyq4/verification.json`

- [x] Verify stock interactive console output on the live registered owner.
  An owned title emits six stdout and six stderr markers. The prompt
  writes their native stream IDs in XML, closes on Ctrl-C and can run
  `plist` afterward. The initial batched run kept the verified suspend
  result when the console readiness gate timed out. The retry waits for
  the emitted XML header and reruns only the console case.
  `network/interactive-console.ebj0F7/verification.json`
  `debug/console-suspend-live.sTAk2i/console-retry/retrieved/console-verification.json`

- [x] Verify full native exit codes and legacy GDB behavior on
  `memoryhunter`. The two SDK-compiled fixtures exit with 305,419,898
  and −257. The DBGP journal preserves both signed values. GNU GDB 15.2
  shows those exact values in `$_exitcode`. The legacy RSP client receives
  `W7a` and `Wff`. All four processes exit naturally in one owned boot.
  `debug/exit-status-stock.AibuGo/verification.json`
  `debug/signed-exit-live-batch.Eu7hNl/verification.json`

- [x] Verify DTrace display-option callback handling in the same boot.
  The ordinary BEGIN clause changes `quiet`. Callback return 0 preserves
  both BEGIN and END records. The SDK's callback return −1 stops
  consumption before the next action. Both sessions receive successful
  STOP and CLOSE replies. The registered owner stays in place through
  the batch, then the DevKit powers off normally.
  `cpu/dtrace-display-option-callback.vUDbN0/verification.json`
  `debug/signed-exit-live-batch.Eu7hNl/verification.json`

- [x] Match the saved-core commands in the interactive prompt. The compiled
  SDK and the prompt report the same 42 synchronization objects and
  extract the same 38 callback bytes. The prompt retains the Linux table
  layout and refuses to replace an existing output.
  `network/interactive-saved-core.f3d2eL/verification.json`

- [x] Tighten measured PA time for two retained PFT invocation endpoints.
  Continuous counted packets and scheduler ownership resolve 11,066,617
  ticks for the mixed-rate call and 1,415,849 ticks for the fixed 333 MHz
  call. The independent projection retains its prior stock SQLite match.
  `cpu/pft-clock-bracket-tightening.jZzXw3/verification.json`

- [x] Verify the expanded Occam user-marker Duration metric with two
  retained native captures and their matching stock exports. Selected
  bounds clip the full interval, including time off the CPU. The
  original marker start supplies the X coordinate. Both controls omit
  selections wholly between recorded scheduler runs.
  `cpu/occam-marker-duration-plot.1dSYXu/verification.json`

- [x] Verify all 16 ARM general register slots from ordinary DTrace user
  contexts in one direct USB boot on `memoryhunter`. All 24 timer
  records match the sampled user PC and the title's stack bounds. The
  26 delay-syscall records have R0=50000, mapped PCs and SPs inside
  the title's stack. Both layouts use eight-byte values, and neither
  capture reports errors or drops. Both titles exit naturally. The
  normal power-off request timed out and the CP force-off completed.
  `cpu/dtrace-user-register-profile.YZv3Po/verification.json`
  `cpu/dtrace-user-register-profile.YZv3Po/acceptance.L1Caoh/retrieved/verification.json`

- [x] Separate stock Windows capture preferences from the native timing,
  channel and file output operations. The Screen Capture startup switch
  posts the GUI capture command. The controller stream header stores SDK
  version records and native events. Its channel defaults, image interval
  and capture type are Windows application preferences. Linux's explicit
  capture settings and outputs retain the prior native verification.
  `network/capture-preference-scope.HLhAmD/verification.json`

- [x] Verify the Vita Watch signed, unsigned and octal integer width
  selectors. All three saved-dump commands match 32 stock expressions,
  including sign extension, zero extension and truncation at the
  selected width. The dump and SDK ELF remain unchanged.
  `core/stock-authored-watch.jOaQP4/integer-width-stock.IQ6uwO/verification.json`

- [x] Verify the stock stop title and GDB signal on an ordinary
  software breakpoint in the owned source fixture. `monitor stop-info`
  reports Software breakpoint and `SIGTRAP` with generic fallback false.
  Its process, thread, tick and reason fields match the separately logged
  native stop notice. The test driver then reached an unrelated source
  stepping check without Capstone. The stop comparison uses the captured
  fields from before that check. The registered owner kept the same
  session and the DevKit shut down normally.
  `debug/stop-info-stock-titles.OpinNc/verification.json`
  `network/interactive-debug-readonly-batch.9PooXW/debug-verification.json`

- [x] Match Occam's per-marker PMU details to saved native and stock
  captures. Keep the original marker's cycle count and ordered deltas
  when a range clips the displayed duration. The stock XML/SQLite checks
  also preserve duplicate slots and match the percentages at the SDK's
  display precision.
  `cpu/occam-marker-counter-plot.BjuHuu/verification.json`

- [x] Run the stock `ipconfig LO0` and `netstat` read-only reports in
  the same registered DevKit prompt. All three native replies return 0.
  The captured interface header, addresses and flags match the report.
  Both DNS addresses and all four network stack counters match their
  full native replies. The packet journal retains the first 96 bytes
  of the larger interface reply. Detached stock and framed comparisons
  cover the complete interface output.
  `network/interactive-network.FHRr9B/verification.json`
  `network/interactive-debug-readonly-batch.9PooXW/network-verification.json`

- [x] Account for the Vita DTrace host callback binding. All 24 lazy
  lookup sites resolve one of 11 fixed SDK exports. The Linux connection
  object and explicit socket provide the nine DTRACEP and PAMP
  operations. The two callable CRT lifecycle exports retain separate
  inventory rows.
  `cpu/dtrace-host-callback-binding.Hgf8Cc/ida-callback-inventory.json`

- [x] Compare the registered prompt's `protocol-info` and `fsinfo`
  against independent native queries. The RDRFP and DBGP route versions,
  limits, nodes and current owner reports agree. The native file-serving
  option matches the prompt's concurrent-write value. Stock `fsroot`
  and `fscase` are setter-only commands and the existing `info` report
  reads both corresponding properties.
  `network/interactive-file-diagnostics.cW3fSU/verification.json`
  `network/interactive-protocol-thread-batch.RvudLV/retrieved/protocol-verification.json`

- [x] Compare twelve ordinary debugger thread waits in the same DevKit
  boot. The report matches all twelve waiter IDs, object membership and
  SDK wait states. Ten typed payloads match the stock property getters,
  and the two condition signal waits expose no typed payload. The test
  initially expected receive mode 0. The raw receive record and compiled
  stock getter both return `0x40000000`. The corrected checker passes
  on the original capture. The fixture resumed and detached before
  cleanup, and the DevKit shut down normally.
  `debug/ordinary-thread-waits.XtQ2Ny/live-ordinary-stock-converter.json`
  `network/interactive-protocol-thread-batch.RvudLV/thread-stock-verification.json`

- [x] Verify both condition reacquisition paths and multiple-event AND
  in one SDK-built title. All three monitor reports match the native
  typed getter fields and six independently identified synchronization
  objects. The multiple-event wait reports debugger target 0 and public
  thread-query target `0x80000000`. Both are native values for the same
  wait, whose event list, count and mode match. The corrected checker
  passes on the original capture. All three workers finish with the
  requested exit codes and the title exits normally.
  `debug/final-ordinary-wait-fixture.QKN39F/stock-target-verification.json`
  `debug/final-ordinary-waits-live.qxZWbV/special-waits-stock-verification.json`

- [x] <a id="priority-tracks"></a>Verify Occam's per-core thread priority change tracks against
  three retained captures and the stock chart core-selection path.
  All 1,122 emitted points retain their original ticks and priority
  values. Changes without one observed running owner stay on the
  physical-thread track.
  `cpu/occam-priority-core-timeline.2NskuN/full-verification.json`

- [x] Compare the registered monitor's relay session reports against
  the live relay journal on `memoryhunter`. Two named passive observers
  each select the unit, connect, disconnect and release it normally.
  All eight records match field for field and retain journal order.
  The original LOADP registration and target session remain in place.
  An initial test driver import failed before the observer checks.
  The retry verifies imports before powering on, and the DevKit
  powers off normally.
  `network/relay-session-observer.lLJsaQ/offline-verification.json`
  `network/monitor-session-live.oJa8HZ/retrieved/monitor-verification.json`

- [x] Recover measured caller self time around the unmapped WaitSema
  child in the first mixed-clock PFT capture. Four counted spans
  outside the children prove 74 cycles and 281 quarter PA ticks.
  The caller's inclusive cycles and the unmapped child's cycles stay
  unknown. The separate stock projection keeps its prior match to
  stock SQLite. The repeat capture's measured history matches byte
  for byte.
  `cpu/pft-mixed-veneer-self.1mk7Qi/verification.json`

- [x] Recover the first mixed-clock wait's active cycles with its original
  PAMP companion and exact executable maps. Counted IRQ and syscall
  boundaries measure 107 inclusive cycles for the wait wrapper and
  281,837 inclusive cycles for its caller. The caller retains 74 self
  cycles and bounded elapsed time. The wrapper's self time remains
  unknown. The stock projection and archive-only output retain their
  previous measurements.
  `cpu/pft-correlated-elapsed-bounds.V5gjOz/verification.json`

- [x] Compare saved Vita Watch floating formatting with the stock SDK.
  All 34 cases match through `var`, `stack evaluate --sdk-text` and
  `var info`, including raw IEEE inputs and a literal negative zero.
  `core/stock-authored-watch.jOaQP4/float-scalar-stock.aXqtKb/verification.json`

- [x] Preserve the embedded EXEM4 module time, PRX name and PRX
  version in native RZR XML and SQLite exports. Compare all 18 module
  rows across five stock/native capture pairs, including the code-only
  modules in a mixed-rate trace.
  `cpu/occam-native-module-fields.4fajex/verification.json`

- [x] Match saved integer array and pointer-to-array previews with
  stock SDK text, including nested rows, preview limits and padded
  hex. The same dump and ELF produce 14 exact type/value records, 56
  immediate child records and 10 complete text views.
  `core/stock-authored-watch.jOaQP4/array-frame-stock.1KvIRM/verification.json`

- [x] Resolve saved locals in linked SNC symbols through GDB. Verify
  every debug relocation before omitting its redundant header in a
  temporary symbol file. Match the two stock-authored frame variables,
  their register and stack locations, and the paired inline frame control.
  `core/stock-snc-gdb-locals.aakGvb/verification.json`

- [x] Verify an Event Viewer requester schema row through the registered
  monitor on `memoryhunter`. The native query emits NPXS19999 for
  capture ID 37. The monitor preserves the full sidecar row and its XML
  matches the native EVNT. Input ID 38 emits no requester row. The
  original registered owner and LOADP state remain in place.
  `event/monitor-schema-query.mNLJ7t/offline-verification.json`
  `network/monitor-schema-live.Bw9BfN/retrieved/schema-monitor-verification.json`

- [x] Compare signed negative and mixed-divisor translator members to
  stock. Register the linked provider in the same DevKit boot as the
  Event Viewer test. A separate ordinary consumer reports all four
  signed arithmetic rows from the owned probe with zero errors and drops. The initial checker
  read a zero-length assignment record as the PID. It now uses the
  accepted record sizes and passes on the original capture. The fixture
  completed its emissions, and the DevKit powered off normally.
  `cpu/dtrace-signed-negative-divisors.PnfIC4/verification.json`
  `network/monitor-schema-live.Bw9BfN/current-link-verification.sha256`
  `network/monitor-schema-live.Bw9BfN/negative-verification.json`

- [x] Verify SDK prompt mkdir, copy, rename and rmdir on `memoryhunter`.
  One owned native directory contains the complete batch. Verify all
  6,038 file bytes, the 27-byte recursive payload in both directions,
  an empty directory, native rename and files-before-child upload order.
  The Linux prompt replaces an existing longer host file completely.
  Stock preserves its old trailing bytes in this detached control.
  Remove the fixture tree and verify the owner, LOADP and power state.
  `network/interactive-file-copy.7ZitaI/offline-verification.json`
  `network/interactive-file-copy-live.tRDmZp/final.m1MC5S/retrieved/file-copy-verification.json`

- [x] Verify prompt `cpio` and `rm` on one owned native fixture tree.
  Manifest upload and download preserve all five files, 2,083 bytes
  and the empty child directory. Wildcard removal selects exactly two
  files, and recursive removal logs descendants before their directory.
  Independent readback checks the untouched control file. The owner
  and LOADP state match, the scratch tree is absent, and the DevKit
  powers off normally. Detached stock controls reproduce a duplicated
  path prefix during one nested upload and an open-file sharing error
  on repeated download.
  `network/interactive-manifest-remove.lckT4w/offline-verification.json`
  `network/interactive-manifest-live.wnZGbq/retrieved/manifest-verification.json`

- [x] Derive the native export's process CPU count from the cores on
  which its threads have observed running time. Eleven process records
  from nine capture pairs match stock for counts zero through four.
  All 5,723 scheduler records also match native and stock fields in the
  ordinary XML, SQLite and XML-to-SQLite output.
  `cpu/occam-native-process-core-count.c7iqRw/verification.json`

- [x] Match bounded saved integer structs and struct-valued members in
  SDK Watch output. On the original stock-linked ELF and dump, match
  three struct expressions, a scalar control, seven direct children
  and the two embedded object previews in the saved FILE. The evidence
  records the byte extent for each object. The full FILE root
  comparison and pointer controls appear below.
  `core/stock-authored-inline.dSThB1/snc-mixed-link/file-object-stock.f7ALXk/verification.json`

- [x] Verify the prompt's file-serving setters on the registered owner.
  Bare `fscase` and `fsroot` leave both properties intact. A retained
  native fixture reads with exact and case-folded spellings, then
  switches to a root selected by name. The already-open descriptor
  supplies the original bytes and a new open uses the new root.
  The title exits naturally. Restore the original root and case mode,
  verify the same owner and confirm power off.
  `network/interactive-host0-settings-live.KmFAd5/retrieved/host0-prompt-verification.json`

- [x] Match stock syscall identities through the native export option.
  With a stock catalog, reproduce all 7,580 retained stock intervals
  and the correct Unknown assignments for 869 calls. Default exports
  and native lookup preserve the individual NIDs. The XML and SQLite
  evidence also matches timestamps, ownership, results and arguments.
  `cpu/occam-stock-syscall-ids.jAbYqf/verification.json`
  `network/interactive-host0-settings-live.KmFAd5/occam-stock-syscall-recheck.json`

- [x] Report ordinary DTrace drop warnings in both normal and quiet
  captures. Replay five native dynamic-drop samples and match the
  SDK wording and total of 1,404. The existing collection sequence
  issues the same five STATUS calls before STOP, and the structured
  summary has identical fields and values.
  `cpu/dtrace-sampled-drop-report.vyvBsR/verification.json`

- [x] Match the saved FILE root preview and character pointers in SDK
  Watch. The complete 136-byte stock preview, five checked members
  and seven ordinary pointer controls match on the exact retained dump.
  The saved reader bounds its string bytes by the available capture
  range and the stock 200-byte limit. The retained comparison also
  checks the stock quote, backslash, newline and NUL presentation.
  `core/stock-authored-inline.dSThB1/snc-mixed-link/record-character-pointers.91OppW/verification.json`

- [x] Verify prompt package install and uninstall on the registered
  owner with the retained SDK-authored fixture. The first verifier
  accidentally reused its report-path variable after successful
  installation. A second run checks that exact installed title
  independently, removes it, verifies absence, and matches prompt
  results to the native DCMP records. Quiet absence reports success
  while preserving both raw codes. The ordinary absent request exits
  255. The owner remains connected and the DevKit powers off.
  `network/interactive-packages.v4eBbn/README.md`
  `network/interactive-package-live.XDKx3w/resume.U9ii5f/retrieved/prompt-package-verification.json`

- [x] Match the native stock metadata-only thread projection. The
  retained SELF supplies 200 identities and the projected exports
  match 33 Thread and 36 ScheduledObject rows from stock. Both
  formats preserve all 3,749 scheduler bars. Three control captures
  retain dependent event owners.
  `cpu/occam-stock-physical-thread-rows.rm2kHe/verification.json`
  `network/interactive-package-live.XDKx3w/occam-thread-rows-recheck.json`

- [x] Compare the DTrace text aggregation footer to stock using the
  genuine retained native records. Match the key 63,427 and count 2
  with stock widths. An earlier explicit printa keeps its four JSON
  rows and leaves the final text footer empty. Host replay matches
  after drain with the same target request sequence.
  `cpu/dtrace-final-aggregation.EJGold/verification.json`
  `network/interactive-package-live.XDKx3w/resume.U9ii5f/dtrace-final-aggregation-recheck.json`

- [x] Compare explicit `, su` UTF-16 display and invalid UTF-8 byte
  replacement against stock saved Watch. Nine value cases and 18
  child values match. The two short-array controls document Linux's
  declared bounds and the stock read into adjacent saved bytes.
  `core/stock-authored-inline.dSThB1/snc-mixed-link/wide-watch-stock.gzhErQ/verification.json`

- [x] Verify prompt `pdump` and saved `snapshot`. The DevKit writes a
  68,496-byte native minidump into the selected host0 directory.
  Decode its process ID and thread list, compare the completion and
  detach codes, then let the same fixture continue and report 23.
  Remove the fixture and confirm power off. An independent saved
  image check reproduces exact PNG and BMP bytes, including an
  unknown extension that selects BMP.
  `network/interactive-core-dump.HAatWL/verification.json`
  `network/interactive-dump-live.UFuS9I/retrieved/prompt-dump-verification.json`
  `network/interactive-dump-live.UFuS9I/snapshot-recheck.json`

- [x] Emit stock native CPU reference dictionaries independently of
  whether the capture contains a scheduler run or frame boundary.
  All 2,590 ObjectType, FrameType and ThreadIncident rows match across
  74 SDK pairs. Seven direct controls preserve 3,769 scheduler and
  ten frame rows through XML and SQLite conversion. The no-frame
  control contains no generated native frame.
  `cpu/occam-native-reference-dictionaries.3fTfeh/verification.json`
  `network/interactive-dump-live.UFuS9I/occam-native-reference-recheck.json`

- [x] Compare the terminal text for previously captured DTrace
  diagnostics. Native and library fault payloads match the SDK
  formatter. The `--diagnostics` and `--fault-text` forms use the same
  native requests and preserve the structured diagnostic records.
  Stock Windows adds a build source-location tag.
  `cpu/dtrace-default-fault-display.O5LEri/verification.json`

- [x] Verify SDK Watch enum names, aliases, masks, and numeric
  formatting on the unchanged saved SDK ELF and dump. Thirty-eight
  enum cases and two scalar controls match, including a value
  derived from the saved frame PC. The separate bitfield fixture
  below uses its own exact SDK-generated image and dump.
  `core/stock-authored-inline.dSThB1/vitasdk-prx/retry/watch-enum-stock.cwqMwW/verification.json`

- [x] Verify the process controls through the registered prompt. A
  mixed-case name suspends the owned heartbeat fixture, a padded
  decimal PID resumes it, and pkill removes the same PID. The file
  length stays fixed during suspension and grows after resume.
  The later host-only presume error-channel correction matches the
  shipping SDK comparison. The owner and power-off state are verified.
  `network/interactive-process-controls.p6kLKH/verification.json`
  `network/interactive-process-live.2CgEVb/retrieved/prompt-process-verification.json`
  `network/interactive-process-live.2CgEVb/process-channel-source-diff.txt`

- [x] Match stock bare DTrace `-l` probe text. The two USDT and two
  syscall rows reproduce the exact stock five-column formatting from
  retained descriptors. The structured `--list` path and the text
  form use the same native requests.
  `cpu/dtrace-plain-probe-list.uMIkSM/verification.json`

- [x] Preserve native marker ownership in the hierarchy. Four paired
  SDK cases match 33 hierarchy rows and 46 marker intervals. The mixed
  fixture keeps fiber and ULT scheduler intervals in their own tables,
  while its physically owned markers populate only their owner tree.
  A pre-existing XML tree round-trips as supplied.
  `cpu/occam-marker-free-contexts.THnAsq/verification.json`
  `network/interactive-process-live.2CgEVb/occam-marker-owner-recheck.json`

- [x] Capture an ordinary SDK-authored C bitfield record without a fault.
  The same 12-byte record and ten field values are independently
  present in both native mini and full snapshots. The released fixture
  reports all values intact and exits zero. The stock/Core View
  comparison on the exact mini and ELF matches both aggregate previews,
  20 child rows and 32 direct field/suffix values. Thirty-four raw
  values remain identical. The verified aggregate rule covers named
  integer bitfields stored within one 32-bit word.
  `network/interactive-process-live.2CgEVb/bitfield-qualification.json`
  `core/stock-authored-bitfields.hSlOxo/verification.json`

- [x] Derive native RZR capture identity from the saved creation
  FILETIME and witnessed origin fields. All 74 stock CaptureIds
  match, including 64 with subsecond creation bits. A renamed archive
  keeps its identity, and both database formats retain imported IDs.
  The content-derived fallback applies to missing origin data or
  an unverified encoding.
  `cpu/occam-native-capture-id.wVJDdv/verification.json`
  `network/interactive-livearea-live.pZusZy/retry.eB5HEu/occam-capture-id-recheck.json`

- [x] Match the stock plain-text DTrace final separator on elapsed
  capture completion. Compare 242 retained events and the stock final
  write. Normal text gains the final newline, quiet text emits the
  heading and final separators, and the request sequence and JSON
  records match in the replay.
  `cpu/dtrace-final-display-separator.t1ahES/verification.json`

- [x] Match bounded saved C union previews. The fully captured
  `SceKernelSysClock` cases reproduce all eight SDK values in decimal
  and hexadecimal and all 28 child names and values. The anonymous
  nested struct retains the GDB type label in the structured report.
  `core/stock-authored-inline.dSThB1/snc-mixed-link/clock-union-stock-match.QFE0Jw/verification.json`

- [x] Verify all four LiveArea verbs in the Target Manager prompt.
  Match the quiet prompt and native completions for open, activate,
  close and reopen of the exact SDK sample. The detached stock
  comparison also checks the zero-filled APP_HOME title field.
  An earlier file-stat verifier did not see the installed title after
  native success. The resumed run uses Promoter to confirm presence,
  completes the operations, removes the fixture and confirms absence.
  The DevKit powers off normally.
  `network/interactive-livearea.b4C4hn/verification.json`
  `network/interactive-livearea-live.pZusZy/recover.UrAHOz/retrieved/livearea-prompt-verification.json`

- [x] Route stock live and saved heap commands through the prompt.
  The live fixture reports system sizes 131,072, 262,144 and 131,072
  in view, check and default both modes, with zero errors. The
  retained packets show three successful detaches and the same PID's
  heartbeat after the last detach. The first proof writer stopped
  after the behavioral assertions because its host path variable
  was missing. The repaired checker confirms the archived packets
  and both local saved reports. The fixture is removed and the
  DevKit powers off.
  `network/interactive-heapdump.IaBOZd/verification.json`
  `core/interactive-heap-live.y26C3s/heap-prompt-verification.json`
  `core/interactive-heap-live.y26C3s/saved-heap-prompt-recheck.json`

- [x] Confirm the verbose DTrace type fallback for ordinary captured
  descriptors. All five represented types match the existing CTF
  formatter across 18 retained probe descriptors. The stock audit
  qualifies unavailable metadata, empty descriptors and unresolved
  typedefs. Custom typedef scope still depends on the host CTF.
  `cpu/dtrace-probe-type-fallback.9r6gAP/verification.json`

- [x] Export the embedded native executable function and source
  catalog by default. Match 169,673 Function rows across 64 retained
  SDK pairs, including low-address Mach-O code and empty names for
  unavailable source. Direct export and round-trip controls preserve
  the saved source locations and raw scheduling data. With warning
  evaluation enabled, both export formats reproduce the shared SDK
  counter for all 50 source rows in two retained captures. Without
  warning evaluation, the native export starts source IDs at 1.
  Imported row IDs round-trip as supplied.
  `cpu/occam-default-native-symbols.N3FSbi/verification.json`
  `core/interactive-heap-live.y26C3s/occam-native-symbols-recheck.json`
  `cpu/occam-stock-source-sequence.eR0pSy/verification.json`

- [x] Match SDK saved frame source contexts in `stack list --sdk-text`.
  The return PC and uniquely identified inline call site supply
  seven verified stock source lines across two exact saved ELF and
  dump pairs, including five corrected display lines. Preserve the
  recorded build path and explicit local source-directory resolution.
  The mixed-toolchain control uses its original POSIX path. Stock
  adds a Windows drive prefix to that path in its host display.
  Fourteen raw frame and source views, including explicit local
  directories, match their prior output.
  `core/saved-source-context-stock.4J8FTz/verification.json`

- [x] Verify final DTrace scalar aggregation ordering and formatting.
  Five retained projections and six detached signed controls follow
  the SDK comparator and formatter for multiple aggregation names,
  compound keys, reversed and rotated ordering, and normalization.
  `cpu/dtrace-stock-signed-footer.dKpO1u/verification.json`

- [x] Batch SDK-rule discovery, registration and packet logging on
  the remote DevKit. Two loopback-scoped rules with the DevKit-backed
  relay produce four UDP probes and replies. The persisted target
  resolves a stale unit hint by CPID and opens a LOADP owner. `netlog`
  also records 28 TCP frames and stops on one key. The later owner
  checks leave the PCAP byte-identical. The native file-service option
  matches stock text. The initial CP preflight required USB access
  through the remote host's existing `sudo` configuration. The
  verification run launches no title and powers the DevKit off.
  `network/discovery-netlog-live.5s70lA/retrieved/verification.json`

- [x] Export native `settings-xml` from the stock-style prompt.
  With the default or named owned DevKit, both files contain all
  78,462 bytes of the independently queried CP XML. The named
  request replaces a longer test file and leaves no old suffix.
  The owner and LOADP state stay the same across both exports, and
  the DevKit powers off normally. A refused CP request preserves
  the prior local file in the host test.
  `network/settings-xml-replace-live.ZMiqXh/retrieved/verification.json`

- [x] Match implicit saved Core View `wchar_t` previews. The stock
  comparison covers 16 type and value results and 24 child values.
  Supplementary characters and isolated surrogate replacement match
  stock literals. The host comparison supplies 16-bit `wchar_t` from
  a separate DWARF object because the retained C ELF defines `_Wchart`.
  Raw GDB and explicit `su` output match the retained baseline.
  `core/stock-authored-inline.dSThB1/snc-mixed-link/implicit-wchar-stock.9IONEP/verification.json`

- [x] Observe native asynchronous reboot completion after client
  disconnect. The real request acknowledges in 0.873 s. The relay
  records all 70 tagged progress notices and the terminal completion
  19.502 s after that acknowledgement. Vita USB returns at a new
  address, and cleanup powers the DevKit off. The first test rejected
  the pretty-printed command name and mistook a brief off state for
  shutdown. The next preflight caught the scheduled restart, and the
  corrected acceptance ran from a stable off state.
  `network/async-reboot-retry.HZZTIQ/retrieved/verification.json`

- [x] Reproduce the stock priority tick placement as an opt-in
  Occam timeline projection. The stock DLL confirms 18 assignments
  in four detached cases, including exact run ends, gaps, and ticks
  after the last run. Both saved report formats preserve the placement
  after range selection. The three paired native captures retain
  their 1,122 in-run points with identical timelines. Fallback rows
  carry their placement reason in the trace.
  `cpu/occam-stock-priority-placement.aoAoVO/verification.json`

- [ ] Verify a positive shared save-area mount. The official Duck
  Time package starts its first autosave. The shared area remains
  empty and native mode `0x80` returns `0x12002`. The same disposable
  development SELF with a corrected `SAVEDATA_MAX_SIZE=10240` still
  reports AppUtil `0x80100604` on direct host0 launch and after tapping
  the stock APP_HOME Start gate. The first APP_HOME check only opened
  and activated LiveArea. The gate check starts the fixture and reads
  its exact AppUtil result. All tests
  restored the original absence of the shared directory, removed the
  installed sample where applicable and powered off the DevKit.
  `network/shared-save-stock-package.nUjiwL/retrieved/verification.json`
  `network/shared-save-quota-fixture.QNLaI0/retrieved/verification.json`
  `network/shared-save-app-gate.02Yh50/retrieved/verification.json`

- [x] Match the stock `voltages` prompt on one owned DevKit.
  The printed sequence and all eight slots match the exact native
  CP sample from the same request. Detached tests cover the stock
  clear-flag zero rendering. The registered owner stays unchanged.
  `network/interactive-voltages.HamaBd/verification.json`
  `network/owned-diagnostics-batch.KCu2OF/retrieved/voltage-verification.json`

- [x] Verify advisory protocol metadata and process lock refusal on
  the DevKit-backed relay. Two clients update, query and clear DBGP
  descriptions while the native owner remains unchanged. On a real
  fixture PID, the refusal preserves lock ownership, unsubscribing
  suppresses callbacks and the native exit cancels a pending request.
  `network/owned-diagnostics-batch.KCu2OF/retrieved/protocol-verification.json`
  `network/owned-diagnostics-batch.KCu2OF/retrieved/lock-verification.json`

- [x] Select a single core in the saved Occam thread plot. Two paired
  captures verify 787 scheduler bars for four migrating threads and
  80 selections across whole and clipped ranges and report formats.
  The per-core results recombine into the all-core report.
  `cpu/occam-thread-core-plot.xnyIlS/verification.json`

- [x] Reproduce numeric pointer previews in saved Core View SDK text.
  Match 24 decimal and hexadecimal stock previews and 31 child values
  on the original dump and ELF, with a full-width captured-span check.
  The comparison covers `_Wchart*` and signed and unsigned integers.
  `core/stock-authored-inline.dSThB1/snc-mixed-link/saved-numeric-pointers.xMqgf5/verification.json`

- [x] Export stock Sulpha call signatures and formatted return values.
  The detached SDK comparison matches 459 calls from two original
  captures in both raw and native `.sulpha` forms. The original typed
  fields stay available.
  `sulpha/call-signature-display.zKhg0c/verification.json`
  `network/owned-power-preset.O3Ee3c/sulpha-integrated-recheck.json`

- [x] Verify SDK WLAN YAML export, apply, readback and restore while
  a registered owner holds DBGP. The initial standalone TCP command
  refused a duplicate registration (`0x00001007`) before changing the
  profile. The explicit owner-socket route applies the two-byte change
  in the disabled profile and restores all 512 bytes through SDK YAML.
  The native owner remains the same.
  `network/owned-diagnostics-batch.KCu2OF/retrieved/wlan-current.stderr`
  `network/network-emulation-owned.BWHClX/verification.json`
  `network/owned-wlan-stock-title.l4zLiE/retrieved/wlan-verification.json`

- [ ] Verify positive DTrace game classification. Sony's prebuilt
  Duck Time sample returns game 0 and system 1 in one clean native
  `BEGIN` record. The record PID agrees with its installed-title
  LOADP reply and independent DBGP snapshot. The sample is removed
  and the DevKit powers off. An already authorized game-classified
  process is still needed for the positive case.
  `network/owned-wlan-stock-title.l4zLiE/retrieved/stock-class-verification.json`

- [x] Verify the stock read-only `power` prompt. The owned run matches
  all six displayed current and thermal rows to the exact eight-slot
  CP sample from the same request and preserves the active owner.
  `network/interactive-power.4DhhMb/verification.json`
  `network/owned-power-preset.O3Ee3c/retrieved/power-verification.json`

- [x] Read all four native WLAN presets and apply preset 1 through
  the owned DevKit socket. The active profile has the preset's
  100 ms send delay and exact policies. The initial verifier expected
  all stored fields to match. The native active reply adds flag
  `0x400` and a nonzero seed, with all other 507 bytes matching.
  Rechecking the archived replies verifies both the applied policies
  and exact 512-byte restoration of the baseline profile. The
  DevKit powers off normally.
  `network/owned-power-preset.O3Ee3c/retrieved/preset-verification.json`

- [x] Export native WLAN profiles from the stock `get-network`
  prompt. The owned DevKit's current profile matches when printed
  and when replacing a longer local file. Numeric interface `0x3`
  writes preset 1 with the exact independently queried YAML. The
  owner remains unchanged and the DevKit powers off.
  `network/interactive-get-network.ZzBGAf/verification.json`
  `network/owned-get-network-prompt.hzqHCo/retrieved/verification.json`

- [x] Apply a native WLAN preset and restore the original profile
  through the stock `set-network` prompt. The named WLAN command
  selects preset 1 and reads back its 100 ms send policy. The numeric
  interface command imports the original YAML from a path with spaces
  and restores all 512 bytes. Both commands return quiet acknowledgments
  and preserve the registered owner.
  `network/interactive-set-network.ZFJGL8/verification.json`
  `network/owned-save-format-set-network.OfjCd1/retrieved/network-verification.json`

- [x] Export measured inclusive active cycles for an unmapped PFT
  child when the captured entry, return and cycle span are complete.
  The counted waypoints match fully mapped references for 2,500
  migration calls and 12 ULT calls. The paired SDK export agrees on
  six calls and 95 inclusive PA ticks at 333 MHz. The decoder still
  leaves unmapped self time unknown and rejects unproved intervals.
  `cpu/pft-opaque-child-active.v65tfw/verification.json`

- [x] Match saved Core View's default finite floating-point display.
  The retained stock comparison matches 34 default results, corrects
  30 displays and preserves 44 raw GDB results.
  `core/stock-authored-watch.jOaQP4/default-float-stock.3cjmVb/verification.json`

- [x] Preserve computed negative zero in saved Core View's default display.
  With SDK-format output, a negated float or double cast of a proved
  integral zero retains the IEEE sign even if GDB normalizes it.
  The guard checks the expanded expression and symbol types while
  keeping one root evaluation. On the exact saved dump and ELF,
  both types match the original in decimal and hexadecimal views.
  The public console evaluation also preserves the sign.
  `offline-parity-profile-and-saved-controls.bOhnjc/signed-zero-cli/after-verification.json`

- [x] Match saved Core View's explicit character type display.
  The SDK-format `, c` display names a signed narrow character
  `char` and retains `unsigned char` for the unsigned type. All 46
  original type comparisons across both radices and 23 console values
  agree. Two type labels change and 120 earlier controls match.
  `core/saved-watch-explicit-char-type.i7_iu61p/verification.json`

- [x] Match type-only names for saved named structs and unions.
  The SDK-format `, t` query preserves qualifiers, typedefs and
  declarator dimensions with the original record type spelling.
  Two saved dump and ELF pairs match 26 original type results and
  13 public console outputs. Sixty-two controls preserve prior raw,
  counted, anonymous-record, character and signed-zero output.
  `core/saved-watch-record-type-only.r70a1irv/verification.json`

- [x] Omit addresses from saved floating-point array preview text.
  SDK-format `, na` now matches the original for float and double
  arrays, matrices and pointers to those arrays. Root previews require
  known bounds and captured storage. Children retain their captured
  addresses and can still be paged. GNU GDB matches 64 positive
  checks, including all 16 original root previews. Twenty-nine
  earlier controls retain their exact output.
  `core/saved-watch-addressless-float-array.zluajneb/verification.json`

- [x] Match saved named enum arrays with `, na` and `, naen`.
  Both suffixes suppress address text in verified 16-bit and 32-bit
  enum arrays, matrices and pointers to arrays. The combined suffix
  uses stock names-only flag formatting. Thirty-two original root
  previews and 48 child descriptors match. Root previews require
  complete saved storage and known bounds. Independent pages still
  expose individually captured words.
  `core/saved-watch-addressless-enum-array.7w_b0qro/verification.json`

- [x] Match saved named-record array previews with `, na`.
  Supported structs and unions appear without address text in
  arrays, matrices and pointers to arrays with captured bounds and
  storage. GNU GDB matches 34 original root previews and 25 inline
  child descriptors, including saved FILE fields. Independent pages
  still expose complete child records.
  `core/saved-watch-addressless-record-array.awt3gaw0/verification.json`

- [x] Preview saved scalar floating-point pointers in Core View.
  SDK-format `float*` and `double*` roots display the captured
  scalar, including NaN classifications. The `, na` form omits
  address text. Null and short saved referents display
  `<Bad Ptr>` without a dereference read. GNU GDB matches all
  20 original roots and 12 archived child values.
  `core/saved-watch-floating-scalar-pointer.h10air0p/verification.json`

- [x] Preview saved scalar pointers to named enums in Core View.
  The SDK-format preview applies the native flag names, residual
  bits and radix to captured 16-bit and 32-bit enum words. The
  `, na` and `, en` options apply to the preview. An unavailable
  referent displays `<Bad Ptr>`. GNU GDB matches 64 original roots
  and 48 captured child values.
  `core/saved-watch-named-enum-scalar-pointer.9xutue09/verification.json`

- [x] Preview saved boolean pointers, arrays and matrices.
  SDK-format previews preserve the captured byte, including
  `true (11)` for a noncanonical value. The `, na` format omits
  address text. GNU GDB matches 44 original roots and 52 child
  values. Root previews require complete saved storage, and pages
  retain independently captured elements.
  `core/saved-watch-boolean-previews.dfxyfovr/verification.json`

- [x] Match the stock result type of simple unparenthesized `sizeof`.
  SDK-format display uses `unsigned int` for the verified local,
  address and scalar literal forms. GNU GDB evaluates the operand.
  The original parser and evaluator match eight cases on two saved
  dump and ELF pairs. Surrounding arithmetic retains its own type.
  `core/saved-watch-unparenthesized-sizeof.fwpd1bb9/verification.json`

- [x] Match stock `sizeof` for saved member and subscript operands.
  The verified member, arrow, index and dereference forms use the
  original `unsigned int` result type. The original path matches
  nine expressions on two saved dump and ELF pairs, including a
  bit-field’s declared integer size and an index using a captured
  same-frame scalar. Surrounding arithmetic keeps its own result
  type.
  `core/saved-watch-sizeof-postfix.nl_dv3jt/verification.json`

- [x] Preview saved `float**` and `double**` values in SDK text.
  Read the complete outer pointer word before following it. Preserve
  the original short-storage, null-pointer and addressless displays.
  GNU GDB on the retained FILE dump and matching ELF agrees with 32
  native root previews and 16 nested pointer children. All 49
  established controls match, including raw GDB and explicit `x`.
  `core/saved-watch-floating-indirect-pointer.g1sratlt/verification.json`

- [ ] Verify the documented DTrace breakpoint stop. The detached
  stock compiler emits the single native `0x206` action and exact
  PID predicate for the ordinary delay-syscall return. Detached
  compilation of the PID-qualified USDT selector reports
  `D_PROC_NODEV`. The live SDK-compiled program enables one probe on
  an attached fixture with zero errors and drops. No native DBGP stop
  arrives. The capture does not establish that the action fired. The
  debugger detaches, the fixture exits and the DevKit powers off.
  `cpu/dtrace-breakpoint-detached.gqqtsj/verification.json`
  `network/owned-save-status-breakpoint.hOurhE/retrieved/debug-stop-verification.json`

- [x] Route CP save-data tool progress and completion through the
  shared TCP LOADP owner. The first title-scoped all-users run reaches
  native success but times out on the host because the relay only
  forwards package statuses. A direct readback independently finds
  the erased marker and removes the test title. With the corrected
  relay, mode 4 receives native `0x12` progress through 100% and
  `0x13` terminal success. The independent readback finds the
  verified 41-byte marker gone. Native uninstall then succeeds on
  the same relay, and the DevKit powers off normally.
  `network/shared-save-data-status.pbKgIw/verification.json`
  `network/owned-save-format-cleanup.UoTjWN/retrieved/verification.json`
  `network/owned-save-status-breakpoint.hOurhE/retrieved/save-format-verification.json`

- [x] Verify native save-import refusal on shared TCP. The empty
  backup produces a real CP `0x10` progress record and `0x11` terminal
  refusal. Status `0x109` and tool result `0x80106b22` match direct USB.
  The next operation can start and the source directory remains empty.
  `network/owned-import-dtrace-passive.g5Kgkd/retrieved/import-verification.json`

- [x] Verify the stock `spawn-app` prompt on a disposable SDK title.
  The printed PID matches the actual LOADP `0x07` reply with the exact
  echoed title and the running executable path in an independent DBGP
  snapshot. The original owner stays in place, then the test title is
  removed.
  `network/interactive-spawn-app.rXjW4B/verification.json`
  `network/owned-import-dtrace-passive.g5Kgkd/retrieved/spawn-verification.json`

- [x] Verify the passive DTrace control for the unresolved breakpoint
  stop. The exact delay-loop fixture and stock PID-filtered selector
  produce 14 syscall returns before debugger attach and 14 with the
  debugger attached, with zero errors and drops. This confirms that
  the selector fires under both conditions. The previous breakpoint
  program has no stop in the raw owner journal. Stock's additional
  options readback is informational. The action's eligibility and
  deferred application remain unobserved.
  `network/owned-import-dtrace-passive.g5Kgkd/retrieved/passive-verification.json`
  `cpu/dtrace-breakpoint-detached.gqqtsj/live-active-passive-comparison.json`

- [x] Refine bounded PFT endpoints from nearby same-run timestamps.
  The mixed-clock capture gains 34 exact return durations, including
  10,662,430 PA ticks for the recovered parent. A separate anchored
  control gains three exact returns. The stock callgraph and existing
  active-cycle measurements match their prior outputs. The interrupted
  child remains unknown.
  `cpu/pft-veneer-endpoint-audit.Y0KpLY/verification.json`

- [x] Match default saved Core View NaN and infinity labels. The
  stock classification matches four original views and eight local
  byte controls. Use the labels only for a fully captured value.
  The 24 raw GDB views match their baseline.
  `core/stock-authored-bitfields.hSlOxo/stock-saved-nonfinite.LypStk/verification.json`

- [x] Export the stock expanded Function Chart Duration metric.
  The selected interval includes off-CPU gaps and keeps the original
  entry tick as the x coordinate. Detached SDK comparison matches
  whole, clipped, single-run and gap-only selections on retained IRQ
  and blocking-syscall calls. The saved-call and direct-decoder routes
  agree. A selection without observed running overlap has no point.
  `cpu/occam-function-duration-plot.QG0iwL/verification.json`
  `debug/arm-extra-step.Y81G8Y/pft-duration-recheck.json`

- [x] Forward stock DTrace compiler diagnostic tags through the
  source runner. `--script ... -x errtags` emits `[D_PROTO_LEN]`
  before connecting to a target. Eight detached SDK comparisons
  match bare options, source pragmas, and invalid values. The valid
  instruction and option outputs match their plain controls.
  `cpu/dtrace-errtags-source.u9uzZN/verification.json`

- [x] Match stock function and code-pointer presentation in saved
  Core View. Use the matching ELF symbol and evaluated prototype.
  Match all 25 stock cases, including variadic prototypes, Thumb
  addresses, and null or unresolved pointers. Correct 21 typed
  displays while preserving all 25 raw GDB comparisons.
  `core/stock-authored-watch.jOaQP4/function-pointer-stock.v1VEV1/verification.json`

- [x] Verify twelve additional A32 PC-writing steps on the DevKit.
  Cortex-A9 emulation and DBGP stepping agree on the targets for
  carry-dependent arithmetic, bitwise operations, a shifted MOV
  alias, two LDR address forms, LDMDB, and a skipped conditional
  PC write. The native run confirms LDR writeback, an accompanying
  LDM register value, and final fixture result 17 after detach.
  `debug/arm-extra-step.Y81G8Y/offline-verification.json`
  `debug/arm-extra-step.Y81G8Y/retrieved/arm-verification.json`

- [x] Verify the stock `kill-app` prompt on an installed SDK fixture.
  The reported PID matches the successful LOADP `0x09` reply and
  exact echoed title. The running process is present before the call
  and absent afterward in independent DBGP snapshots. The registered
  owner stays in place through native package removal.
  `network/interactive-kill-app.8yTX64/verification.json`
  `debug/arm-extra-step.Y81G8Y/retrieved/kill-verification.json`

- [x] Match all four stock point collection getter results. On
  firmware 3.65, `monitor breakpoints --collections` reads software
  breakpoints and hardware watchpoints with counts 0, 1 and 0 across
  the fixture's empty, active and cleared states. Every hardware
  instruction-breakpoint and software-watchpoint list request returns
  native `8` and SDK `0x80040223` with no collection. Preserve the
  existing monitor's two-list output and resume the fixture on detach.
  `debug/stock-point-collections.tHpzLZ/verification.json`
  `debug/native-point-collections.qqXAWm/retrieved/collection-native-wire-verification.json`
  The host0 fixture's title-based cleanup returned `0x30012`; the
  confirmed power-off ended the fixture. Its witness now targets the
  captured PID for cleanup.

- [x] Verify mapping-symbol-only saved disassembly. The real Core View
  CLI reads the expected Thumb bytes from a native mini dump with the
  matching ELF. A separate DevKit read of the exact mixed fixture
  matches the stock ARM, Thumb16 and Thumb32 widths. The packet log
  confirms that the physical witness issues no memory writes. The
  fixture resumes, exits by its PID and the DevKit powers off.
  `debug/saved-mixed-mapping-only.d6XFGY/verification.json`
  `debug/native-mixed-isa-readback.4TeVj8/retrieved/readback-verification.json`
  `debug/native-mixed-isa-readback.4TeVj8/saved-cli-recheck.stdout`

- [x] Forward the compiler's minimum-stability `-x amin` option
  through the D source runner. Eleven detached stock and Linux cases
  match threshold failures, source overrides, default handling and
  argument validation. The integrated compiler reports `[D_ATTR_MIN]`
  before target connection and emits no runtime option.
  `cpu/dtrace-amin-preflight.Z5yM8c/verification.json`

- [x] Verify the stock unknown-unit Event Viewer schema reply. The
  relay returns the full `7/5` packet with result `0x2001`, zero
  providers, and the original unit and tag. The second client sees
  no reply and the registered roster stays the same. The check on
  memoryhunter leaves the DevKit powered off. The separate SDK
  `OnQueryError` notification producer remains unverified.
  `event/query-error-production.bgmcA1/README.md`
  `network/unknown-unit-schema-live-relay.f3v2zh/retrieved/verification.json`

- [x] Project the SDK Function Chart entry tie for a proven same-run
  leaf and its preceding sibling return. The two retained Mirror's
  Edge cases shift the plotted start from 898,031 to 898,032 and
  898,076 to 898,077 while preserving the return tick and recorded
  start. The option applies the one-tick adjustment before clipping.
  The independent CLI rerun uses `--pft-estimated-time` for this archive
  and matches both retained reports exactly.
  `cpu/occam-function-chart-stock-entry.PX5aoS/verification.json`
  `debug/native-mixed-isa-readback.4TeVj8/pft-tie-recheck.json`

- [x] Read the mixed ISA boundary end to end from a native minidump.
  Take a normal snapshot of the running fixture and bind the matching
  ELF. The saved Core View CLI reports the relocated ARM, Thumb16
  and Thumb32 instructions at widths 4, 2 and 4, using ELF-backed
  bytes that match the earlier physical readback. The native dump
  identifies the exact fixture PID.
  `core/mixed-snapshot-options.JULWmZ/end-to-end-verification.json`

- [x] Verify the stock `-w` option in native DTrace readback.
  Use one passive PID trace for both runs. The stored native option
  value changes from `-2` (unset) to `0` with the opt-in, and the
  saved option reader preserves both values. Each run returns 59
  matching records with zero errors and drops. This verifies option
  delivery and readback. The earlier breakpoint stop remains open.
  `core/mixed-snapshot-options.JULWmZ/end-to-end-verification.json`

- [x] Forward the compiler's D language version in the source runner.
  Thirteen stock and Linux cases match, including availability of
  `index`, source pragma lowering, rejected increases and malformed
  operands. The compiler reports `[D_FUNC_UNDEF]` before connection
  at the language level that omits `index`.
  `cpu/dtrace-language-version.36yO1Z/verification.json`

- [x] Add the stock IRQ clock projection for fully witnessed
  same-core Function Chart leaves. Fifteen chart selections match
  the stock instructions. The retained three-run leaf reproduces
  the official 3,257,827 on-schedule ticks and keeps the measured
  coordinates available.
  `cpu/occam-stock-irq-chart.phUmfw/verification.json`
  `core/mixed-snapshot-options.JULWmZ/irq-chart-recheck.json`

- [x] Match saved Core View record-pointer previews. All 18 stock
  root displays and 115 of 117 child values match across the two
  native dump and ELF pairs. An incomplete pointee shows typed
  placeholders without dereferencing missing bytes. The two FILE
  character-array cases and six anonymous type spellings differ.
  All 19 raw GDB comparisons match their baselines.
  `core/stock-authored-bitfields.hSlOxo/record-pointer-stock.SR1viK/verification.json`

- [ ] Observe a native RDRFP DeviceReady notification on a real VFS
  media volume transition. Stock firmware registers mount events for
  VSH IDs `0x0800` and `0x0a00`. SDK advice changes its host observer
  set. The 31 retained logs include 1,212 received RDRFP records and
  a successful application mount and unmount, with no `0x40` event.
  The current passive observer matches the proven protocol. A live
  witness needs a normal media volume mount or unmount while RDRFP
  is open.
  `network/rdrfp-device-ready-audit.FocZRn/README.md`

- [x] Forward the stock DTrace compiler's `-x defaultargs` option.
  Nine stock and Linux cases match omitted numeric and string macros,
  supplied values, source pragma behavior and rejected operands.
  The source runner uses the same capture path and an empty runtime
  options table.
  `cpu/dtrace-defaultargs-source.peIOHq/verification.json`

- [x] Match stock saved narrow character-array displays. All 25
  members of the retained FILE pointer match, including `_Back` and
  `reserved`. The comparison verifies 16 default displays and 315
  child type and value results, with previews bounded by declared
  length, saved memory and 200 bytes. Explicit and raw views retain
  their baseline results.
  `core/stock-authored-inline.dSThB1/snc-mixed-link/narrow-array-stock.baIMJX/verification.json`

- [x] Verify stock title mount and unmount prompts through the
  registered owner. The native replies are successful and all
  147,456 protected fixture bytes match. The path is absent before
  mounting and after unmounting. The relay capture masks all 32
  passcode bytes while the DevKit receives the original request.
  A fragmented TCP host control keeps all other frame bytes and
  lengths unchanged. Native uninstall removes the fixture.
  `network/interactive-title-mount.vHAbgm/verification.json`
  `network/owned-title-mount-prompt.Ajq8FR/retrieved/verification.json`

- [x] Reproduce the stock User Marker Chart's exclusive context-switch
  rank. Rebuild the selected physical-thread marker hierarchy from
  scheduler and marker bars. Both SDK export formats put one switch
  on Level 5 when the range starts at its resume tick, and zero when
  it starts one tick later. The detached chart and current CLI agree.
  `cpu/occam-marker-switch-rank.d1HGrl/verification.json`
  `network/owned-title-mount-prompt.Ajq8FR/marker-switch-recheck.json`

- [x] Pass stock D source macro arguments through the source runner.
  Arguments after `--` reach the compiler as individual tokens,
  including strings containing spaces and literal option-looking
  values. Bare `-x argref` and the source pragma permit unused trailing
  arguments. Twelve detached stock and Linux cases agree, and the
  integrated compile uses an empty target runtime options table.
  `cpu/dtrace-source-argv.scBvUj/verification.json`

- [x] Match the SDK's per-process marker thread filters. The include
  and exclude lists apply to the selected marker hierarchies and
  ranks, with the SDK's per-process precedence. The paired native
  and stock reports agree across RZR, XML and SQLite, and the
  selected runtime denominators match the scheduler intervals.
  `cpu/occam-marker-thread-filter.kNuRHy/verification.json`
  `network/owned-save-import-prompt.qaIQ51/marker-thread-filter-recheck.json`

- [x] Match saved Core View pointer-slot views for character, integer
  and void pointers. The exact FILE dump and ELF match ten stock
  root displays and ten dereference children. A partial pointer slot
  keeps its address and has an unavailable child. The anonymous type
  numbers generated during the SDK's DWARF import remain unresolved.
  `core/stock-authored-inline.dSThB1/snc-mixed-link/nested-pointer-stock.ae8I4S/verification.json`

- [x] Verify stock save-import prompt dispatch through the owned SDK
  relay. The current-user interactive request and explicit slot-zero
  command use LOADP mode words 2 and 0. Both preserve native progress
  and terminal refusal `0x109` / `0x80106b22` for their strictly empty
  source directories. The operation slot clears and the owner stays
  the same. Positive restore still requires a genuine CMA export.
  `network/interactive-sd-install.j2nH0C/verification.json`
  `network/owned-save-import-prompt.qaIQ51/retrieved/native-wire-verification.json`

- [x] Forward repeatable D source `-x libdir` options in their supplied
  order. Both library directories contain spaces. The integrated
  compiler imports both constants with no target runtime option,
  and ten detached SDK comparisons match. A source pragma arrives
  after library loading for that compilation.
  `cpu/dtrace-libdir-source.AyMsrn/verification.json`

- [x] Match the stock Function Chart clock for a fully witnessed
  same-core caller and its sole blocking syscall child. The opt-in
  uses both stock intervals for selection and child subtraction.
  The two retained calls produce 420 and 465 selected self ticks,
  preserving their measured values. The original chart matches
  44 checks across whole, clipped and gap selections.
  `cpu/occam-stock-wait-chart.UyLEMM/verification.json`

- [x] Verify 12 additional Thumb single-step destinations on the
  DevKit. Native stops agree with the Cortex-A9 reference after the
  load relocation, including taken and skipped CBZ, the table branch
  at a halfword-aligned PC, indirect PC writes and load writeback.
  The fixture resumes after detach and reports result 17.
  `debug/thumb-extra-step.Gm12oO/retrieved/thumb-verification.json`

- [x] Follow a live discovery progress journal in the registered
  monitor. Two rules produce five ordered records through 100 percent.
  The monitor reports the same records and the registered owner stays
  connected. The stock server subscriber fan-out is a separate path.
  `debug/thumb-extra-step.Gm12oO/retrieved/monitor-verification.json`

- [x] Match the stock saved heap diagnostic when the readable library
  table has no `sceLibcMallocState` export. All nine text comparisons
  agree across that original dump and a native SDK minidump and full
  dump pair. The stock missing-export case performs zero heap reads.
  `core/native-heap-discovery.Xr689r/verification.json`

- [x] Preserve the order and repetition of D source compiler options.
  The repeated `version=1.0` and `version=1.1` sequence now reports the
  conflict instead of dropping the first flag. Eleven Linux compiler
  cases verify the ordering. The archived stock pragma comparison
  exercises the same reducer identified in IDA.
  `cpu/dtrace-compiler-option-order.70s58B/verification.json`

- [x] Match the stock lowercase `, x` display for a saved narrow
  character-pointer slot. The exact ELF and original dump match all
  11 retained stock cases. The preview and dereference child require
  the complete saved pointer word.
  `core/stock-authored-inline.dSThB1/snc-mixed-link/nested-explicit-hex.oSGyWf/verification.json`

- [x] Publish discovery progress to monitors using the same explicit
  registry. A live monitor skips two older rows and receives the two
  new `find` rows and five `discover` rows in order. Both operations
  reach 100 percent and the registered owner stays connected.
  `cpu/exec-app0-probe.7Mw9w2/retrieved/registry-monitor-verification.json`

- [x] Match the stock Function Chart's IRQ caller projection on three
  retained native captures. The original chart agrees on 36 whole,
  clipped and gap ranges. Exclusive totals are 148, 131 and 115 PA
  ticks in both SDK export formats. The measured Perfetto timeline
  remains byte-identical.
  `cpu/occam-cross-run-irq-caller.g35ynM/verification.json`

- [x] Link USDT probes in uniquely owning weak ARM and Thumb functions.
  The linker preserves both weak symbols. A hardfp title on
  `memoryhunter` emits 32 records per probe, each with the fixture PID
  and argument 41. The two distinct native probe IDs, BEGIN and END,
  and zero drops or errors are verified in the raw capture.
  `cpu/dtrace-weak-usdt-owner.p4KmwV/verification.json`
  `cpu/dtrace-weak-usdt-live.ghAzPu/retrieved/weak-verification.json`

- [x] Pass ordered `-x syslibdir` options through D source compilation.
  The SDK setter and detached Linux controls replace the system library
  directory while keeping the user directory. The output runs on the
  DevKit and returns 7 and 13 from the two expected libraries, with
  zero DTrace errors or drops.
  `cpu/dtrace-syslibdir-source.9MkCMS/verification.json`
  `debug/prx-public-cli.2Iix0C/retrieved/source-dof/verification.json`

- [x] Show requester-side Event Viewer schema failures in the monitor.
  Explicit journal replay retains the archived stock and Linux relay
  `0x2001` result for capture ID 41. The matching record is ordered,
  and capture ID 42 receives none. The stock COM producer remains
  unverified.
  `event/monitor-query-errors.wJoBHh/run.dksmp8dm/verification.json`
  `debug/prx-public-cli.2Iix0C/retrieved/event-monitor/verification.json`

- [x] Use stock frame lines for saved source navigation with `--sdk-text`.
  Two original dumps and matching ELFs verify seven frame lines and five
  changed default source windows against the stock COM reader. Explicit
  line windows and all 14 baseline GDB outputs are preserved.
  `core/saved-sdk-source-window.ltOyaV/verification.json`

- [x] Match the stock Function Chart for six mixed-rate callers. The
  recorded 333/444 MHz capture gives 1,650,178 inclusive and 729 self PA
  ticks in the chart. The SDK hierarchy reports 1,569,368 inclusive
  ticks and the same self total. The difference is accounted for by
  80,810 on-schedule syscall handler ticks. All 42 original chart
  comparisons match and the measured call history is byte-identical.
  `cpu/occam-stock-mixed-wait-chart.sQ7eTx/verification.json`

- [x] Match initial stock Target Manager subscription snapshots. The
  registered monitor emits one native on-state row for the selected
  unit from the checked TSMP reply and one subscriber-local snapshot
  of the actual file-serving root. The owner journal has no fabricated
  root change. The registered session stays unchanged and powers off.
  `network/monitor-initial-power.l8BKHd/verification.json`
  `network/monitor-initial-root.EVro1s/stock-verification.json`
  `network/initial-power-setopt-live.MDyXGD/retrieved/power-verification.json`
  The direct `target-events` path also matches checked TSMP snapshots
  before boot, while on, in standby, and after power off. The three
  observed state and subject pairs are `0x0` and `0x80`, `0x100` and
  `0x0`, and `0x200` and `0x81`. Each subscription emits one completed
  snapshot for the selected unit.
  `network/monitor-power-states.u0Y3VS/retrieved/verification.json`

- [x] Retain exact numeric DTrace display-option callback values. Native
  `setopt("quiet", "0")` reports `native_value: 0` with display state
  `value: 1`. Both normal and callback-aborted captures stop and close
  natively. The normal path retains BEGIN and END and the abort path
  stops consumption before the next record.
  `cpu/dtrace-native-option-callback-value.S4tf9w/verification.json`
  `network/initial-power-setopt-live.MDyXGD/retrieved/setopt-receipt/verification.json`

- [x] Report a recorded ULT Yield and its next Start From Executable.
  The original PA packets, native RZR and SDK SQLite agree on 16
  migrated gaps totaling 217,740 PA ticks, with eight migrations in
  each direction between cores 1 and 2. Two same-core yields also
  match and the wait report retains its prior result.
  `cpu/occam-ult-yield-plot.yubM7p/verification.json`

- [x] Expose the bounded Core View property address display without
  automatic expansion. Stock IDA branches and the exact saved ELF
  and dump verify both radices for 20 address outputs. The detached
  stock COM comparison with this flag remains unrun.
  `core/stock-authored-watch.jOaQP4/sdk-value-expansion.QLTOoI/verification.json`

- [x] Match stock DTrace software-switch drain ordering. The first
  principal sweep prioritizes the native BEGIN CPU. The DevKit reports
  CPU 3, then 42 later running sweeps visit CPUs 0 through 3 in order.
  All 1,360 timer samples are delivered with zero errors or drops.
  The final stopped drain uses the CPU returned by native STOP and
  reads that entire buffer last. Four nonempty native buffers yield
  12 exact comparison records including END. A separate early STOP
  before the first sweep shares BEGIN and END on CPU 3. The host
  reads each of the four native snapshots once, emits BEGIN first,
  drains CPUs 0 through 2, and finishes with the rest of CPU 3. The
  exact 62 records agree with the hardware buffers and SDK ordering.
  The distinct BEGIN and END CPU case passes offline.
  `cpu/dtrace-begin-sweep-order.0c51LE/verification.json`
  `cpu/dtrace-sweep-and-target-name.f9kSDJ/retrieved/dtrace-verification.json`
  `cpu/dtrace-end-sweep-order.ZcwopS/verification.json`
  `cpu/dtrace-final-end-sweep-live.zbU7Zw/retrieved/dtrace-final-verification.json`
  `cpu/dtrace-early-stop-baseline.pOaUsp/retrieved/early-verification.json`
  `cpu/dtrace-early-stop-replay.dmd0G9/multicore-verification.json`
  `cpu/dtrace-early-stop-stock-live.Mb3Sp8/retrieved/early-verification.json`

- [x] Match the first stopped software ring and fill drains. The
  before-and-after DevKit run verifies that both corrected modes emit
  74 records in stock order and read each CPU buffer once. A wrapped
  ring uses all four nonzero native oldest offsets and retains all 256
  records in the rotated buffer order. A full software fill stops with
  `filled` and emits 253 records. All six captures have zero errors
  and drops.
  `cpu/dtrace-software-policies-baseline.AQKpPD/combined-verification.json`

- [x] Match the initial stock target name fallback. A real empty CP
  nickname causes the owned monitor to use the verified hardware ID.
  A matching local SDK name cache takes precedence over that ID. The
  owner and CP nickname are preserved through both subscriptions.
  `cpu/dtrace-sweep-and-target-name.f9kSDJ/retrieved/name-verification.json`

- [x] Recover the verified prefix of an original cancelled native
  core. Explicit `--salvage-incomplete` retains nine complete note
  descriptors and records the 66 skipped headers in its output.
  Strict mode rejects the incomplete notes and rejects a linked
  application ELF passed as a core dump.
  `core/saved-native-core-identity.RJnwyi/verification.json`

- [x] Plot measured inclusive time for four mixed-rate PFT callers.
  Exact recorded anchors and the SDK chart arithmetic verify their
  inclusive intervals and selected self times of 43, 19, 56 and 14
  PA ticks. Whole-call self time remains unavailable wherever an
  untimed child can overlap.
  `cpu/occam-measured-mixed-wait-chart.xRBSjj/verification.json`

- [x] Report the initial connected state for the registered Target
  Manager owner. The monitor reads native NETMP registrations and
  builds the SDK connection-info string for an active owner. The live
  CP-only observer emits no connection row. The two stock COM
  callbacks and the initial disconnect branch retain separate scope.
  `network/monitor-initial-connection.Lrl2pE/verification.json`
  `cpu/dtrace-early-stop-stock-live.Mb3Sp8/retrieved/connection-verification.json`

- [x] Read saved ARM general registers from the selected Core View
  stack frame. Seven older-frame PCs match the archived stock
  evaluation, including the inline frame. Saved SP and R4 match
  independent stock variable expressions and raw thread controls
  retain their original values.
  `core/saved-frame-register-context.STz0HD/verification.json`

- [x] Reproduce stock right-edge finalization for a selected forward
  function hierarchy. A retained Mirror's Edge capture verifies
  two selections starting at the witnessed root entry. The native
  stock stack arithmetic, public JSON and CSV agree on exclusive
  ticks of 7/8/3 and 7/10/5, with one call per node. The report marks
  which calls were finalized at the range boundary. Unsupported
  left cuts and the measured partial range still return an error.
  `cpu/occam-stock-selected-function-range.SmoUvY/verification.json`

- [x] Match a later first entry and exact right-edge flow events in
  the stock forward hierarchy. Three recorded ranges verify an entry
  inside the original caller, a zero-tick child counted at the cutoff,
  and a grandchild returning exactly at the cutoff. Original PTM and
  detached stock code agree with the JSON and CSV. The report records
  the selected range and the first witnessed entry tick.
  `cpu/occam-stock-selected-function-boundaries.Ayk9Pz/verification.json`

- [x] Follow an explicit managed Loading journal from the owned
  Target Manager monitor. On the DevKit the monitor replays 19
  saved rows and follows 27 appended rows, preserving all 46
  original timestamps, peers and operation fields. The partial
  next row is emitted only after completion, an unrelated Loading
  ID is silent, and the actual debug owner stays unchanged.
  `network/monitor-loading-progress.oAfQRy/verification.json`
  `network/loading-monitor-native-owner.b3zOVR/retrieved/loading-verification.json`

- [x] Report saved Core View memory coverage. Independent native
  note and ELF parsing verify four original captures. The full
  snapshot has 165,052,416 recorded PT_LOAD bytes and also carries
  the mini counter of 745,472 bytes. The two native counters are
  exposed separately from declared and recorded ELF memory.
  `core/saved-memory-coverage.8raalY/verification.json`

- [x] Verify stock DTrace aggregation refresh before each software
  principal buffer pass. The ordinary and SDK-style runs each take
  28 principal snapshots. The SDK-style run refreshes all four CPU
  accumulators after each principal snapshot, with 120 native
  aggregate reads versus eight in the periodic run. Both runs render
  nondecreasing `printa()` counts, deliver BEGIN and END, and complete
  native STOP and CLOSE with zero errors or drops.
  `cpu/dtrace-stock-aggregation-refresh.rjKMhH/verification.json`
  `debug/live-dwarf-aggregation-retry.Xfmnx1/retrieved/refresh-verification.json`

- [x] Inspect live DWARF frames with GDB. The exact hardfp VitaSDK
  ELF and native LOADP segment addresses produce five source frames
  for the disposable title. GDB reads the expected stack locals and
  typed structure members, then detaches. The same PID prints result
  150 and exits zero.
  `debug/live-dwarf-aggregation-retry.Xfmnx1/retrieved/gdb-frame-verification.json`

- [x] Format Event Viewer scalar fields as stock. Detached original
  handlers match 54 retained-field comparisons for hexadecimal and
  timestamp values, including the original CP header bytes. The
  public `--sdk-values` export also matches 24 archived UTC fields
  from the live capture in an independent run.
  `event/sdk-value-export.7OWmLs/verification.json`

- [x] Match saved stock heap selector rules for explicit address zero
  and hexadecimal values with a leading `+`. The Linux command and
  original SDK plug-in match stdout, stderr and exit status in 51
  comparisons on three native cores.
  `core/saved-heap-selectors.QgYxLS/verification.json`

- [x] Match same-core stock selected hierarchies across captured
  scheduler gaps. Three native ranges match the original SDK stack
  and scheduler calculations, including a cutoff within an off-core
  interval. The two-slice hierarchy reports 410,550 inclusive PA
  ticks and excludes the recorded 82,485-tick gap.
  `cpu/occam-stock-selected-scheduler-slices.kdgNLE/verification.json`

- [x] Use the exact stock DTRACEP OPEN request. Registered TCP and
  direct USB both accept its 44-byte payload, `0x8002` flags and
  `0xffffffff` pre-handle tag, then use the returned handle for CONF
  and CLOSE. Quiet and bounded host0 file-status workloads complete
  with zero errors or drops and a responsive DBGP connection. The
  original transport timeout remains undiagnosed.
  `cpu/dtrace-open-wire-fidelity.psVT5F/verification.json`
  `cpu/dtrace-open-stock-direct.rZ2Wxs/combined-verification.json`

- [x] Render nested Event Viewer Details with the stock type template.
  The original Viewer formatter and Linux agree on all 39 archived
  DRFP STAT events. The nested stat summary includes captioned
  fields, descending mode flags, file size and modification time.
  The capture bytes are preserved.
  `event/sdk-nested-export.FDh7Fy/verification.json`

- [x] Resolve a saved process address directly to source. The exact
  mapped ELFs on two original dumps match all seven archived SDK COM
  results. At the shared inline entry `0x8100f9ae`, the direct query
  selects declaration line 12 and the separate physical frame query
  still selects its call-site line 30.
  `core/saved-address-to-line.esk3yA/verification.json`

- [x] Match stock selected hierarchies around a recorded blocking
  syscall. Five WaitSema ranges use independently checked PTM trap
  and resumption anchors. Stock and Linux agree before resumption,
  exactly at resumption and after the return. The completed wait
  contributes 145 ticks and the caller has 139,784 inclusive ticks
  with 100 self ticks. The measured history stays byte-identical.
  `cpu/occam-stock-selected-blocking-syscall.PzWhxZ/verification.json`

- [x] Match the explicit DTrace host `-x core` exit behavior. Stock
  x86 code registers one callback for repeated bare requests, emits
  the diagnostic and releases its wrappers before abort. Linux
  retains the trace output and all target cleanup, then exits by
  SIGABRT and writes a real ELF core in the isolated verification.
  `cpu/dtrace-host-core-exit.lV21cX/stock-verification.json`
  `cpu/dtrace-host-core-exit.lV21cX/verification.json`

- [x] Preserve the stock capture setup and compiler fatal statuses.
  The isolated CLI returns shell 254 for a signed −2 setup error and
  status 2 for a detached compiler fatal exit.
  `cpu/dtrace-host-core-exit.lV21cX/linux-exit-errors.log`

- [x] Verify native hardware watchpoint address masks. The DevKit reads back
  control `0x12f` on a private aligned buffer. A store at base plus 16 runs,
  and a store at base plus 8 stops with DBGP reason `0x20001` and the original
  point ID. Clearing the point and detaching lets the fixture exit normally.
  `debug/native-mask-and-dtrace-program-set.PF7zQd/retrieved/mask-verification.json`

- [x] Enable multiple DTrace programs on one native handle. The independent
  DOFs enable two and three probes. The two DOFs from one detached compiler
  handle each enable one and preserve their distinct source names and values.
  Each run sends one OPEN, GO, STOP and CLOSE and reports zero errors or drops.
  `debug/native-mask-and-dtrace-program-set.PF7zQd/retrieved/device-acceptance.json`

- [x] Import and write stock Event Viewer bookmarks. Three retained event
  indices match the original bookmark reader and writer byte for byte.
  `event/sdk-bookmarks-binary.DYdJLC/verification.json`

- [x] Verify selected native PFT timings for a blocking leaf that migrates
  between cores. Fifteen intervals across five captured calls match the
  original SDK exports. The five full calls total 222 PA ticks.
  `cpu/occam-multicontext-survey.ecJVb7/migration-verification.json`

- [ ] Export a genuine CMA save and verify positive restore. The stock
  DevKit CMA executable runs in Windows 11 ARM64. IDA identifies WPD and
  the `054c:04e4` USB gate. On memoryhunter, VitaStream's one active taiHEN
  entry was disabled after saving a byte-identical backup. A cold boot
  confirms the plugin no longer starts. Stock Content Manager reaches PC
  USB Cable selection, then asks for a USB cable. The attached target link
  returns as DECI `054c:04cd` after releasing its driver and cycling power
  on only that hub port. The Windows guest sees no MTP device. Sony's
  System Software Overview p. 46 specifies the separate cable connected
  to the Vita's bottom multi-use port. A genuine CMA export from a working
  stock connection can also supply the restore fixture. The remote DevKit
  and Windows guest finished powered off.
  `network/cma-windows-host.ABYi26/verification.json`
  `network/cma-windows-preflight.ekwT1Q/cma-verification.json`
  `network/cma-save-install-plan.bZPtvS/verification.json`

- [x] Verify the ordered Event Viewer callback journal with a registered
  DevKit owner. The live `NPXS19999` schema matches the EVNT file and
  monitor. A retained query, refusal and notification replay in sequence
  while another capture ID yields no rows. The owner and LOADP state are
  unchanged. The DevKit powers off after the batch.
  `event/ordered-callbacks-live.y8WxjR/retrieved/verification.json`

- [x] Match stock resource references on native GXM mask-update draws.
  A hardfp title uses the public mask-update shader patcher with a tiled
  DF32M depth/stencil store. Native scene 0 records ordinary, clear-mask,
  set-mask and ordinary draws in order with modes 0, 3, 3 and 0. The same
  SGX passes the original PSP2Razor.dll model. Linux and stock agree on
  128 resources, 388 uses and 264 sets. The DevKit finishes powered off.
  `gpu/native-mask-update-witness.qYUAVR/live.avvXXS/stock-verification.json`

- [x] Verify discovery progress and cancellation with a registered DevKit.
  The native relay inventory equals the payload in the single terminal
  callback at 100 percent. A separate cancellation returns the stock
  `0x8004031f` result and exits 130. The original owner and LOADP state
  remain unchanged. The DevKit finishes powered off.
  `network/discovery-progress-identity.faksYp/verification.json`
  `network/discovery-progress-live.GXuxDI/retrieved/verification.json`

- [x] Verify the shared-save mount prompt against the live empty area.
  Stock mode `0x80` mount and unmount each send 32 bytes. Mount reports
  the native `0x12002` refusal and unmount finishes quietly. The registered
  LOADP owner stays connected. Positive verification requires an eligible
  firmware-managed save in `ux0:data/savedata`.
  `network/interactive-fs-mount.bw_ps21h/verification.json`
  `debug/dtrace-action-and-shared-save-mount.vtNvNI/retrieved/mount-verification.json`

- [ ] Verify a native DTrace breakpoint stop. The attached disposable
  process yields nine passive and nine active same-clause PID records.
  Native option readback sets destructive to zero in the active run.
  Both runs have zero errors and drops. No native `0x20007` stop arrives.
  The fixture detaches and exits and the DevKit powers off. A qualifying
  native user-return context with a real `DTRACE_BRKPT` stop is still needed.
  `debug/dtrace-action-and-shared-save-mount.vtNvNI/retry.Ne4hfe/retrieved/breakpoint/verification.json`
  `cpu/dtrace-breakpoint-preconditions.8AzfPS/README.md`
  The live USDT comparison matches two probes and records 64 same-PID
  firings in each of the passive and breakpoint runs. Both processes
  have an active debugger attachment, and the active options readback
  confirms the destructive flag. The active run yields zero errors,
  zero drops and no native stop notification. Both fixtures detach
  with an empty software-point list and exit. CP confirms power off.
  `live-usdt-breakpoint.Ev3NZv/verification.json`
  `live-usdt-breakpoint.Ev3NZv/dtracep-usdt-verification.i64`

- [x] Verify priority and stack overrides through the launch-console CLI.
  The same SELF starts suspended with priority 160 and a 262,144-byte
  stack by default, then priority 123 and a 393,216-byte stack with both
  flags. The LOADP entry equals both the DBGP thread PC and the register
  PC. Finally, the owner removes both fixture PIDs and powers off.
  `network/launcher-main-thread-overrides.kob_f8hs/verification.json`
  `debug/launch-console-thread-controls.KQBQyC/retrieved/verification.json`

- [x] Verify initial Event Viewer host schema on a shared registered owner.
  Each opted-in monitor receives the same `_TMSERVER_` schema after its
  root snapshot and before 82 matching file events. The plain monitor
  receives all 82 file events and the owner journal keeps the schema private
  to the two subscribers. The DevKit powers off.
  `network/event-schema-and-trace-retirement.UDYvbb/retrieved/schema-verification.json`

- [x] Verify opt-in DTrace retirement on the bound native PID. The default
  capture records another 33 timer hits after title exit. The scoped mode
  receives the exact LOADP exit, stops once, samples final STATUS, drains
  the buffers through END 42 and closes. Both modes retain BEGIN 41 and
  report zero errors or drops.
  `network/event-schema-and-trace-retirement.UDYvbb/retry.WAcG8B/retrieved/retirement-verification.json`

- [x] Verify normal AppMgr SELF loading progress with stock flag `0x02`.
  The original stock serializer agrees on all eight normal/create-only
  fixture variants. The DevKit reports native 100-percent progress for
  the 3.1-MiB SELF and natural exit 23 for its exact PID. The registered
  owner remains connected until power-off.
  `network/loadp-normal-appmgr-flag.gAj3zY/verification.json`
  `network/event-schema-and-trace-retirement.UDYvbb/retry.WAcG8B/retrieved/normal-load-verification.json`

- [x] Preserve a drawless final job and load the stock headerless REP.
  The original writer emits three targets and an empty executable range
  for scene 2. The Linux compiler now preserves that job. An independent
  corpus rerun compiles all 30 complete captures and reproduces all 27
  prior successful REP hashes. The stock player renders the original
  headerless image and reads the color allocation. The hardfp project
  player reads the final scene with both the original image and the
  Linux output. All three 2,088,960-byte readbacks match, and the DevKit
  powers off.
  `gpu/replay-compile-corpus.NXnwIV/empty-job-verification.json`

- [x] Exercise more saved replay images with the current C loader.
  Of 94 distinct archived SGX files examined, 68 compile and pass
  structural validation, payload loading, and all 34,034 relocation
  operations at simulated pool addresses. The other files lack required
  capture records or exercise authored rejection controls. This
  comparison verifies host load and relocation.
  `gpu/replay-offline-expanded.XliQHW/loader-verification.json`
  `gpu/replay-empty-scene-live.2fRRxz/retry.xOIQl1/retrieved/replay-verification.json`

- [x] Separate title clock requests from the physical clock estimate.
  The DevKit accepts 222, 444 and 222 MHz requests, runs all six mapped
  probes in each phase, restores 333 MHz and stops the title-triggered
  capture. Independent continuous PTM intervals establish physical rates
  of 333, 444 and 333 MHz for the three phases. The inferred mode assigns
  those rates to all 18 complete probes. A physical 222 MHz phase still
  needs a qualifying capture.
  `cpu/pft-elapsed-phase-audit.7bc7JS/captured-222/verification.json`
  A recheck of ten distinct clock captures found this one explicit
  request witness. Its embedded executable bytes, scheduler ownership
  and all 18 current inferred returns agree with the recorded phases.
  `cpu/pft-physical-222-retained-audit.6qNdHt/verification.json`
  The exact 3.650.011 DevKit ScePower exports confirm the public setter
  stores one process's ARM request, applies the maximum active request,
  and returns the driver result. The public getter reads the caller's
  request. The driver supports selector 6 for 167–222 MHz. The live
  physical ratio remains the acceptance criterion.
  `offline-missing-operation-audit.tgp51j/native-power-request-boundary.json`
  A disposable VitaSDK fixture verifies the standard installed-app
  promotion and captures 34,432 PAMP bytes with 13 readable executable
  mappings. The kit returns `TAI_ERROR_NOT_ALLOWED` (`0x90010009`) before
  starting the clock module. The 222 MHz phase never begins. The native
  trace stops and the fixture exits with code 4. A follow-up readback
  confirms the temporary title and staging paths are absent and the kit
  is powered off.
  `cpu/pft222-driver-fixture.hV6QDM/verification.json`
  `cpu/live-applied-arm-clock.xGIFCW/verification.json`
  A new live run waits 650 ms after each request. The 324 independently
  measured intervals still establish 333, 444 and 333 MHz. The capture
  includes all 13 executable mappings and six timed returns per phase.
  The fixture restores its original clock request before the kit powers off.
  `live-remote-acceptance.NLHa7J/verification.json`

- [x] Verify final STATUS after software fill and stock buffered framing.
  The native fill delivers 253 decoded records in stock order. The owner
  wire log records STOP, STATUS, the final snapshots and CLOSE. The
  precompiled stock buffered program outputs 41, 43 and 42, exits with
  status 9 and ends at the formatter's last callback.
  `network/dtrace-fill-buffered-prompts.ELfAVN/retrieved/fill-full-verification.json`
  `network/dtrace-fill-buffered-prompts.ELfAVN/retrieved/buffered-verification.json`

- [x] Verify exact-PID DTrace retirement across a normal AppMgr LoadExec.
  Native LOADP announces the replacement PID, then retires the original
  PID 110 µs later. The opt-in capture ends at the original retirement,
  drains through END 42 and confirms the replacement is still running.
  The test removes only the disposable replacement before shutting down.
  `cpu/dtrace-stock-exec-lifecycle.FCtbDx/verification.json`
  `network/dtrace-fill-buffered-prompts.ELfAVN/retrieved/exec-verification.json`

- [x] Verify the interactive read-only default and explicit-host find
  reports. The default CPID matches the saved roster. The explicit host
  queries the existing relay at 127.0.0.1:8540 and reports native kernel
  version 3.650. The same registered owner and roster stay in use.
  `network/interactive-discovery-reports.6lu2m5f7/verification.json`
  `network/dtrace-fill-buffered-prompts.ELfAVN/retrieved/prompt-verification.json`

- [x] Apply the SDK's per-process thread filters to User Marker Charts.
  The paired RZR, XML and SQLite comparisons cover 108 filtered plot
  selections and 162 emitted points. Include precedence, clipped bounds
  and the two Level 1 thread totals match the stock chart. Measured
  Perfetto and the separate PMU details match their baselines.
  `cpu/occam-stock-marker-chart-filter.oHZ0RL/verification.json`

- [x] Preserve a captured heap diagnostic before a missing later region.
  Both saved CLI views match 12 detached stock reports, including the
  ordering of a PINUSE error followed by an unreadable-region error.
  Structured JSON leaves incomplete totals unavailable.
  `core/saved-heap-mixed-region.xjCzA4/verification.json`

- [x] Verify first-frame replay and explicit native frame selection.
  The original stock exporter chooses frame 136 from the two-frame SGX.
  The normal project SGX route does the same, and `--frame 399` selects the
  later frame from the equivalent RZR. Both pairs render two scenes and
  match all 2,088,960 color bytes after normal replay and allocation readback.
  `--all-frames` reproduces the previous aggregate replay bytes.
  `gpu/replay-stock-frame-scope.TRajH5/frame-selection-verification.json`
  `gpu/replay-stock-frame-scope.TRajH5/live.DYrfmd/retry.ux10H5/retrieved/verification.json`

- [x] Verify stock ordering for a multicore DTrace hardware capture.
  The bounded PAMP capture provides 254 events from four nonempty CPU
  buffers. The owner sends DTRACEP STOP and PAMP STOP, then queries
  final STATUS before snapshots. The CPU groups follow stock order and the returned
  STOP CPU goes last. A natural buffer-full stop still needs a witness.
  `cpu/dtrace-work-hardware-order.eaQyu2/verification.json`
  `cpu/dtrace-hardware-order-live.N5t22k/retry.blOCSh/retrieved/hardware-verification.json`

- [x] Match the stock DTrace killed-status error. The detached stock
  routine reports systemic unresponsiveness before consumption. The
  local wire cases match its diagnostic, exit status and token CLOSE
  even when the CLOSE response is unavailable.
  `cpu/dtrace-native-killed-status.VNMasn/stock-transition.json`
  `cpu/dtrace-native-killed-status.VNMasn/portable-wire.json`

- [x] Verify optional registered DevKit selectors for existing reports.
  The case-insensitive named plist matches the direct owner report.
  The CPID selects the same owner's kernel thread report, and an unknown
  name is refused before any DBGP request. Stock metadata and parser
  comparisons also cover all eight trailing selector forms.
  `network/interactive-report-selectors.w9plup2l/verification.json`
  `cpu/dtrace-hardware-order-live.N5t22k/selectors.IKD8IT/retrieved/selector-verification.json`

- [x] Verify natural PAMP-full completion for DTrace. A standard 1 MiB
  test allocation fills with ordinary 79 Hz per-core profiling. PAMP
  reports reason 3 before DTRACEP STOP, and the final status and stream
  requests drain 5,913 events across all four CPUs with no gaps or
  incomplete buffers. The test closes both handles and powers off.
  END falls beyond the PAMP cutoff on this path.
  `cpu/dtrace-pamp-natural-full.eSLd01/live.Nf8dx6/retrieved/natural-full/verification.json`

- [x] Preserve the exact previous native quiet value in DTrace events.
  Native BEGIN callbacks preserve previous values −2 and 7 across two
  ordinary captures. Both set native value 0 and report logical value 1.
  BEGIN and END retain their expected values with zero errors or drops.
  `cpu/dtrace-pamp-natural-full.eSLd01/live.Nf8dx6/retrieved/option-verification.json`

- [x] Match the six stock Watch memory suffixes in saved Core View.
  The detached SDK formatter matches 24 Linux outputs across raw code,
  saved data, a clipped saved prefix and an unavailable address.
  `core/saved-watch-memory.qvee6A/verification.json`

- [x] Bound clipped PFT elapsed intervals with native scheduler edges.
  Four retained captures gain 72 ranges, including 43 endpoint bounds
  tightened by independently counted post-resume cycles. Two explicit
  declared-rate conversions recover active time from complete cycle
  counts. The paired XML and SQLite results preserve the separate
  stock projection, and existing exact timestamps and measured
  Perfetto output match their baselines.
  `cpu/pft-clipped-pa-audit.BJeIDx/verification.json`

- [x] Match stock late Event Viewer advice for an observed native
  definition. The original SDK advisor emits the host provider before
  the cached CP provider for two independent requesters. The Linux
  replica passes an original NPXS19999 announcement through the relay
  and owner socket, then emits the exact XML before the retained live
  event to each opted-in subscriber. The ordinary monitor and owner
  journal see no cached advice rows.
  `event/late-native-schema-advice.8jvuufla/stock-verification.json`
  `event/late-native-schema-advice.8jvuufla/native-verification.json`
