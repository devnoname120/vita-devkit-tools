# deci4p-unlock

A taiHEN **kernel** plugin (`deci4p_unlock.skprx`, v2.0 — formerly `rdrfp-unlock`)
that removes the host-facing policy restrictions across the PS Vita DECI4p kernel
services (`SceDeci4pRDrfp`, `SceDeci4pLoadp`, `SceDeci4pDbgp`, `SceDeci4pDtracep`,
and the system DECI4p modules `SceDeci4pSDbgp`, `SceDeci4pSDrfp`,
`SceDeci4pSCTtyp`, `SceDeci4pSDeci2p`) using the plugin's existing kernel
privilege, while preserving native filesystem, directory, and rename semantics.

Every target module is recognised by its **module NID** (build fingerprint)
before anything is hooked, so only firmware builds verified offline
(3.500–4.00 across 24 decrypted DevKit/internal/INAI images) are ever
patched; an unrecognised module is left untouched.

## What v2.0 unlocks

### 1. `SceDeci4pRDrfp` (Target Filesystem / RDRFP)
- **Full filesystem access everywhere (`ur0:`, `os0:`, `vs0:`, …):**
  Module-scoped import hooks on `sceKernelSetThreadAccessLevel` (`0x02EEDF17`)
  and `ksceKernelSetProcessIdToTLS` (`0x0486F239`) raise RDRFP's inlined
  `beginIo()` values (`0x20`/`0x40` → `0x80`, `GAME` → `SYSTEM`) while leaving
  `endIo()` restores and all other modules untouched. `rdrfpCheckDeviceName`
  is hooked to accept any volume prefix. The native savedata/rename classifier
  is left intact so ordinary renames and protected `sce_sys` rules keep working.
- **IO mode reflection & level-`0x80` FAT attribute normalization:**
  - `ksceIoGetstat`, `ksceIoGetstatByFd`, and `ksceIoDread` reflect kernel-only
    permission bits (`IO_STM_RS`/`IO_STM_WS`) into user bits (`SCE_STM_RU`/`SCE_STM_WU`)
    so system-only files on `ur0:`/`os0:`/`vs0:` report accurate wire permissions.
  - At thread access level `0x80`, `acmgr_fatfs_attr.c` switches from
    `fatfsUserModes` (`0x180`/`0x100`) to `fatfsKernelModes` (which require
    `IO_STM_RS = 0x004`). Module-scoped hooks on `ksceIoOpen` (`O_CREAT`),
    `ksceIoMkdir`, `ksceIoChstat`, and `ksceIoChstatByFd` normalize RDRFP's
    user-only modes to the matching kernel FAT attribute class (`0x0186` /
    `0x10106`, or preserving `0x0006`/`0x0004` on existing system-only files)
    so creates, mkdirs, and chmods succeed cleanly at level `0x80`.
- **Complete directory enumeration:**
  `rdrfpFdIsRootDir` and `rdrfpFdIsSceSysDir` are forced to `0` so `rdrfpDread()`
  no longer hides root system directories or whitelists `sce_sys`.
- **Expanded volume discovery (16 volumes) + packet bounds guard:**
  `GET_DEVICE_LIST` reports the native `ux0:`, `Memory Card:`, and `Vita Card:`
  plus `ur0:`, `gro0:`, `uma0:`, `imc0:`, `xmc0:`, `ud0:`, `pd0:`, `vd0:`,
  `sa0:`, `sd0:`, `vs0:`, `os0:`, and `tm0:` whenever each answers `devctl 0x3001`,
  with a strict `RDRFP_PACKET_MAX` (`0x10000`) bounds check per record.
- **Hot-plug `RDRFP_TYPE_DEVICE_NOTIFY` (`0x40`):**
  The watcher thread polls removable extra volumes (`gro0:`, `uma0:`, `xmc0:`)
  and sends non-blocking (`wait=0`) `RDRFP_TYPE_DEVICE_NOTIFY` packets on
  mount/unmount transitions when RDRFP is enabled.
- **Virtual `game titles` tree (`ur0:app` + `gro0:app`):**
  Hooks on `rdrfpUpdateVDTreeOfApp`, `rdrfpMountAppData`, `rdrfpUmountAppData`,
  `sceAppMgrRdrfpMount` (`0x1574E1A4`), and `sceAppMgrRdrfpUmount` (`0xE8DB7942`)
  populate `ur0:app` under `Memory Card:/game titles` and `gro0:app` under
  `Vita Card:/game titles` and allow mounting/unmounting their `app0` trees.

### 2. `SceDeci4pLoadp` (Target Manager Process Launch / Kill)
- Forces `SceSblACMgrForDriver_4CBD6156` (is debuggable),
  `SceSblACMgrForDriver_AD717E7A` (test-control syscall gate),
  `SceQafMgrForDriver_382C71E8` (QAF internal), and
  `SceQafMgrForDriver_082A4FC2` (QAF dev mode) to `1`.
- Hooks `SceSysclibForDriver` `strncmp` (`0x12CEE649`) to bypass the
  `"NPXS19999"` protected-title launch/kill check without disturbing other
  string comparisons.

### 3. `SceDeci4pDbgp` (Debugger & Core-Dump)
- Forces `SceSblACMgrForDriver_4CBD6156` (attach/core-dump debuggable gate)
  and `SceSblACMgrForDriver_AD717E7A` (test-control syscall gate) to `1`.

### 4. `SceDeci4pDtracep` (Kernel DTrace)
- Forces `SceQafMgrForDriver_382C71E8` to `1` so `DTRACE_CRA_KERNEL` is never
  stripped (`stack()`, kernel memory reads, kernel breakpoints).
- Decodes the `MOVW/MOVT r4` sequence in `dtracep`'s QAF cache helper,
  verifies the pointer lies inside segment 1, and resets the cached static to
  `0` on both install (so late loads take effect immediately without a reboot)
  and `module_stop` (so unloading restores native QAF behavior).

### 5. System DECI4p Modules (`SceDeci4pSDbgp`, `SceDeci4pSDrfp`, `SceDeci4pSCTtyp`, `SceDeci4pSDeci2p`)
- Whenever resident and matched by `module_nid`, hooks
  `SceQafMgrForDriver_382C71E8` → `1`.

### 6. Lifecycle, Late-Load Watcher & Diagnostics
- **Continuous adaptive watcher:** polls at 0.5 s while core DECI4p modules
  are still loading at boot (up to 120 s), then settles to 2.0 s continuously
  to catch late-loaded modules (e.g. `SceDeci4pDtracep`, system DECI4p) and
  removable-volume hot-plug events.
- **Safe `module_stop`:** every hook is tracked in a `struct hook_slot`; if any
  `taiHookReleaseForKernel` fails, the slot is preserved and `module_stop`
  returns `SCE_KERNEL_STOP_FAIL` so a subsequent retry can release it cleanly.
- **Diagnostics:** logs state transitions via `ksceKernelPrintf` and writes a
  plain-text status receipt to `ur0:tai/deci4p_unlock.status`.

## What this plugin intentionally does not change

- **Crash-dump admission / plaintext / detail policy:** DevKit Debug Settings
  already configures `force_dump_on_devmode` and `dump_level`, and plaintext
  coredumps (`oalIsPlaintextDumpAllowed`) are handled by `coredumps_unlocker`.
- **Wire-format limits:** `Deci4pFsStat` has no uid/gid and RDRFP has no
  link/xattr/lock/sync opcodes.
- **Hardware / crypto boundaries:** hardware breakpoint slots and encrypted
  process memory decryption remain governed by hardware / secure world.

## Firmware & retail Vita coverage

The **3.500–4.00** range describes offline checks of 24 decrypted firmware
images. For retail hardware, see the [separate support matrix](../RETAIL.md#status).
The retail port supports firmware 3.65 and was tested on a PCH-2000.
The module counts below describe the offline checks.
- **RDRFP (3 layouts, 18 NIDs):** Layout 0 (3.510–4.00 active, 16 NIDs),
  Layout 1 (3.500.011, `0x535A1D0E`), Layout 2 (4.00 INAI `os0_inactive`
  debug build, `0x5C1AB2D0`).
- **LOADP / DBGP / DTRACEP / SDRFP / SCTTYP / SDECI2P:** 18 NIDs each;
  **SDBGP:** 20 NIDs.

On a **retail Vita**, pair `deci4p_unlock.skprx` with [`../retail-cp/`](../retail-cp/)
(which ports `deci4p_rdrfp.elf` to `rdrfp-retail.skprx` using PhyCont memory).
Because `deci4p-unlock` keys on each module's own `module_nid` fingerprint, it
automatically recognises the ported DevKit modules on retail, and `retail-cp`
auto-loads `ur0:tai/deci4p_unlock.skprx` (or legacy `ur0:tai/rdrfp_unlock.skprx`)
after its services start when present — no extra `*KERNEL` line needed on retail.

## Verifying (offline)

```bash
# 1. Pure logic host tests (ASan + UBSan)
cc -I src -Wall -Wextra -Werror -fsanitize=address,undefined \
  tests/test_logic.c -o /tmp/deci4p_unlock_test_logic && /tmp/deci4p_unlock_test_logic

# 2. Full loader, hook, layout, and lifecycle host tests (ASan + UBSan)
cc -I tests/mock_include -I src -Wall -Wextra -Werror -fsanitize=address,undefined \
  tests/test_loader.c -o /tmp/deci4p_unlock_test_loader && /tmp/deci4p_unlock_test_loader

# 3. Optional: firmware offset, signature, import, DTRACEP cache, and C allowlist check
python3 tools/check_firmware_compat.py --root /path/to/decrypted/firmwares
```

## Building

```bash
docker run --rm -v "$(pwd)":/project -w /project vitasdk/vitasdk:latest sh -c '
  cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=$VITASDK/share/vita.toolchain.cmake
  cmake --build build
'
```

Produces `build/deci4p_unlock.skprx`.

## Installing

On a **DevKit** (works even with HENkaku Unsafe Homebrew disabled):

```bash
vita-devkit plugin install deci4p-unlock/build/deci4p_unlock.skprx --reboot
```

Or add `deci4p_unlock.skprx` manually under `*KERNEL` in `ur0:tai/config.txt`
and reboot:

```
*KERNEL
ur0:tai/deci4p_unlock.skprx
```

On a **retail Vita** running `retail-cp`:

```bash
vita-retail put deci4p-unlock/build/deci4p_unlock.skprx ur0:tai/deci4p_unlock.skprx
vita-retail reset
```

`retail-cp` loads `ur0:tai/deci4p_unlock.skprx` automatically after starting the
ported DECI4p services. Check `ur0:tai/deci4p_unlock.status` after boot to
inspect each module's state.
