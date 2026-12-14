"""Unified CLI dispatchers (vita-devkit, vita-retail, vita-analyze) and environment doctor."""

from __future__ import annotations

import importlib
import os
from pathlib import Path
import platform
import runpy
import shutil
import sys

TOOL_DIRS = ("devkit", "profile", "razor")
SUBMODULE_DIRS = ("third_party/psp2_core_parse", "third_party/psp2_gpucrash_parse")

# Categorized verb tables for each top-level CLI.
DEVKIT_GROUPS: tuple[tuple[str, tuple[tuple[str, str, str], ...]], ...] = (
    ("Power & Console", (
        ("power", "devkit/devkit_console.py", "Power on/off/cycle/force-off or check DevKit state"),
        ("console", "devkit/devkit_console.py", "Follow CP and VitaOS console/TTY channels"),
        ("console-in", "devkit/console_input.py", "Send stdin text to TTYP0 console"),
        ("console-out", "devkit/console_output.py", "Display/export live or recorded console JSONL"),
    )),
    ("Target Manager & Host", (
        ("host", "devkit/deci4p_host.py", "Target Manager DECI4p stand-in (USB, CP-USB, or TCP)"),
        ("ctrl", "devkit/tm_reports.py", "Stock psp2ctrl CLI and interactive prompt"),
        ("tm", "devkit/tm_network.py", "Discover network DevKits, manage registry & HostExec"),
        ("relay", "devkit/tm_relay.py", "Relay USB DevKits over Target Manager TCP"),
        ("run", "devkit/launch_console.py", "Launch a title and stream its console (psp2run)"),
        ("title", "devkit/title_lifecycle.py", "Managed title/process/core/LiveArea lifecycle"),
        ("promote", "devkit/vpk_promote.py", "Extract and promote a .vpk or app folder onto a Vita (alias: vpk-install)"),
        ("stage", "devkit/vpk_promoter/stage.py", "Stage a VPK with clean-room head.bin for host0: promotion"),
        ("plugin", "devkit/tai_install.py", "Install/remove/show ur0:tai/ plugins without Unsafe Homebrew"),
        ("pkg", "devkit/package_targets.py", "Plan/run package installs across saved targets"),
        ("files", "devkit/app_data.py", "Manage DevKit files and title data over RDRFP"),
        ("pfs", "devkit/pfs_mount.py", "Mount DevKit filesystem (Linux FUSE / macOS NFSv3)"),
    )),
    ("Live Debugging & Crashes", (
        ("gdb", "devkit/gdb_bridge.py", "Expose live DevKit process(es) to GNU GDB"),
        ("ps", "devkit/process_snapshot.py", "Snapshot live processes, threads, modules & sync objects"),
        ("heap", "devkit/heapdump.py", "Inspect live or saved SceLibc heaps"),
        ("collect-crash", "devkit/collect_crash.py", "Watch a process and collect live DBGP crash dumps"),
        ("crash-server", "devkit/crash_server.py", "Run local crash dump & ELF symbol service"),
    )),
    ("Input, Capture & Telemetry", (
        ("input", "devkit/psp2_input.py", "Send pad/stick/touch/launch/pdump commands to host"),
        ("pad-capture", "devkit/controller_capture.py", "Record, replay, or inspect CTRL captures"),
        ("screenshot", "devkit/vcp_capture.py", "Capture VitaOS framebuffer PNG via VCP"),
        ("battery", "devkit/battery_monitor.py", "Read, record, or control Battery Monitor"),
        ("events", "devkit/event_capture.py", "Record or inspect PSP2 Event Viewer captures"),
        ("sulpha", "devkit/sulpha.py", "Record/inspect Sulpha NGS audio telemetry"),
    )),
    ("Live Profiling & GPU", (
        ("prof", "profile/vita_prof.py", "Sample one process via DTrace (flat & register stacks)"),
        ("psp2prof", "profile/psp2prof.py", "Trigger whole-system CoreSight psp2prof captures"),
        ("dtrace", "profile/dtrace_script.py", "Run compiled DTrace programs over DTRACEP"),
        ("pamp", "razor/pamp.py", "Capture CPU PA/PTM streams via DevKit PAMP"),
        ("razor-target", "razor/target.py", "Control Razor modules in a debuggable GXM app"),
        ("razor-replay", "razor/replay.py", "Drive native Razor GPU replay on a DevKit"),
    )),
    ("Firmware & Recovery", (
        ("update", "devkit/system_update.py", "Inspect an SDK PUP or run DevKit firmware update"),
        ("cp-firmware", "devkit/cp_firmware.py", "Inspect or apply a DevKit CP recovery package"),
    )),
)

RETAIL_DIRECT_VERBS = frozenset({"get", "put", "list", "ls", "reset", "word", "uninstall", "stop"})

RETAIL_GROUPS: tuple[tuple[str, tuple[tuple[str, str, str], ...]], ...] = (
    ("Retail-CP USB Operations (native Linux/macOS/Windows)", (
        ("get", "devkit/retail_vita.py", "Copy a file off the Vita (ur0:/ux0:) into HOST0"),
        ("put", "devkit/retail_vita.py", "Atomically copy a local file onto the Vita"),
        ("list", "devkit/retail_vita.py", "List entries of a directory on the Vita (alias: ls)"),
        ("reset", "devkit/retail_vita.py", "Syscon cold reset and wait for cp.txt completion"),
        ("word", "devkit/retail_vita.py", "Send a retail-cp power word (memory, threads, reboot...)"),
        ("uninstall", "devkit/retail_vita.py", "Remove retail-cp from taiHEN/Syscon and restart"),
        ("stop", "devkit/retail_vita.py", "Stop the managed background deci4p_host.py process"),
    )),
    ("Retail-Compatible Live Tools", (
        ("power", "devkit/devkit_console.py", "Check state or send reset/reboot/off (--retail)"),
        ("console", "devkit/devkit_console.py", "Follow retail Vita TTY channels (--retail)"),
        ("host", "devkit/deci4p_host.py", "Run DECI4p stand-in over USB (--usb)"),
        ("input", "devkit/psp2_input.py", "Send pad/touch/launch/kill/pdump/power commands"),
        ("screenshot", "devkit/vcp_capture.py", "Capture VitaOS framebuffer PNG via VCP (alias: vcp)"),
        ("promote", "devkit/vpk_promote.py", "Extract and promote a .vpk or app folder onto a retail Vita (--retail)"),
        ("stage", "devkit/vpk_promoter/stage.py", "Stage a VPK with clean-room head.bin for host0: promotion"),
        ("prof", "profile/vita_prof.py", "Sample one process via DTrace"),
        ("psp2prof", "profile/psp2prof.py", "Trigger whole-system CoreSight psp2prof captures"),
        ("dtrace", "profile/dtrace_script.py", "Run compiled DTrace programs over DTRACEP"),
        ("gdb", "devkit/gdb_bridge.py", "Expose a live process to GNU GDB"),
        ("ps", "devkit/process_snapshot.py", "Snapshot live processes, threads, modules & sync objects"),
    )),
)

ANALYZE_GROUPS: tuple[tuple[str, tuple[tuple[str, str, str], ...]], ...] = (
    ("Unified Open-Source Visualizers", (
        ("pftrace", "razor/pftrace_export.py", "Unified Perfetto .pftrace (CPU .rzr + GPU .rzlv + p2pf + battery + events)"),
        ("flamegraph", "profile/flamegraph_export.py", "Speedscope & Firefox Profiler flame graphs (.rzr / .p2pf / .samples)"),
    )),
    ("Core Dumps & Memory", (
        ("core", "module:psp2_core_parse.cli:main", "Parse .psp2dmp/.spsp2dmp/.psp2kerndmp/.caf core dumps (psp2-core-parse)"),
        ("gpucrash", "module:psp2_gpucrash_parse.cli:main", "Parse GPUCRASH cores & DevKit gpu_core_dump_*.bin sidecars (psp2-gpucrash-parse)"),
        ("coreview", "devkit/psp2coreview.py", "Run PSP2CoreView commands against saved core dumps"),
        ("fibers", "devkit/core_fibers.py", "Extract fiber contexts and unwind info from a core"),
        ("heap", "devkit/heapdump.py", "Analyze saved SceLibc heap dumps"),
    )),
    ("CPU Profiling & Traces", (
        ("occam", "razor/occam.py", "Export RZR to Schema-8/5 SQLite & XML, function reports"),
        ("perf-data", "profile/perf_data.py", "Convert .p2pf / DTrace samples to Linux perf.data"),
        ("waits", "profile/waits.py", "Analyze blocked-thread waits from .p2pf captures"),
        ("pmu", "profile/pmu_attr.py", "Attribute PMU counter hits per function (.p2pf)"),
        ("unwind", "profile/unwind_snapshots.py", "Unwind DTrace register snapshots with DWARF CFI"),
        ("pft", "razor/pft.py", "Decode CoreSight PTM call/return streams via OpenCSD"),
        ("pft-maps", "razor/pft_maps.py", "Bind PFT executable maps to PA marker/module intervals"),
        ("cpu-trace", "razor/cpu_trace.py", "Decode Sony CPU PA records and split PTM streams"),
        ("cpu-buffers", "razor/cpu_title_buffers.py", "Decode sceRazorCpu title buffer packets"),
        ("pc-samples", "razor/pc_samples.py", "Decode mode-6 PAMP Function Sampling hit maps"),
        ("rzr-write", "razor/rzr_write.py", "Write a native Occam CPU .rzr document"),
        ("module-lifetimes", "razor/module_lifetimes.py", "Inspect module lifetimes from a LOADP event log"),
        ("dtrace-clock", "profile/dtrace_clock.py", "Estimate elapsed time from paired DTrace clocks"),
        ("dtrace-link", "profile/dtrace_link.py", "Build DTrace provider registration & patched ARM ELF"),
        ("a9-pipeline", "devkit/a9_pipeline.py", "Static Cortex-A9 VFP/NEON pipeline issue timing"),
    )),
    ("GPU Captures, Shaders & Geometry", (
        ("rzlv", "razor/rzlv.py", "Decode PMON/RZLV GPU captures to Perfetto/CSV/JSON"),
        ("rzr", "razor/rzr.py", "Inspect rzrA documents and extract GPU/CPU/PNG payloads"),
        ("gpu-rzr", "razor/gpu_rzr.py", "Save/edit native Razor GPU .rzr replay documents"),
        ("sgx", "razor/sgx_capture.py", "Inspect Sony Razor v2 .sgx GPU snapshots"),
        ("shader-perf", "razor/shader_perf.py", "Analyze shaders in saved GXP, SGX, or GPU RZR files"),
        ("shader-debug", "razor/shader_debug.py", "Read PSP2 Cg shader debug databases"),
        ("geometry", "razor/geometry.py", "Inspect and export captured draw geometry (OBJ, CSV, glTF 2.0 .glb)"),
        ("hud-report", "razor/hud_report.py", "Read native SceRazorHud performance reports"),
        ("rep", "razor/rep.py", "Prepare and inspect native Razor GPU replay images"),
    )),
    ("Audio, Events & Telemetry Files", (
        ("sulpha", "devkit/sulpha.py", "Inspect .sul/.sulpha files, NGS routing & WAV export"),
        ("events", "devkit/event_capture.py", "Inspect and convert .psp2event Event Viewer files"),
        ("battery", "devkit/battery_monitor.py", "Inspect .psp2battery / XML logs & export PlotJuggler CSV"),
        ("pad-capture", "devkit/controller_capture.py", "Inspect .psp2ctrlp controller captures"),
        ("console-log", "devkit/console_output.py", "Format/export recorded console JSONL logs"),
    )),
)

# Backwards-compatible flat alias table used by `vita-devkit <alias>` and `resolve_tool()`.
ALIASES: dict[str, str] = {
    # All DevKit group verbs
    **{verb: rel for _, items in DEVKIT_GROUPS for verb, rel, _ in items},
    # Extra historical & short aliases
    "deci4p": "devkit/deci4p_host.py",
    "psp2ctrl": "devkit/tm_reports.py",
    "reports": "devkit/tm_reports.py",
    "psp2run": "devkit/launch_console.py",
    "network": "devkit/tm_network.py",
    "app-data": "devkit/app_data.py",
    "snapshot": "devkit/process_snapshot.py",
    "vcp": "devkit/vcp_capture.py",
    "vpk-install": "devkit/vpk_promote.py",
    "vpk-promote": "devkit/vpk_promote.py",
    "tai-install": "devkit/tai_install.py",
    "install-plugin": "devkit/tai_install.py",
    "system-update": "devkit/system_update.py",
    "retail": "devkit/retail_vita.py",
    # Offline aliases kept working under vita-devkit too for backwards compatibility
    "coreview": "devkit/psp2coreview.py",
    "razor": "razor/rzlv.py",
    "rzlv": "razor/rzlv.py",
    "occam": "razor/occam.py",
    "pft": "razor/pft.py",
    "shader-perf": "razor/shader_perf.py",
}

RETAIL_ALIASES: dict[str, str] = {
    **{verb: rel for _, items in RETAIL_GROUPS for verb, rel, _ in items},
    "ls": "devkit/retail_vita.py",
    "deci4p": "devkit/deci4p_host.py",
    "vcp": "devkit/vcp_capture.py",
    "vpk-install": "devkit/vpk_promote.py",
    "vpk-promote": "devkit/vpk_promote.py",
    "snapshot": "devkit/process_snapshot.py",
}

ANALYZE_ALIASES: dict[str, str] = {
    **{verb: rel for _, items in ANALYZE_GROUPS for verb, rel, _ in items},
    "perfetto": "razor/pftrace_export.py",
    "speedscope": "profile/flamegraph_export.py",
    "firefox-profiler": "profile/flamegraph_export.py",
    "core-parse": "module:psp2_core_parse.cli:main",
    "psp2-core-parse": "module:psp2_core_parse.cli:main",
    "gpu-crash": "module:psp2_gpucrash_parse.cli:main",
    "gpucrash-parse": "module:psp2_gpucrash_parse.cli:main",
    "psp2-gpucrash-parse": "module:psp2_gpucrash_parse.cli:main",
    "razor": "razor/rzlv.py",
    "sgx-capture": "razor/sgx_capture.py",
}


def runtime_root() -> Path:
    """Return the repository root when run in-tree/editable, or bundled _runtime in a wheel."""
    pkg_dir = Path(__file__).resolve().parent
    repo_root = pkg_dir.parent
    if (repo_root / "devkit" / "devkit_console.py").is_file():
        return repo_root
    bundled = pkg_dir / "_runtime"
    if (bundled / "devkit" / "devkit_console.py").is_file():
        return bundled
    raise FileNotFoundError(
        f"Could not locate vita-devkit-tools runtime scripts next to {pkg_dir}"
    )


def discover_tools(root: Path | None = None) -> dict[str, Path]:
    """Return mapping of canonical relative script paths (POSIX style) to Path objects."""
    base = runtime_root() if root is None else root
    found: dict[str, Path] = {}
    for folder in TOOL_DIRS:
        directory = base / folder
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.py")):
            text = path.read_text(encoding="utf-8", errors="replace")
            if "__main__" in text:
                found[f"{folder}/{path.name}"] = path
    stage = base / "devkit" / "vpk_promoter" / "stage.py"
    if stage.is_file():
        found["devkit/vpk_promoter/stage.py"] = stage
    return found


def resolve_tool(
    name: str,
    root: Path | None = None,
    *,
    aliases: dict[str, str] | None = None,
    prog: str = "vita-devkit",
) -> Path:
    """Resolve an alias, tool stem (with _ or -), or relative script path."""
    base = runtime_root() if root is None else root
    alias_map = ALIASES if aliases is None else aliases
    normalized = name.replace("\\", "/").strip()
    if normalized in alias_map:
        target = base / alias_map[normalized]
        if target.is_file():
            return target
    direct = base / normalized
    if direct.is_file() and direct.suffix == ".py":
        return direct
    tools = discover_tools(base)
    if normalized in tools:
        return tools[normalized]
    stem = normalized.removesuffix(".py").replace("-", "_")
    matches = [path for rel, path in tools.items() if path.stem == stem]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        choices = ", ".join(str(m.relative_to(base).as_posix()) for m in matches)
        raise SystemExit(f"{prog}: ambiguous tool {name!r}; specify one of: {choices}")
    raise SystemExit(
        f"{prog}: unknown command {name!r}. Run '{prog} --help' to see available commands."
    )


def _configure_stdio() -> None:
    if sys.stdin is not None and hasattr(sys.stdin, "reconfigure"):
        try:
            sys.stdin.reconfigure(encoding="utf-8")
        except (OSError, ValueError):
            pass
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", newline="")
            except (OSError, ValueError):
                pass


def ensure_submodule_paths(base: Path | None = None) -> None:
    """Make git-submoduled Python packages importable in in-tree checkouts."""
    root = runtime_root() if base is None else base
    for rel in SUBMODULE_DIRS:
        candidate = root / rel
        if candidate.is_dir():
            text = str(candidate)
            if text not in sys.path:
                sys.path.insert(0, text)


def _silence_broken_pipe() -> None:
    """Redirect stdout to os.devnull so Python shutdown does not emit a BrokenPipeError noise line."""
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        os.close(devnull)
    except OSError:
        pass


def _flush_stdout_ignoring_broken_pipe() -> bool:
    """Flush buffered stdout; silence BrokenPipeError and return True when the pipe is closed."""
    try:
        if not getattr(sys.stdout, "closed", False):
            sys.stdout.flush()
    except BrokenPipeError:
        _silence_broken_pipe()
        return True
    except ValueError:
        return False
    return False


def _run_guarded(action) -> None:
    """Run a CLI entrypoint while turning BrokenPipeError (mid-write or on buffered flush) into exit 0."""
    try:
        action()
        _flush_stdout_ignoring_broken_pipe()
    except BrokenPipeError:
        _silence_broken_pipe()
    except SystemExit as exc:
        if _flush_stdout_ignoring_broken_pipe() and exc.code in (None, 0):
            return
        raise


def run_module(spec: str, argv: list[str] | None = None) -> None:
    """Execute a packaged or submoduled Python CLI entrypoint (`pkg.mod:func`)."""
    _configure_stdio()
    ensure_submodule_paths()
    mod_name, _, func_name = spec.partition(":")
    func_name = func_name or "main"
    args = sys.argv[1:] if argv is None else list(argv)
    try:
        module = importlib.import_module(mod_name)
    except ModuleNotFoundError as exc:
        raise SystemExit(
            f"vita-devkit: missing module {mod_name!r} ({exc}). "
            "If running from a git clone, run: git submodule update --init --recursive"
        ) from None
    entry = getattr(module, func_name)
    try:
        code = entry(args)
        _flush_stdout_ignoring_broken_pipe()
    except BrokenPipeError:
        _silence_broken_pipe()
        return
    except SystemExit as exc:
        code = exc.code
        if _flush_stdout_ignoring_broken_pipe() and code in (None, 0):
            return
        if isinstance(code, int):
            raise SystemExit(code & 0xFF if code < 0 else code) from None
        raise
    if isinstance(code, int) and code != 0:
        raise SystemExit(code & 0xFF if code < 0 else code)


def run_script(relative_path: str, argv: list[str] | None = None) -> None:
    """Execute one bundled or in-tree tool script (or `module:pkg.mod:func`) as __main__."""
    if relative_path.startswith("module:"):
        run_module(relative_path.removeprefix("module:"), argv)
        return
    _configure_stdio()
    base = runtime_root()
    ensure_submodule_paths(base)
    script = base / relative_path
    if not script.is_file():
        raise SystemExit(f"vita-devkit: missing tool script {relative_path}")
    args = sys.argv[1:] if argv is None else list(argv)
    search_dirs = [str(script.parent), str(base / "devkit")]
    for directory in reversed(search_dirs):
        if directory not in sys.path:
            sys.path.insert(0, directory)
    sys.argv = [str(script), *args]
    try:
        runpy.run_path(str(script), run_name="__main__")
        _flush_stdout_ignoring_broken_pipe()
    except BrokenPipeError:
        _silence_broken_pipe()
        return
    except SystemExit as exc:
        code = exc.code
        if _flush_stdout_ignoring_broken_pipe() and code in (None, 0):
            return
        if isinstance(code, int):
            raise SystemExit(code & 0xFF if code < 0 else code) from None
        raise


def _first_doc_line(path: Path) -> str:
    try:
        import ast

        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        doc = ast.get_docstring(tree)
        if doc:
            return doc.splitlines()[0].strip()
    except (OSError, SyntaxError):
        pass
    return ""


def _print_groups(groups: tuple[tuple[str, tuple[tuple[str, str, str], ...]], ...]) -> None:
    for heading, items in groups:
        print(f"\n{heading}:")
        for verb, _rel, summary in items:
            print(f"  {verb:18s} {summary}")


def cmd_list() -> int:
    base = runtime_root()
    tools = discover_tools(base)
    print(f"vita-devkit-tools runtime: {base}")
    print("\nTop-level CLIs:")
    print("  vita-devkit        Live DevKit operations (power, Target Manager, debug, capture)")
    print("  vita-retail        Live retail Vita operations with retail-cp over USB")
    print("  vita-analyze       Offline analysis of captures, core dumps, profiles & shaders")
    _print_groups(DEVKIT_GROUPS)
    for folder in TOOL_DIRS:
        group = [(rel, path) for rel, path in tools.items() if rel.startswith(f"{folder}/")]
        if not group:
            continue
        print(f"\n{folder}/ ({len(group)} scripts):")
        for rel, path in group:
            summary = _first_doc_line(path)
            print(f"  {path.stem:24s} {summary}")
    return 0


def cmd_doctor(check_usb: bool = False) -> int:
    base = runtime_root()
    ensure_submodule_paths(base)
    if str(base / "devkit") not in sys.path:
        sys.path.insert(0, str(base / "devkit"))
    print(f"Platform : {platform.system()} {platform.release()} ({platform.machine()})")
    print(f"Python   : {platform.python_version()} ({sys.executable})")
    print(f"uv       : {shutil.which('uv') or 'not on PATH'}")
    print(f"Runtime  : {base}")

    checks = [
        ("pyusb", "usb.core", True),
        ("capstone", "capstone", True),
        ("pyelftools", "elftools", True),
        ("pycryptodome", "Crypto", True),
        ("cryptography", "cryptography", True),
        ("psp2_core_parse", "psp2_core_parse", True),
        ("psp2_gpucrash_parse", "psp2_gpucrash_parse", True),
        ("Pillow", "PIL", False),
        ("PyYAML", "yaml", False),
        ("libusb-package", "libusb_package", sys.platform in ("win32", "darwin")),
        ("tzdata", "tzdata", sys.platform == "win32"),
        ("mfusepy (Linux FUSE)", "mfusepy", False),
    ]
    missing_required = 0
    print("\nPython packages:")
    for label, mod_name, required in checks:
        try:
            importlib.import_module(mod_name)
            status = "OK"
        except Exception as exc:  # noqa: BLE001
            status = f"MISSING ({exc.__class__.__name__})"
            if required:
                missing_required += 1
        tag = "required" if required else "optional"
        print(f"  {label:22s} [{tag:8s}] {status}")

    print("\nUSB / libusb backend:")
    backend = None
    backend_source = "none"
    try:
        import usb.backend.libusb1
        from host_compat import usb_fallback_backend

        backend = usb.backend.libusb1.get_backend()
        if backend is not None:
            backend_source = "system libusb-1.0"
        else:
            backend = usb_fallback_backend()
            if backend is not None:
                backend_source = "libusb-package / Homebrew fallback"
    except Exception as exc:  # noqa: BLE001
        backend_source = f"unavailable ({exc})"
    print(f"  libusb1 backend        : {'OK (' + backend_source + ')' if backend is not None else 'MISSING (' + backend_source + ')'}")
    if backend is None:
        missing_required += 1

    if check_usb and backend is not None:
        from host_compat import LINUX_UDEV_RULES, usb_find

        print("\nVisible Sony Vita USB devices (read-only scan):")
        known = (
            (0x0432, "DevKit CP mini-USB"),
            (0x04CD, "Vita debug USB (UDC)"),
            (0x04E4, "Vita multi-use / CMA USB"),
        )
        is_linux = sys.platform.startswith("linux")
        any_found = False
        needs_udev = False
        for pid, desc in known:
            try:
                devices = list(usb_find(find_all=True, idVendor=0x054C, idProduct=pid) or ())
            except Exception as exc:  # noqa: BLE001
                print(f"  054c:{pid:04x} ({desc}): scan error: {exc}")
                if is_linux and ("permission" in str(exc).lower() or "access" in str(exc).lower() or getattr(exc, "errno", None) == 13):
                    needs_udev = True
                continue
            for dev in devices:
                any_found = True
                perm_note = ""
                if is_linux and dev.bus is not None and dev.address is not None:
                    dev_node = f"/dev/bus/usb/{int(dev.bus):03d}/{int(dev.address):03d}"
                    if os.path.exists(dev_node):
                        if os.access(dev_node, os.R_OK | os.W_OK):
                            perm_note = " [rw OK]"
                        else:
                            perm_note = f" [NO WRITE PERMISSION on {dev_node}]"
                            needs_udev = True
                print(f"  054c:{pid:04x} ({desc}): bus {dev.bus} address {dev.address}{perm_note}")
        if not any_found:
            print("  (none detected)")
        if is_linux and needs_udev:
            print(
                "\nLinux USB permissions fix (avoids running under sudo):\n"
                "  sudo tee /etc/udev/rules.d/99-psvita-devkit.rules <<'EOF'\n"
                + "".join(f"  {line}\n" for line in LINUX_UDEV_RULES.splitlines())
                + "  EOF\n"
                "  sudo udevadm control --reload-rules && sudo udevadm trigger"
            )

    print("\nOptional external tools:")
    for label, candidates in (
        ("GNU ARM GDB", ("gdb-multiarch", "arm-vita-eabi-gdb")),
        ("C compiler", ("cc", "clang", "gcc")),
        ("ffmpeg", ("ffmpeg",)),
        ("perf (Linux)", ("perf",)),
    ):
        found = next((shutil.which(name) for name in candidates if shutil.which(name)), None)
        print(f"  {label:22s} : {found or 'not found'}")
    print(f"  {'VITASDK':22s} : {os.environ.get('VITASDK') or 'not set'}")

    return 1 if missing_required else 0


_POWER_VALUE_OPTS = frozenset({
    "--socket", "--control", "--timeout", "--vid", "--pid", "--wait", "--power",
    "--log", "--raw", "--control-mode",
})


def translate_power_args(rest: list[str], *, retail: bool = False) -> list[str] | None:
    """Translate `power state|on|off|cycle|force-off|reset|reboot` to devkit_console.py args."""
    prog = "vita-retail power" if retail else "vita-devkit power"
    valid = ("state", "reset", "reboot", "off") if retail else (
        "state", "on", "off", "cycle", "force-off", "reset", "reboot",
    )
    if not rest or rest[0] in ("-h", "--help", "help"):
        actions = "|".join(valid)
        print(
            f"usage: {prog} <{actions}> [devkit_console options...]\n"
            + ("" if retail else
               "\nNote: `power off` waits for state off (and falls back to force-off if VitaOS\n"
               "rejects suspending or times out); pass `--no-wait` or `--no-force-fallback` to opt out.\n"
               "Pass `--socket PATH` / `--control PATH` to send power steps through a running `console --control`.\n")
            + "\nExamples:\n"
            f"  {prog} state\n"
            + (f"  {prog} reset --wait off --wait on --timeout 200\n"
               if retail else
               f"  {prog} cycle --timeout 5\n"
               f"  {prog} off --timeout 15\n"
               f"  {prog} --socket /tmp/cp.sock off\n")
        )
        return None
    rewritten: list[str] = []
    for arg in rest:
        if arg == "--control":
            rewritten.append("--socket")
        elif arg.startswith("--control="):
            rewritten.append("--socket=" + arg.split("=", 1)[1])
        else:
            rewritten.append(arg)
    prefix = ["--retail"] if retail and "--retail" not in rewritten else []

    action: str | None = None
    action_idx: int | None = None
    i = 0
    while i < len(rewritten):
        tok = rewritten[i]
        if tok == "--":
            break
        if tok.startswith("-"):
            opt_name, has_eq, _ = tok.partition("=")
            if not has_eq and opt_name in _POWER_VALUE_OPTS and i + 1 < len(rewritten):
                i += 2
            else:
                i += 1
            continue
        action = tok
        action_idx = i
        break

    if action is None:
        return [*prefix, *rewritten]
    tail = [*rewritten[:action_idx], *rewritten[action_idx + 1:]]
    if action == "state":
        return [*prefix, "--state", *tail]
    if action in valid:
        if not retail and action == "off":
            no_wait = "--no-wait" in tail
            has_wait = any(arg in ("--wait", "--follow") or arg.startswith("--wait=") for arg in tail)
            if not no_wait and not has_wait:
                return [*prefix, "--power", action, "--wait", "off", *tail]
            return [*prefix, "--power", action, *tail]
        return [*prefix, "--power", action, *tail]
    if retail and action in ("on", "cycle", "force-off"):
        raise SystemExit(
            f"{prog}: {action!r} requires a DevKit CP board; retail Vitas support: reset, reboot, off, state"
        )
    raise SystemExit(f"{prog}: unknown action {action!r}; choose from: {', '.join(valid)}")


def print_devkit_usage() -> None:
    print(
        "usage: vita-devkit <command> [args...]\n"
        "\nLive DevKit operations (see also: `vita-retail` for retail Vitas, `vita-analyze` for offline files).\n"
        "\nBuilt-in commands:\n"
        "  doctor [--usb]     Check Python packages, libusb backend, and visible USB devices\n"
        "  list               List all verbs and underlying scripts"
    )
    _print_groups(DEVKIT_GROUPS)
    print(
        "\nExamples:\n"
        "  uv run vita-devkit doctor --usb\n"
        "  uv run vita-devkit power state\n"
        "  uv run vita-devkit ctrl list\n"
        "  uv run vita-devkit gdb --socket $SOCK --pid $PID --port 35901"
    )


def print_retail_usage() -> None:
    print(
        "usage: vita-retail [--work DIR] [--host0 DIR] <command> [args...]\n"
        "\nLive retail PS Vita operations with retail-cp over USB (Linux, macOS, and Windows).\n"
        "See also: `vita-devkit` for DevKits, `vita-analyze` for offline capture/core analysis.\n"
        "\nBuilt-in commands:\n"
        "  doctor [--usb]     Check Python packages, libusb backend, and visible USB devices\n"
        "  doctor --device [--json]       Check boot report and current service registrations\n"
        "  doctor --report FILE [--json]  Inspect a saved retail-cp boot report offline\n"
        "  tools              Show this command list"
    )
    _print_groups(RETAIL_GROUPS)
    print(
        "\nExamples:\n"
        "  uv run vita-retail get ur0:data/retail-debug/cp.txt\n"
        "  uv run vita-retail put build/plugin.skprx ur0:tai/plugin.skprx\n"
        "  uv run vita-retail list ur0:tai\n"
        "  uv run vita-retail reset\n"
        "  uv run vita-retail power state\n"
        "  uv run vita-retail console --follow"
    )


def print_analyze_usage() -> None:
    print(
        "usage: vita-analyze <command> [args...]\n"
        "\nHardware-agnostic offline analysis of PS Vita captures, core dumps, CPU/GPU traces, and shaders.\n"
        "Works identically on DevKit, retail Vita, and official Sony SDK files.\n"
        "\nBuilt-in commands:\n"
        "  list               List all offline analysis commands"
    )
    _print_groups(ANALYZE_GROUPS)
    print(
        "\nExamples:\n"
        "  uv run vita-analyze pftrace cpu.rzr gpu.rzlv batt.psp2battery ev.psp2event -o trace.pftrace\n"
        "  uv run vita-analyze flamegraph cap.rzr --speedscope out.speedscope.json --firefox out.json.gz\n"
        "  uv run vita-analyze battery csv batt.psp2battery batt.csv\n"
        "  uv run vita-analyze geometry cap.sgx --draw 1 --glb draw1.glb\n"
        "  uv run vita-analyze core analyze crash.psp2dmp --image APP.elf\n"
        "  uv run vita-analyze gpucrash analyze gpucrash.psp2dmp --gpu-dump gpu_core_dump.bin\n"
        "  uv run vita-analyze occam capture.rzr --sqlite out.db"
    )


def _run_doctor_command(rest: list[str], prog: str) -> int:
    check_usb = "--usb" in rest
    unknown = [arg for arg in rest if arg != "--usb"]
    if unknown:
        raise SystemExit(f"{prog} doctor: unrecognized arguments: {' '.join(unknown)}")
    return cmd_doctor(check_usb=check_usb)


def main(argv: list[str] | None = None) -> None:
    _configure_stdio()
    args = sys.argv[1:] if argv is None else list(argv)

    def _run() -> None:
        if not args or args[0] in ("-h", "--help", "help"):
            print_devkit_usage()
            return
        command, rest = args[0], args[1:]
        if command == "list":
            raise SystemExit(cmd_list())
        if command == "doctor":
            raise SystemExit(_run_doctor_command(rest, "vita-devkit"))
        if command == "power":
            translated = translate_power_args(rest, retail=False)
            if translated is not None:
                run_script("devkit/devkit_console.py", translated)
            return
        target = resolve_tool(command, aliases=ALIASES, prog="vita-devkit")
        rel = target.relative_to(runtime_root()).as_posix()
        run_script(rel, rest)

    _run_guarded(_run)


def main_retail(argv: list[str] | None = None) -> None:
    _configure_stdio()
    args = sys.argv[1:] if argv is None else list(argv)

    def _run() -> None:
        if not args or args[0] in ("-h", "--help", "help", "tools"):
            print_retail_usage()
            return
        # Preserve leading --work / --host0 options for retail_vita.py subcommands.
        leading_opts: list[str] = []
        idx = 0
        while idx < len(args) and args[idx].startswith("-"):
            opt = args[idx]
            if opt in ("--work", "--host0") and idx + 1 < len(args):
                leading_opts.extend((opt, args[idx + 1]))
                idx += 2
            elif opt.startswith(("--work=", "--host0=")):
                leading_opts.append(opt)
                idx += 1
            else:
                break
        if idx >= len(args):
            print_retail_usage()
            return
        command, rest = args[idx], args[idx + 1:]
        if command in RETAIL_DIRECT_VERBS or (command == "doctor" and rest and rest != ["--usb"]):
            subcmd = "list" if command == "ls" else command
            run_script("devkit/retail_vita.py", [*leading_opts, subcmd, *rest])
            return
        if leading_opts:
            raise SystemExit(f"vita-retail: {' '.join(leading_opts)} only applies to managed retail-cp commands")
        if command == "doctor":
            raise SystemExit(_run_doctor_command(rest, "vita-retail"))
        if command == "power":
            translated = translate_power_args(rest, retail=True)
            if translated is not None:
                run_script("devkit/devkit_console.py", translated)
            return
        if command == "console":
            injected = ["--retail", *rest] if not any(flag in rest for flag in ("--retail", "-h", "--help")) else rest
            run_script("devkit/devkit_console.py", injected)
            return
        if command in ("host", "deci4p"):
            injected = ["--usb", *rest] if not any(flag in rest for flag in ("--usb", "--tcp", "-h", "--help")) else rest
            run_script("devkit/deci4p_host.py", injected)
            return
        if command in ("promote", "vpk-install", "vpk-promote"):
            injected = ["--retail", *rest] if not any(flag in rest for flag in ("--retail", "-h", "--help")) else rest
            run_script("devkit/vpk_promote.py", injected)
            return
        if command in RETAIL_ALIASES:
            run_script(RETAIL_ALIASES[command], rest)
            return
        if command in ANALYZE_ALIASES:
            raise SystemExit(
                f"vita-retail: {command!r} is an offline analysis command; run `vita-analyze {command} ...` instead."
            )
        if command in ALIASES:
            raise SystemExit(
                f"vita-retail: {command!r} is DevKit-only; run `vita-devkit {command} ...` instead."
            )
        raise SystemExit(f"vita-retail: unknown command {command!r}. Run 'vita-retail --help' to see available commands.")

    _run_guarded(_run)


def main_analyze(argv: list[str] | None = None) -> None:
    _configure_stdio()
    args = sys.argv[1:] if argv is None else list(argv)

    def _run() -> None:
        if not args or args[0] in ("-h", "--help", "help", "list"):
            print_analyze_usage()
            return
        command, rest = args[0], args[1:]
        if command in ANALYZE_ALIASES:
            run_script(ANALYZE_ALIASES[command], rest)
            return
        if command in RETAIL_DIRECT_VERBS:
            raise SystemExit(
                f"vita-analyze: {command!r} is a live retail Vita command; run `vita-retail {command} ...` instead."
            )
        if command in ALIASES and command not in ANALYZE_ALIASES:
            raise SystemExit(
                f"vita-analyze: {command!r} is a live DevKit command; run `vita-devkit {command} ...` instead."
            )
        target = resolve_tool(command, aliases=ANALYZE_ALIASES, prog="vita-analyze")
        rel = target.relative_to(runtime_root()).as_posix()
        run_script(rel, rest)

    _run_guarded(_run)


def run_devkit_console() -> None:
    run_script("devkit/devkit_console.py")


def run_deci4p_host() -> None:
    run_script("devkit/deci4p_host.py")


def run_psp2_input() -> None:
    run_script("devkit/psp2_input.py")


def run_tm_reports() -> None:
    run_script("devkit/tm_reports.py")


def run_launch_console() -> None:
    run_script("devkit/launch_console.py")


def run_tm_relay() -> None:
    run_script("devkit/tm_relay.py")


def run_tm_network() -> None:
    run_script("devkit/tm_network.py")


def run_gdb_bridge() -> None:
    run_script("devkit/gdb_bridge.py")


def run_psp2coreview() -> None:
    run_script("devkit/psp2coreview.py")


def run_psp2_core_parse() -> None:
    run_module("psp2_core_parse.cli:main")


def run_psp2_gpucrash_parse() -> None:
    run_module("psp2_gpucrash_parse.cli:main")


def run_pfs_mount() -> None:
    run_script("devkit/pfs_mount.py")


def run_vcp_capture() -> None:
    run_script("devkit/vcp_capture.py")


def run_retail_vita() -> None:
    main_retail()


def run_vita_prof() -> None:
    run_script("profile/vita_prof.py")


def run_psp2prof() -> None:
    run_script("profile/psp2prof.py")


def run_dtrace_script() -> None:
    run_script("profile/dtrace_script.py")


def run_rzlv() -> None:
    run_script("razor/rzlv.py")


def run_occam() -> None:
    run_script("razor/occam.py")


def run_shader_perf() -> None:
    run_script("razor/shader_perf.py")
