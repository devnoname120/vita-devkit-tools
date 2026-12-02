"""Unified CLI dispatcher and environment doctor for vita-devkit-tools."""

from __future__ import annotations

import importlib
import os
from pathlib import Path
import platform
import runpy
import shutil
import sys

TOOL_DIRS = ("devkit", "profile", "razor")

ALIASES: dict[str, str] = {
    "console": "devkit/devkit_console.py",
    "host": "devkit/deci4p_host.py",
    "deci4p": "devkit/deci4p_host.py",
    "input": "devkit/psp2_input.py",
    "ctrl": "devkit/tm_reports.py",
    "psp2ctrl": "devkit/tm_reports.py",
    "reports": "devkit/tm_reports.py",
    "run": "devkit/launch_console.py",
    "psp2run": "devkit/launch_console.py",
    "relay": "devkit/tm_relay.py",
    "tm": "devkit/tm_network.py",
    "network": "devkit/tm_network.py",
    "gdb": "devkit/gdb_bridge.py",
    "coreview": "devkit/psp2coreview.py",
    "pfs": "devkit/pfs_mount.py",
    "vcp": "devkit/vcp_capture.py",
    "screenshot": "devkit/vcp_capture.py",
    "stage": "devkit/vpk_promoter/stage.py",
    "prof": "profile/vita_prof.py",
    "psp2prof": "profile/psp2prof.py",
    "dtrace": "profile/dtrace_script.py",
    "razor": "razor/rzlv.py",
    "rzlv": "razor/rzlv.py",
    "occam": "razor/occam.py",
    "pft": "razor/pft.py",
    "shader-perf": "razor/shader_perf.py",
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


def resolve_tool(name: str, root: Path | None = None) -> Path:
    """Resolve an alias, tool stem (with _ or -), or relative script path."""
    base = runtime_root() if root is None else root
    normalized = name.replace("\\", "/").strip()
    if normalized in ALIASES:
        target = base / ALIASES[normalized]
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
        raise SystemExit(f"vita-devkit: ambiguous tool {name!r}; specify one of: {choices}")
    raise SystemExit(
        f"vita-devkit: unknown tool {name!r}. Run 'vita-devkit list' to see available tools."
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


def run_script(relative_path: str, argv: list[str] | None = None) -> None:
    """Execute one bundled or in-tree tool script as __main__."""
    _configure_stdio()
    base = runtime_root()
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
    except SystemExit as exc:
        code = exc.code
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


def cmd_list() -> int:
    base = runtime_root()
    tools = discover_tools(base)
    print(f"vita-devkit-tools runtime: {base}")
    print("\nShort aliases (use `uv run vita-devkit <alias> [args...]` or the `vita-*` command):")
    for alias, rel in sorted(ALIASES.items()):
        print(f"  {alias:14s} -> {rel}")
    for folder in TOOL_DIRS:
        group = [(rel, path) for rel, path in tools.items() if rel.startswith(f"{folder}/")]
        if not group:
            continue
        print(f"\n{folder}/ ({len(group)} tools):")
        for rel, path in group:
            summary = _first_doc_line(path)
            print(f"  {path.stem:24s} {summary}")
    return 0


def cmd_doctor(check_usb: bool = False) -> int:
    base = runtime_root()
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
        from host_compat import usb_find

        print("\nVisible Sony Vita USB devices (read-only scan):")
        known = (
            (0x0432, "DevKit CP mini-USB"),
            (0x04CD, "Vita debug USB (UDC)"),
            (0x04E4, "Vita multi-use / CMA USB"),
        )
        any_found = False
        for pid, desc in known:
            try:
                devices = list(usb_find(find_all=True, idVendor=0x054C, idProduct=pid) or ())
            except Exception as exc:  # noqa: BLE001
                print(f"  054c:{pid:04x} ({desc}): scan error: {exc}")
                continue
            for dev in devices:
                any_found = True
                print(f"  054c:{pid:04x} ({desc}): bus {dev.bus} address {dev.address}")
        if not any_found:
            print("  (none detected)")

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


def print_usage() -> None:
    print(
        "usage: vita-devkit <command|tool> [args...]\n"
        "\n"
        "Built-in commands:\n"
        "  list                   List all tools and short aliases\n"
        "  doctor [--usb]         Check Python packages, libusb backend, and optional tools\n"
        "\n"
        "Examples:\n"
        "  uv run vita-devkit doctor --usb\n"
        "  uv run vita-devkit console --state\n"
        "  uv run vita-devkit ctrl help\n"
        "  uv run vita-devkit shader-perf --help\n"
        "  uv run vita-console --state\n"
    )


def main(argv: list[str] | None = None) -> None:
    _configure_stdio()
    args = sys.argv[1:] if argv is None else list(argv)
    if not args or args[0] in ("-h", "--help", "help"):
        print_usage()
        return
    command, rest = args[0], args[1:]
    if command == "list":
        raise SystemExit(cmd_list())
    if command == "doctor":
        check_usb = "--usb" in rest
        unknown = [arg for arg in rest if arg != "--usb"]
        if unknown:
            raise SystemExit(f"vita-devkit doctor: unrecognized arguments: {' '.join(unknown)}")
        raise SystemExit(cmd_doctor(check_usb=check_usb))
    target = resolve_tool(command)
    rel = target.relative_to(runtime_root()).as_posix()
    run_script(rel, rest)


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


def run_pfs_mount() -> None:
    run_script("devkit/pfs_mount.py")


def run_vcp_capture() -> None:
    run_script("devkit/vcp_capture.py")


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
