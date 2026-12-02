#!/usr/bin/env bash
# Install uv, system libraries (libusb, optional Linux FUSE/elfutils), and Python
# dependencies for vita-devkit-tools on Linux and macOS.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_SYSTEM=1
INSTALL_TOOL=0
INSTALL_UDEV=0
INSTALL_FUSE=0
PYTHON_VERSION=""

usage() {
    cat <<'EOF'
Usage: ./install.sh [OPTIONS]

Install uv (if missing), host USB dependencies, and sync the Python environment
for vita-devkit-tools on Linux and macOS.

Options:
  --no-system        Skip OS package manager checks/installs (apt/dnf/pacman/brew)
  --fuse             Also install Linux FUSE3 Python support (mfusepy)
  --udev             Install /etc/udev/rules.d/99-vita-devkit.rules on Linux (uses sudo)
  --tool             Also install global CLI shims on PATH via `uv tool install --editable .`
  --python VERSION   Pin Python version for uv (e.g. 3.13)
  -h, --help         Show this help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --no-system) INSTALL_SYSTEM=0 ;;
        --fuse) INSTALL_FUSE=1 ;;
        --udev) INSTALL_UDEV=1 ;;
        --tool) INSTALL_TOOL=1 ;;
        --python)
            shift
            [ $# -gt 0 ] || { echo "install.sh: --python requires a value" >&2; exit 2; }
            PYTHON_VERSION="$1"
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "install.sh: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

OS="$(uname -s)"
echo "==> Setting up vita-devkit-tools on ${OS} ($(uname -m))"

# 1. Ensure uv is installed
if ! command -v uv >/dev/null 2>&1; then
    echo "==> Installing uv..."
    if command -v curl >/dev/null 2>&1; then
        curl -LsSf https://astral.sh/uv/install.sh | sh
    elif command -v wget >/dev/null 2>&1; then
        wget -qO- https://astral.sh/uv/install.sh | sh
    else
        echo "install.sh: curl or wget is required to install uv" >&2
        exit 1
    fi
    export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
fi

if ! command -v uv >/dev/null 2>&1; then
    echo "install.sh: uv was installed but is not on PATH; add ~/.local/bin to PATH and re-run." >&2
    exit 1
fi
echo "==> Using $(uv --version)"

# 2. System libraries (libusb, optional FUSE3 / elfutils)
if [ "$INSTALL_SYSTEM" -eq 1 ]; then
    if [ "$OS" = "Darwin" ]; then
        if command -v brew >/dev/null 2>&1; then
            if ! brew list --versions libusb >/dev/null 2>&1; then
                echo "==> Installing libusb via Homebrew..."
                brew install libusb
            else
                echo "==> Homebrew libusb already installed"
            fi
        else
            echo "==> Homebrew not found; relying on bundled libusb-package wheel for USB."
        fi
    elif [ "$OS" = "Linux" ]; then
        SUDO=""
        if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
            SUDO="sudo"
        fi
        if command -v apt-get >/dev/null 2>&1; then
            PKGS=(libusb-1.0-0)
            [ "$INSTALL_FUSE" -eq 1 ] && PKGS+=(libfuse3-3 fuse3)
            echo "==> Installing Linux packages via apt-get: ${PKGS[*]}"
            $SUDO apt-get update -qq
            $SUDO apt-get install -y -qq "${PKGS[@]}"
        elif command -v dnf >/dev/null 2>&1; then
            PKGS=(libusb1)
            [ "$INSTALL_FUSE" -eq 1 ] && PKGS+=(fuse3-libs fuse3)
            echo "==> Installing Linux packages via dnf: ${PKGS[*]}"
            $SUDO dnf install -y "${PKGS[@]}"
        elif command -v pacman >/dev/null 2>&1; then
            PKGS=(libusb)
            [ "$INSTALL_FUSE" -eq 1 ] && PKGS+=(fuse3)
            echo "==> Installing Linux packages via pacman: ${PKGS[*]}"
            $SUDO pacman -Sy --noconfirm --needed "${PKGS[@]}"
        elif command -v zypper >/dev/null 2>&1; then
            PKGS=(libusb-1_0-0)
            [ "$INSTALL_FUSE" -eq 1 ] && PKGS+=(libfuse3-3 fuse3)
            echo "==> Installing Linux packages via zypper: ${PKGS[*]}"
            $SUDO zypper --non-interactive install "${PKGS[@]}"
        else
            echo "==> Unrecognized Linux package manager; ensure libusb-1.0 is installed."
        fi
    fi
fi

# 3. Optional Linux udev rules for non-root USB access to DevKit CP, Vita UDC, and CMA
if [ "$INSTALL_UDEV" -eq 1 ]; then
    if [ "$OS" != "Linux" ]; then
        echo "==> Skipping --udev (Linux only)"
    else
        SUDO=""
        [ "$(id -u)" -ne 0 ] && SUDO="sudo"
        RULES_PATH="/etc/udev/rules.d/99-vita-devkit.rules"
        echo "==> Writing udev rules to ${RULES_PATH}"
        $SUDO tee "$RULES_PATH" >/dev/null <<'EOF'
# PS Vita DevKit CP mini-USB, Vita debug USB (UDC), and multi-use CMA USB
SUBSYSTEM=="usb", ATTR{idVendor}=="054c", ATTR{idProduct}=="0432", MODE="0666", TAG+="uaccess"
SUBSYSTEM=="usb", ATTR{idVendor}=="054c", ATTR{idProduct}=="04cd", MODE="0666", TAG+="uaccess"
SUBSYSTEM=="usb", ATTR{idVendor}=="054c", ATTR{idProduct}=="04e4", MODE="0666", TAG+="uaccess"
EOF
        if command -v udevadm >/dev/null 2>&1; then
            $SUDO udevadm control --reload-rules
            $SUDO udevadm trigger --subsystem-match=usb --attr-match=idVendor=054c || true
        fi
    fi
fi

# 4. Initialize git submodules if needed and sync Python environment with uv
if [ -d "$ROOT/.git" ] && command -v git >/dev/null 2>&1; then
    if [ ! -f "$ROOT/third_party/psp2_core_parse/pyproject.toml" ] || [ ! -f "$ROOT/third_party/psp2_gpucrash_parse/pyproject.toml" ]; then
        echo "==> Initializing git submodules (psp2_core_parse, psp2_gpucrash_parse)..."
        (cd "$ROOT" && git submodule update --init --recursive)
    fi
fi

SYNC_ARGS=()
[ -n "$PYTHON_VERSION" ] && SYNC_ARGS+=(--python "$PYTHON_VERSION")
if [ "$OS" = "Linux" ] && [ "$INSTALL_FUSE" -eq 1 ]; then
    SYNC_ARGS+=(--extra fuse)
fi

echo "==> Syncing Python environment via uv..."
(cd "$ROOT" && uv sync "${SYNC_ARGS[@]}")

# 5. Optional global uv tool installation
if [ "$INSTALL_TOOL" -eq 1 ]; then
    TOOL_ARGS=(tool install --force --editable "$ROOT")
    [ -n "$PYTHON_VERSION" ] && TOOL_ARGS+=(--python "$PYTHON_VERSION")
    if [ "$OS" = "Linux" ] && [ "$INSTALL_FUSE" -eq 1 ]; then
        TOOL_ARGS+=(--with "mfusepy>=3.0")
    fi
    echo "==> Installing global CLI shims via uv tool install..."
    uv "${TOOL_ARGS[@]}"
fi

echo "==> Running environment check..."
(cd "$ROOT" && uv run vita-devkit doctor)

cat <<'EOF'

Done! Quick examples:
  uv run vita-devkit list
  uv run vita-devkit doctor --usb
  uv run vita-console --state
  uv run vita-ctrl help
  uv run devkit/devkit_console.py --state
EOF
