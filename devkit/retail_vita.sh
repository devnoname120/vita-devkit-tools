#!/bin/sh
# Compatibility shim for devkit/retail_vita.py (also exposed as `vita-retail`).
# Works on Linux, macOS, and Windows via Python (no lsusb/timeout/pgrep required).
TOOLS=$(cd "$(dirname "$0")" && pwd)
exec "${PYTHON:-python3}" "$TOOLS/retail_vita.py" "$@"
