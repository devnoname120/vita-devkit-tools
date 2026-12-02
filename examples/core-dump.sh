#!/bin/bash
# A crashed app's core dump: analyze threads, registers, modules, and backtraces using
# psp2_core_parse (submoduled at third_party/psp2_core_parse). In development mode the
# crashed app stays stopped; deci4p_host's "pdump PID" writes the psp2core-*.psp2dmp to
# host0: (psp2_input.py SOCKET pdump PID).
# Usage: core-dump.sh psp2core-X.psp2dmp [APP.elf]
set -euo pipefail
T=$(cd "$(dirname "$0")/.." && pwd)
if [ $# -ge 2 ]; then
    PYTHONPATH="$T/third_party/psp2_core_parse${PYTHONPATH:+:$PYTHONPATH}" \
        python3 -m psp2_core_parse analyze "$1" --image "$2"
else
    PYTHONPATH="$T/third_party/psp2_core_parse${PYTHONPATH:+:$PYTHONPATH}" \
        python3 -m psp2_core_parse analyze "$1"
fi
