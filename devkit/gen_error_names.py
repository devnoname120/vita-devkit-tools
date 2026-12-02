#!/usr/bin/env python3
"""Regenerate sce_error_codes.json from a checkout of shoui's psp2 sources.

Usage: gen_error_names.py PSP2_ROOT

Collects every `#define ..._ERROR_... VALUE` in the tree's headers whose VALUE
is an integer literal 0x80xxxxxx (an SCE error), plus the DBGP `SDBGP_RESULT_*`
codes. SCE_ names come first for each code. Writes {"0x8xxxxxxx": [NAME, ...]} next to this file.
"""
import argparse
import json
from pathlib import Path
import re

DEFINE = re.compile(
    r'^\s*#\s*define\s+((?:[A-Z][A-Z0-9_]*_)?ERROR_[A-Z0-9_]+|SCE_[A-Z0-9_]*_ERROR|SDBGP_RESULT_[A-Z0-9_]+)\s+'
    r'\(?\s*(?:\(\s*(?:int|SceInt32|SceUInt32|unsigned int|int32_t|uint32_t)\s*\)\s*)?'
    r'(-?(?:0[xX][0-9a-fA-F]+|\d+))[uUlL]*\s*\)?\s*(?:/[*/].*)?$')


def collect(root):
    codes = {}
    for path in sorted(root.rglob('*.h')):
        try:
            text = path.read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        for line in text.splitlines():
            match = DEFINE.match(line)
            if not match:
                continue
            name, literal = match.groups()
            value = int(literal, 0) & 0xffffffff
            is_dbgp = name.startswith('SDBGP_RESULT_')
            if not is_dbgp and value >> 24 != 0x80:
                continue
            if is_dbgp and not value:
                continue
            names = codes.setdefault(value, [])
            if name not in names:
                names.append(name)
    for names in codes.values():
        names.sort(key=lambda name: not name.startswith(('SCE_', 'SDBGP_')))
    return codes


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('psp2_root', type=Path, help='checkout of the psp2 headers tree')
    args = parser.parse_args(argv)
    if not args.psp2_root.is_dir():
        parser.error(f'{args.psp2_root} is not a directory')
    codes = collect(args.psp2_root)
    out = {f'{value:#010x}': names for value, names in sorted(codes.items())}
    target = Path(__file__).with_name('sce_error_codes.json')
    target.write_text(json.dumps(out, indent=0, sort_keys=True) + '\n', encoding='utf-8')
    print(f'{len(out)} codes written to {target}')


if __name__ == '__main__':
    main()
