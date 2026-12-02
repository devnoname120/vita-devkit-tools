#!/usr/bin/env python3
"""Offline firmware-compatibility verifier for deci4p-unlock v2.0 (formerly rdrfp-unlock).

Scans decrypted PS Vita firmware images (3.500-4.00) and verifies:
  1. Every SceDeci4pRDrfp ELF matches one of the 3 layout profiles (Layouts 0/1/2)
     across all 21 segment-0 offsets/signatures and all 11 hooked imports.
  2. Every sibling DECI4p module (LOADP, DBGP, DTRACEP, SDBGP, SDRFP, SCTTYP,
     SDECI2P) imports the exact (lib_nid, func_nid) pairs hooked by src/main.c.
  3. Every SceDeci4pDtracep ELF has the expected QAF cache helper prologue,
     Thumb-2 MOVW/MOVT r4 loading a pointer inside segment 1, and tail bytes.
  4. The NID allowlists in src/main.c match the verified 3.500-4.00 sets 100%.

Usage: check_firmware_compat.py [--root DIR] [deci4p_rdrfp.elf ...]
With no args it scans $VITA_FIRMWARE_ROOT (or /Volumes/data/Downloads/vita/decrypted).
"""
import glob
import os
import re
import struct
import sys

def S(hexbytes, maskbytes=None):
    b = bytes(int(x, 16) for x in hexbytes.split())
    m = bytes(int(x, 16) for x in maskbytes.split()) if maskbytes else b"\xff" * len(b)
    return b, m

COMMON_SIGS = {
    "validate":     S("20 29 28 bf 20 21 58 b5"),
    "devlist":      S("2d e9 d0 4f"),
    "root_dir":     S("80 69 00 f0 01 00 70 47"),
    "scesys_dir":   S("80 69 00 f0 08 00 70 47"),
    "set_size":     S("08 b5"),
    "set_type":     S("01 61 70 47"),
    "send":         S("38 b5 05 46"),
    "prep":         S("f8 b5 77 46 06 46"),
    "alloc":        S("08 b5"),
    "find_vde":     S("08 b5 00 f1 10 03"),
    "add_vde":      S("70 b5 06 46 28 20"),
    "upd_vde_app":  S("70 b5"),
    "vde_set_mp":   S("70 b5 0d 46 06 46"),
    "vde_clear_mp": S("10 b5 04 46 00 6a"),
    "vde_is_mnt":   S("00 6a 00 30 18 bf 01 20"),
    "upd_tree_app": S("2d e9 f0 41"),
    "mnt_app":      S("2d e9 f0 4f"),
    "umnt_app":     S("f0 b5"),
}

RDRFP_LAYOUTS = {
    0: {
        "name": "Layout0(3.510-4.00)",
        "offsets": {
            "validate": 0x1024, "devlist": 0x1958,
            "root_dir": 0x5524, "scesys_dir": 0x5534,
            "set_size": 0x0144, "set_type": 0x014C, "send": 0x0154,
            "is_enabled": 0x00B0, "prep": 0x00D8,
            "resbuf": 0x0AEC, "bufaddr": 0x0BD0,
            "alloc": 0x02F4, "find_vde": 0x36C4, "add_vde": 0x366C,
            "upd_vde_app": 0x37B4, "vde_set_mp": 0x3968, "vde_clear_mp": 0x3998,
            "vde_is_mnt": 0x39A8, "upd_tree_app": 0x39B4,
            "mnt_app": 0x5160, "umnt_app": 0x5368,
        },
        "extra_sigs": {
            "resbuf":  S("2d e9 f0 4f"),
            "bufaddr": S("00 eb 80 00"),
        },
    },
    1: {
        "name": "Layout1(3.500)",
        "offsets": {
            "validate": 0x1024, "devlist": 0x1950,
            "root_dir": 0x551C, "scesys_dir": 0x552C,
            "set_size": 0x0144, "set_type": 0x014C, "send": 0x0154,
            "is_enabled": 0x00B0, "prep": 0x00D8,
            "resbuf": 0x0AEC, "bufaddr": 0x0BD0,
            "alloc": 0x02F4, "find_vde": 0x36BC, "add_vde": 0x3664,
            "upd_vde_app": 0x37AC, "vde_set_mp": 0x3960, "vde_clear_mp": 0x3990,
            "vde_is_mnt": 0x39A0, "upd_tree_app": 0x39AC,
            "mnt_app": 0x5158, "umnt_app": 0x5360,
        },
        "extra_sigs": {
            "resbuf":  S("2d e9 f0 4f"),
            "bufaddr": S("00 eb 80 00"),
        },
    },
    2: {
        "name": "Layout2(4.00-INAI-debug)",
        "offsets": {
            "validate": 0x1504, "devlist": 0x1EE8,
            "root_dir": 0x60A8, "scesys_dir": 0x60B8,
            "set_size": 0x017C, "set_type": 0x0184, "send": 0x018C,
            "is_enabled": 0x00C8, "prep": 0x00F0,
            "resbuf": 0x0D70, "bufaddr": 0x0EB8,
            "alloc": 0x038C, "find_vde": 0x4000, "add_vde": 0x3FA8,
            "upd_vde_app": 0x40F0, "vde_set_mp": 0x4340, "vde_clear_mp": 0x4370,
            "vde_is_mnt": 0x4380, "upd_tree_app": 0x4630,
            "mnt_app": 0x5C38, "umnt_app": 0x5EA4,
        },
        "extra_sigs": {
            "resbuf":  S("83 00 2d e9"),
            "bufaddr": S("02 28 47 f6"),
        },
    },
}

RDRFP_IMPORTS = {
    0x02EEDF17: 0xE2C40624,  # sceKernelSetThreadAccessLevel
    0x0486F239: 0xE2C40624,  # ksceKernelSetProcessIdToTLS
    0x75C96D25: 0x40FD29C7,  # ksceIoGetstat
    0x462F059B: 0x40FD29C7,  # ksceIoGetstatByFd
    0x20CF5FC7: 0x40FD29C7,  # ksceIoDread
    0x75192972: 0x40FD29C7,  # ksceIoOpen
    0x7F710B25: 0x40FD29C7,  # ksceIoMkdir
    0x7D42B8DC: 0x40FD29C7,  # ksceIoChstat
    0xDF57A75F: 0x40FD29C7,  # ksceIoChstatByFd
    0x1574E1A4: 0xDCE180F8,  # sceAppMgrRdrfpMount
    0xE8DB7942: 0xDCE180F8,  # sceAppMgrRdrfpUmount
}

SIBLING_SPECS = [
    ("deci4p_loadp.elf", "LOADP_KNOWN_NIDS", {
        0x4CBD6156: 0x9AD8E213,
        0xAD717E7A: 0x9AD8E213,
        0x382C71E8: 0x4E29D3B6,
        0x082A4FC2: 0x4E29D3B6,
        0x12CEE649: 0x7EE45391,
    }),
    ("deci4p_dbgp.elf", "DBGP_KNOWN_NIDS", {
        0x4CBD6156: 0x9AD8E213,
        0xAD717E7A: 0x9AD8E213,
    }),
    ("deci4p_dtracep.elf", "DTRACEP_KNOWN_NIDS", {
        0x382C71E8: 0x4E29D3B6,
    }),
    ("deci4p_sdbgp.elf", "SDBGP_KNOWN_NIDS", {
        0x382C71E8: 0x4E29D3B6,
    }),
    ("deci4p_sdrfp.elf", "SDRFP_KNOWN_NIDS", {
        0x382C71E8: 0x4E29D3B6,
    }),
    ("deci4p_scttyp.elf", "SCTTYP_KNOWN_NIDS", {
        0x382C71E8: 0x4E29D3B6,
    }),
    ("deci4p_sdeci2p.elf", "SDECI2P_KNOWN_NIDS", {
        0x382C71E8: 0x4E29D3B6,
    }),
]

DTRACEP_TAIL = bytes.fromhex("20 68 20 b1 01 38 18 bf 6f f0 00 00")

def parse_elf_segs(path):
    try:
        d = open(path, "rb").read()
    except OSError:
        return None
    if d[:4] != b"\x7fELF":
        return None
    e_entry = struct.unpack_from("<I", d, 0x18)[0]
    phoff = struct.unpack_from("<I", d, 0x1c)[0]
    phnum = struct.unpack_from("<H", d, 0x2c)[0]
    segs = [struct.unpack_from("<8I", d, phoff + n * 0x20) for n in range(phnum)]
    return d, e_entry, segs

def sce_imports(path):
    parsed = parse_elf_segs(path)
    if not parsed:
        return None
    d, e_entry, segs = parsed
    u16 = lambda o: struct.unpack_from("<H", d, o)[0]
    u32 = lambda o: struct.unpack_from("<I", d, o)[0]
    def v2o(v):
        for t, off, va, _, fs, _, _, _ in segs:
            if t == 1 and va <= v < va + fs:
                return off + (v - va)
        return None
    seg = e_entry >> 30
    moff = e_entry & 0x3fffffff
    mi = segs[seg][1] + moff
    base = segs[seg][2]
    imp_top = u32(mi + 0x2c)
    imp_end = u32(mi + 0x30)
    out = {}
    p = base + imp_top
    end = base + imp_end
    while p < end:
        fo = v2o(p)
        if fo is None:
            break
        size = u16(fo)
        if size not in (0x24, 0x34):
            break
        nfunc = u16(fo + 6)
        if size == 0x34:
            lib_nid, fnt = u32(fo + 0x10), u32(fo + 0x1c)
        else:
            lib_nid, fnt = u32(fo + 0x0c), u32(fo + 0x14)
        fnto = v2o(fnt)
        if fnto is not None:
            for i in range(nfunc):
                out[u32(fnto + 4 * i)] = lib_nid
        p += size
    return out

def check_imports(path, expected):
    imp = sce_imports(path)
    if imp is None:
        return ["<unreadable>"]
    return ["0x%08X" % nid for nid, lib in expected.items() if imp.get(nid) != lib]

def module_nid(path):
    parsed = parse_elf_segs(path)
    if not parsed:
        return None
    d, e_entry, segs = parsed
    seg = e_entry >> 30
    mi = segs[seg][1] + (e_entry & 0x3fffffff)
    return struct.unpack_from("<I", d, mi + 0x34)[0]

def decode_movw_movt(code, expected_rd):
    hw0, hw1, hw2, hw3 = struct.unpack_from("<4H", code, 0)
    if (hw0 & 0xFBF0) != 0xF240 or (hw1 & 0x8000) != 0:
        return None
    if (hw2 & 0xFBF0) != 0xF2C0 or (hw3 & 0x8000) != 0:
        return None
    if ((hw1 >> 8) & 0xF) != expected_rd or ((hw3 >> 8) & 0xF) != expected_rd:
        return None
    lo = ((hw0 & 0xF) << 12) | (((hw0 >> 10) & 1) << 11) | (((hw1 >> 12) & 7) << 8) | (hw1 & 0xFF)
    hi = ((hw2 & 0xF) << 12) | (((hw2 >> 10) & 1) << 11) | (((hw3 >> 12) & 7) << 8) | (hw3 & 0xFF)
    return (hi << 16) | lo

def check_dtracep_cache(path):
    parsed = parse_elf_segs(path)
    if not parsed:
        return ["dtracep-unreadable"]
    d, _, segs = parsed
    load_segs = [s for s in segs if s[0] == 1]
    if len(load_segs) < 2:
        return ["dtracep-no-seg1"]
    seg0_off, seg0_fsz = load_segs[0][1], load_segs[0][4]
    seg1_va, seg1_msz = load_segs[1][2], load_segs[1][5]
    nid = module_nid(path)
    fn_off = 0x21D84 if nid == 0xCF661212 else 0x1E31C
    if fn_off + 24 > seg0_fsz:
        return ["dtracep-off-oob"]
    code = d[seg0_off + fn_off:seg0_off + fn_off + 24]
    if code[:2] != b"\x10\xb5":
        return ["dtracep-prologue"]
    addr = decode_movw_movt(code[2:10], 4)
    if addr is None:
        return ["dtracep-movw-movt"]
    if code[10:22] != DTRACEP_TAIL:
        return ["dtracep-tail"]
    if not (seg1_va <= addr and addr + 4 <= seg1_va + seg1_msz):
        return ["dtracep-seg1-oob(0x%08X)" % addr]
    return []

def match_rdrfp_layout(path):
    parsed = parse_elf_segs(path)
    if not parsed:
        return None, ["not-an-ELF"]
    d, _, segs = parsed
    seg0 = next((s for s in segs if s[0] == 1 and (s[6] & 1)), None)
    if not seg0:
        return None, ["no-seg0"]
    off0, fsz0 = seg0[1], seg0[4]

    best_layout = None
    best_fails = None
    for lid, spec in RDRFP_LAYOUTS.items():
        fails = []
        sigs = dict(COMMON_SIGS)
        sigs.update(spec["extra_sigs"])
        for k, fn_off in spec["offsets"].items():
            if fn_off >= fsz0:
                fails.append(k)
                continue
            if k not in sigs:
                continue
            exp, mask = sigs[k]
            got = d[off0 + fn_off:off0 + fn_off + len(exp)]
            if len(got) != len(exp) or any((g & m) != (e & m) for g, e, m in zip(got, exp, mask)):
                fails.append(k)
        if not fails:
            return lid, []
        if best_fails is None or len(fails) < len(best_fails):
            best_layout = lid
            best_fails = fails
    return best_layout, best_fails

def is_supported_fw_path(path):
    # Skip pre-3.50 builds (e.g. 0_940..3.360) and fs_dec.old duplicates
    if "fs_dec.old" in path:
        return False
    m = re.search(r"/(\d+)[._](\d+)", path)
    if not m:
        return True
    maj, minv = int(m.group(1)), int(m.group(2))
    # Normalize 3.50 vs 3.500
    if minv < 100:
        minv *= 10
    return (maj, minv) >= (3, 500)

def parse_c_allowlists(main_c_path):
    text = open(main_c_path, "r", encoding="utf-8").read()
    arrays = {}
    for m in re.finditer(r"static\s+const\s+uint32_t\s+(\w+)\[\]\s*=\s*\{([^}]+)\};", text):
        name = m.group(1)
        vals = {int(x, 16) for x in re.findall(r"0x[0-9A-Fa-f]+", m.group(2))}
        arrays[name] = vals
    return arrays

def default_scan(root=None):
    root = root or os.environ.get("VITA_FIRMWARE_ROOT") or "/Volumes/data/Downloads/vita/decrypted"
    out = glob.glob(os.path.join(root, "**", "deci4p_rdrfp.elf"), recursive=True)
    return sorted(set(p for p in out if is_supported_fw_path(p))), root

def main(argv):
    args = list(argv[1:])
    root_override = None
    if len(args) >= 2 and args[0] == "--root":
        root_override = args[1]
        args = args[2:]
    if args:
        paths = args
        scan_root = root_override or os.environ.get("VITA_FIRMWARE_ROOT") or "/Volumes/data/Downloads/vita/decrypted"
    else:
        paths, scan_root = default_scan(root_override)
    ok = mm = 0
    found_nids = {
        "RDRFP_LAYOUT0_NIDS": set(),
        "RDRFP_LAYOUT1_NIDS": set(),
        "RDRFP_LAYOUT2_NIDS": set(),
    }
    for _, arr_name, _ in SIBLING_SPECS:
        found_nids[arr_name] = set()

    for p in paths:
        lid, fails = match_rdrfp_layout(p)
        for nid in check_imports(p, RDRFP_IMPORTS):
            fails.append("rdrfp-import:" + nid)

        kd_dir = os.path.dirname(p)
        for fname, arr_name, imp_spec in SIBLING_SPECS:
            sp = os.path.join(kd_dir, fname)
            if not os.path.exists(sp):
                continue
            sfails = check_imports(sp, imp_spec)
            for nid in sfails:
                fails.append("%s-import:%s" % (fname, nid))
            if fname == "deci4p_dtracep.elf":
                fails.extend(check_dtracep_cache(sp))
            if not sfails:
                snid = module_nid(sp)
                if snid is not None:
                    found_nids[arr_name].add(snid)

        rnid = module_nid(p)
        short = p.replace(scan_root.rstrip("/") + "/", "")
        if not fails and lid is not None:
            ok += 1
            if rnid is not None:
                found_nids["RDRFP_LAYOUT%d_NIDS" % lid].add(rnid)
            print("OK        %-58s  %s nid=0x%08X" % (short, RDRFP_LAYOUTS[lid]["name"], rnid or 0))
        else:
            mm += 1
            print("MISMATCH  %-58s  nid=0x%08X [%s]" % (short, rnid or 0, ",".join(fails)))

    print("\n%d OK, %d MISMATCH, %d total" % (ok, mm, len(paths)))

    # Cross-check NID allowlists in src/main.c when scanning the default trove
    main_c = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src", "main.c")
    allowlist_err = 0
    if not args and paths and os.path.exists(main_c):
        c_arrays = parse_c_allowlists(main_c)
        print("\nAllowlist parity check against src/main.c:")
        for name, expected in found_nids.items():
            got = c_arrays.get(name, set())
            if got == expected:
                print("  OK   %-20s (%d NIDs)" % (name, len(got)))
            else:
                allowlist_err += 1
                missing = sorted(expected - got)
                extra = sorted(got - expected)
                print("  DIFF %-20s missing=%s extra=%s" % (
                    name,
                    [hex(x) for x in missing],
                    [hex(x) for x in extra],
                ))

    return 1 if (mm > 0 or allowlist_err > 0) else 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
