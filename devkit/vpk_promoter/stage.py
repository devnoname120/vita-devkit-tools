#!/usr/bin/env python3
"""Stage a VPK (or unpacked Vita app directory) for promotion via ScePromoterUtil.

promoter.bin (main.c, built with VitaSDK: cmake -S devkit/vpk_promoter -B BUILD) copies
host0:/package to ux0:data/vpk-promoter-package and promotes it with
scePromoterUtilityPromotePkgWithRif, as VitaShell does; the shell database is not edited.
The package needs a package header (sce_sys/package/head.bin; without it the promotion fails
with 0x8010111C). By default this synthesizes a valid 1,072-byte debug PKG header in pure
Python from the app's param.sfo (TITLE_ID / CONTENT_ID); --head-template may still be passed
to patch a custom template instead.

    devkit/vpk_promoter/stage.py --vpk app.vpk --promoter BUILD/promoter.bin --out HOST0
    devkit/deci4p_host.py --usb --host0 HOST0 --launch host0:/promoter.bin

For one-step promotion onto a connected DevKit or Retail Vita, use devkit/vpk_promote.py
(or `vita-devkit promote app.vpk` / `vita-retail promote app.vpk`).
"""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path, PurePosixPath
import re
import shutil
import struct
import sys
import zipfile


TITLE_ID_RE = re.compile(r'^[A-Z0-9]{9}$')
REQUIRED_PACKAGE_FILES = frozenset({'sce_sys/param.sfo', 'eboot.bin'})


def extract_vpk(vpk: Path, destination: Path, required_files: frozenset[str] = REQUIRED_PACKAGE_FILES) -> set[str]:
    destination.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(vpk) as archive:
        names = set()
        for member in archive.infolist():
            normalized = member.filename.replace('\\', '/')
            path = PurePosixPath(normalized)
            if path.is_absolute() or '..' in path.parts:
                raise ValueError(f'unsafe VPK path: {member.filename}')
            if member.is_dir() or normalized.endswith('/'):
                continue
            rel = path.as_posix()
            names.add(rel)
            output = destination.joinpath(*path.parts)
            output.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member) as source, output.open('wb') as target:
                shutil.copyfileobj(source, target)
    missing = set(required_files) - names
    if missing:
        raise ValueError(f'VPK is missing: {", ".join(sorted(missing))}')
    return names


def copy_unpacked_app(source_dir: Path, destination: Path,
                      required_files: frozenset[str] = REQUIRED_PACKAGE_FILES) -> set[str]:
    root = source_dir.resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f'Not a directory: {source_dir}')
    destination.mkdir(parents=True, exist_ok=True)
    names = set()
    for entry in sorted(root.rglob('*')):
        resolved = entry.resolve(strict=True)
        if not resolved.is_relative_to(root):
            raise ValueError(f'unsafe symlink escaping source directory: {entry}')
        if resolved.is_dir():
            continue
        rel = entry.relative_to(root).as_posix()
        names.add(rel)
        target = destination / entry.relative_to(root)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(resolved, target)
    missing = set(required_files) - names
    if missing:
        raise ValueError(f'App directory is missing: {", ".join(sorted(missing))}')
    return names


def package_hash(data: bytes) -> bytes:
    """Compute the 16-byte PS Vita debug PKG (fpkg_hmac) digest."""
    digest = hashlib.sha1(data).digest()
    seed = digest[4:12] * 2 + digest[12:17] + digest[1:4]
    return hashlib.sha1(seed + seed[16:24] + bytes(32)).digest()[:16]


def parse_sfo(path: Path) -> dict[str, str | int]:
    """Read key-value entries from a param.sfo (PSF) file."""
    data = path.read_bytes()
    if len(data) < 20:
        raise ValueError(f'{path}: truncated param.sfo')
    magic, _, keys, values, count = struct.unpack_from('<4sIIII', data)
    if magic != b'\0PSF':
        raise ValueError(f'{path}: not a param.sfo')
    entries: dict[str, str | int] = {}
    for index in range(count):
        entry_off = 20 + index * 16
        if entry_off + 16 > len(data):
            raise ValueError(f'{path}: truncated param.sfo index table')
        key_off, fmt, length, _, val_off = struct.unpack_from('<HHIII', data, entry_off)
        key_end = data.index(b'\0', keys + key_off)
        name = data[keys + key_off:key_end].decode('utf-8', errors='replace')
        raw = data[values + val_off:values + val_off + length]
        if fmt == 0x0404 and len(raw) >= 4:
            entries[name] = struct.unpack_from('<I', raw)[0]
        else:
            entries[name] = raw.rstrip(b'\0').decode('utf-8', errors='replace')
    return entries


def sfo_title_id(path: Path) -> bytes:
    """TITLE_ID from a param.sfo as ASCII bytes."""
    entries = parse_sfo(path)
    title_id = entries.get('TITLE_ID')
    if not isinstance(title_id, str) or not title_id:
        raise ValueError(f'{path}: no TITLE_ID')
    return title_id.encode('ascii')


def normalize_content_id(title_id: str, content_id: str | None = None) -> bytes:
    if not TITLE_ID_RE.fullmatch(title_id):
        raise ValueError(f'Invalid TITLE_ID {title_id!r} (expected 9 uppercase letters/digits)')
    cid = content_id if content_id else f'EP9000-{title_id}_00-0000000000000000'
    raw = cid.encode('ascii')
    if len(raw) > 48:
        raise ValueError(f'CONTENT_ID exceeds 48 ASCII bytes: {cid!r}')
    return raw


def build_head_bin(title_id: str, content_id: str | None = None) -> bytes:
    """Synthesize a clean-room 1,072-byte (0x430) PS Vita debug PKG head.bin."""
    cid = normalize_content_id(title_id, content_id)
    header = bytearray(0x430)

    # Main PKG header (0x000..0x0bf): debug revision 0x0000, type 0x0001
    struct.pack_into(
        '>4sHHIIIIQQQ',
        header,
        0x000,
        b'\x7fPKG',
        0x0000,   # pkg_revision: debug
        0x0001,   # pkg_type
        0x0280,   # meta_offset
        11,       # meta_count
        0x0190,   # meta_size (0x150 TLV data + 0x40 footer)
        3,        # item_count
        0x19000,  # total_size
        0x0a90,   # data_offset
        0x0310,   # data_size
    )
    header[0x030:0x060] = cid.ljust(48, b'\0')

    # Extended header (0x0c0..0x0ff): '\x7fext'
    struct.pack_into(
        '>4sIIIIIQIII',
        header,
        0x0c0,
        b'\x7fext',
        1,           # version/flags
        0x0040,      # ext_header_size
        0x0180,      # ext_data_size
        0x0100,      # main_and_ext_headers_hmac_offset
        0x0410,      # metadata_header_hmac_offset
        0x0de0,      # tail_offset
        0,           # padding1
        0xc0000002,  # pkg_key_id (Vita debug key slot 2)
        0x0420,      # full_header_hmac_offset
    )

    # 11 metadata TLVs starting at 0x280 (0x150 bytes total, ending at 0x3d0)
    tlvs = (
        (0x01, struct.pack('>I', 0x00000002)),       # DRM type: free/debug
        (0x02, struct.pack('>I', 0x00000015)),       # Content type: PS Vita App
        (0x03, struct.pack('>I', 0x0000000e)),       # Package flags
        (0x04, struct.pack('>Q', 0x00019000)),       # Package size
        (0x05, struct.pack('>I', 0x19670100)),       # Package revision
        (0x08, struct.pack('>Q', 0x00000000)),       # Software revision
        (0x09, struct.pack('>Q', 0x00240000)),       # Install size
        (0x0d, struct.pack('>II', 0, 0x00b0) + bytes(32)),
        (0x0f, struct.pack('>II12xI', 0x0590, 0x0320, 0x01010101) + bytes(48)),
        (0x10, struct.pack('>IIIIQ', 0x0a30, 0x0060, 0xc2000000, 1, 0) + bytes(32)),
        (0x11, struct.pack('>I', 0x01720000) + bytes(36)),
    )
    pos = 0x280
    for tag, val in tlvs:
        struct.pack_into('>II', header, pos, tag, len(val))
        pos += 8
        header[pos:pos + len(val)] = val
        pos += len(val)
    if pos != 0x3d0:
        raise AssertionError(f'Internal head.bin TLV alignment error: {pos:#x}')

    header[0x100:0x110] = package_hash(bytes(header[:0x100]))
    header[0x410:0x420] = package_hash(bytes(header[0x280:0x3d0]))
    header[0x420:0x430] = package_hash(bytes(header[:0x420]))
    return bytes(header)


def patch_head_template(template: bytes, title_id: str, content_id: str | None = None) -> bytes:
    """Patch a supplied head.bin template with content_id and recomputed debug HMACs."""
    header = bytearray(template)
    if len(header) < 0x100:
        raise ValueError('package header template is truncated')
    cid = normalize_content_id(title_id, content_id)
    header[0x30:0x60] = cid.ljust(48, b'\0')
    length = struct.unpack_from('>I', header, 0xd0)[0]
    offset = struct.unpack_from('>I', header, 8)[0]
    info_length = struct.unpack_from('>I', header, 0x10)[0] - 64
    output = struct.unpack_from('>I', header, 0xd4)[0]
    total = struct.unpack_from('>I', header, 0xe8)[0]
    if min(info_length, length, total) < 0 or max(length + 16, offset + info_length, output + 16, total + 16) > len(header):
        raise ValueError('package header template offsets are invalid')
    header[length:length + 16] = package_hash(bytes(header[:length]))
    header[output:output + 16] = package_hash(bytes(header[offset:offset + info_length]))
    header[total:total + 16] = package_hash(bytes(header[:total]))
    return bytes(header)


def stage_package(
    source: Path,
    out_dir: Path,
    *,
    head_template: Path | None = None,
    promoter: Path | None = None,
    rebuild_head: bool = False,
    overwrite: bool = False,
) -> dict[str, object]:
    """Stage a .vpk or unpacked app folder into out_dir/package (+ optional promoter.bin)."""
    src = source.expanduser().resolve(strict=True)
    if out_dir.exists():
        if not overwrite:
            raise FileExistsError(f'Staging output already exists: {out_dir} (pass --force to overwrite)')
        if (out_dir / 'package').exists():
            shutil.rmtree(out_dir / 'package')
    else:
        out_dir.mkdir(parents=True, exist_ok=True)

    package = out_dir / 'package'
    if src.is_dir():
        files = copy_unpacked_app(src, package)
    else:
        files = extract_vpk(src, package)

    sfo_entries = parse_sfo(package / 'sce_sys/param.sfo')
    title_id = sfo_entries.get('TITLE_ID')
    if not isinstance(title_id, str) or not TITLE_ID_RE.fullmatch(title_id):
        raise ValueError(f'{package / "sce_sys/param.sfo"}: invalid or missing TITLE_ID {title_id!r}')
    raw_cid = sfo_entries.get('CONTENT_ID')
    content_id = raw_cid if isinstance(raw_cid, str) and raw_cid else None
    effective_cid = normalize_content_id(title_id, content_id).decode('ascii')

    metadata = package / 'sce_sys/package'
    head_path = metadata / 'head.bin'
    if head_path.is_file() and not rebuild_head and head_template is None:
        head_source = 'existing'
    elif head_template is not None:
        metadata.mkdir(parents=True, exist_ok=True)
        head_path.write_bytes(patch_head_template(head_template.read_bytes(), title_id, content_id))
        head_source = 'template'
    else:
        metadata.mkdir(parents=True, exist_ok=True)
        head_path.write_bytes(build_head_bin(title_id, content_id))
        head_source = 'synthesized'

    staged_promoter = None
    if promoter is not None:
        staged_promoter = out_dir / 'promoter.bin'
        shutil.copy2(promoter, staged_promoter)

    title = sfo_entries.get('TITLE') or sfo_entries.get('STITLE') or ''
    return {
        'out': str(out_dir.resolve()),
        'package': str(package.resolve()),
        'title_id': title_id,
        'content_id': effective_cid,
        'title': title if isinstance(title, str) else '',
        'files': len(files),
        'head_source': head_source,
        'promoter': str(staged_promoter.resolve()) if staged_promoter is not None else None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--vpk', type=Path, required=True,
                        help='path to a .vpk archive or an unpacked Vita app directory')
    parser.add_argument('--head-template', type=Path,
                        help='optional head.bin template to patch (omit to synthesize clean-room head.bin)')
    parser.add_argument('--promoter', type=Path,
                        help='optional path to compiled promoter.bin to copy into --out')
    parser.add_argument('--rebuild-head', action='store_true',
                        help='overwrite any sce_sys/package/head.bin already present in the VPK')
    parser.add_argument('--force', action='store_true',
                        help='allow staging into an existing --out directory')
    parser.add_argument('--out', type=Path, required=True, help='output host0 staging directory')
    args = parser.parse_args(argv)
    try:
        info = stage_package(
            args.vpk,
            args.out,
            head_template=args.head_template,
            promoter=args.promoter,
            rebuild_head=args.rebuild_head,
            overwrite=args.force,
        )
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        parser.error(str(error))
    print(info['out'])
    return 0


if __name__ == '__main__':
    sys.exit(main())
