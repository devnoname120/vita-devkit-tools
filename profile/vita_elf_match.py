"""Match a symbol-bearing packaged Vita ELF to loaded module metadata."""
from hashlib import sha256
import re
import struct

from elf32 import Elf


def module_basename(path):
    return re.split(r'[/\\:]', path)[-1]


def elf_candidates(module, paths):
    stems = []
    for label in (module.get('path', ''), module['name']):
        name = module_basename(label)
        if name not in ('', '.', '..'):
            stems.append(re.sub(r'\.(?:elf|velf|self|suprx|uprx|bin)$', '', name, flags=re.IGNORECASE))
    names = tuple(dict.fromkeys(stem + suffix for stem in stems for suffix in ('.velf', '.elf')))
    for root in paths:
        if root.is_dir():
            yield from (root / name for name in names)
        elif root.is_file():
            yield root


def match_loaded_velf(path, module):
    fingerprint = module.get('fingerprint')
    if not fingerprint:
        return None
    try:
        with path.open('rb') as stream:
            header = stream.read(18)
        if len(header) != 18:
            return None
        kind, = struct.unpack_from('<H', header, 16)
        if kind not in (0xfe00, 0xfe04):
            return None
        elf = Elf(path, kind)
    except (OSError, ValueError):
        return None
    digest = sha256(elf.data).digest()
    # vita-make-fself writes this module NID into the packaged binary.
    nid = int.from_bytes(sha256(digest).digest()[:4], 'big')
    if fingerprint != nid or len(elf.loads) != len(module['segments']):
        return None
    info = elf.sections.get('.sceModuleInfo.rodata')
    if info is None or info.kind != 1 or info.size < 32:
        return None
    name = elf.extent(info.offset + 4, 28, 'Vita module name').partition(b'\0')[0]
    if name.decode('utf-8', 'replace') != module['name']:
        return None
    mappings = tuple(zip(elf.loads, module['segments']))
    if any(segment.memsz != wire['size'] or (segment.flags & 7) != (wire['permissions'] & 7)
           or not 0 <= wire['address'] <= (1 << 32) - wire['size'] for segment, wire in mappings):
        return None
    return elf, digest, mappings
