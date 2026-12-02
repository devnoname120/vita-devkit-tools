"""Names for SCE, DBGP, RDRFP, and VCP result codes, for error messages.

    from error_names import describe
    print(f'sceIoOpen: {describe(result)}')   # 0x80010002 (SCE_ERROR_ERRNO_ENOENT)

The SCE names come from sce_error_codes.json, which gen_error_names.py builds
from the `#define`s in shoui's clean-room psp2 sources (0x80xxxxxx values only).
Protocol-specific codes (DBGP, RDRFP, VCP) are named only when the matching flag
is passed (dbgp=True, rdrfp=True, vcp=True).
"""
from functools import lru_cache
import json
from pathlib import Path

# What each DBGP result means, from deci4p_sdbgp/sdbgp_internal.h (SDBGP_RESULT_*)
# and the checks in deci4p_dbgp/check.c that return them.
DBGP_MEANINGS = {
    1: 'invalid request',
    3: 'already set',
    7: 'illegal value',
    8: 'command not supported',
    9: 'packet too short',
    10: 'packet too large',
    0x20011: 'process not found',
    0x20012: 'thread not found',
    0x20013: 'module not found',
    0x20020: 'illegal register',
    0x20022: 'register not writable',
    0x20030: 'illegal address',
    0x20031: 'illegal access size',
    0x20040: 'hardware watchpoint not owned',
    0x20041: 'hardware watchpoint in use',
    0x20045: 'hardware breakpoint in use',
    0x20046: 'software breakpoint not found',
    0x20047: 'software breakpoints full',
    0x20050: 'process not suspended',
    0x20051: 'process not attached',
    0x20052: 'already attached',
    0x20055: 'size not a multiple of 1 MiB',
    0x20056: 'process suspended',
    0x20057: 'some threads failed to resume',
    0x20060: 'thread not explicitly suspended',
    0x20061: 'thread already explicitly suspended',
    0x20070: 'address overflow',
    0x200d0: 'illegal file descriptor',
}

# RDRFP result codes (0x12000 + eRDRFPErrorCodes, from deci4p_rdrfp/rdrfp_fs_cmds.c).
RDRFP_ERRORS = {
    0x12002: 'RDRFP_ERROR_ENOENT',
    0x12005: 'RDRFP_ERROR_EIO',
    0x12009: 'RDRFP_ERROR_EBADF',
    0x1200c: 'RDRFP_ERROR_ENOMEM',
    0x1200d: 'RDRFP_ERROR_EACCES',
    0x12010: 'RDRFP_ERROR_EBUSY',
    0x12011: 'RDRFP_ERROR_EEXIST',
    0x12012: 'RDRFP_ERROR_EXDEV',
    0x12014: 'RDRFP_ERROR_ENOTDIR',
    0x12015: 'RDRFP_ERROR_EISDIR',
    0x12016: 'RDRFP_ERROR_EINVAL',
    0x12018: 'RDRFP_ERROR_EMFILE',
    0x1201c: 'RDRFP_ERROR_ENOSPC',
    0x1201e: 'RDRFP_ERROR_EROFS',
    0x12024: 'RDRFP_ERROR_ENAMETOOLONG',
    0x12027: 'RDRFP_ERROR_ENOTEMPTY',
    0x120c0: 'RDRFP_ERROR_ENOTSUP',
}

# VCP result codes (from deci4p_vcp/vcp.c).
VCP_ERRORS = {
    8: 'VCP_ERROR_COMMAND',
    0x2b001: 'VCP_RESULT_RANGE',
    0x2b002: 'VCP_RESULT_NO_FRAME',
    0x2b011: 'VCP_RESULT_BUSY',
}


@lru_cache(maxsize=1)
def _tables():
    raw = json.loads(Path(__file__).with_name('sce_error_codes.json').read_text(encoding='utf-8'))
    sce, dbgp = {}, {}
    for key, names in raw.items():
        code = int(key, 16)
        (sce if code & 0x80000000 else dbgp)[code] = names
    return sce, dbgp


def names(code, dbgp=False, *, rdrfp=False, vcp=False):
    """Every source name for CODE (SCE_ names first); [] when unknown.

    SCE codes (0x80xxxxxx) are always looked up; protocol-specific results only
    when their corresponding flag is True.
    """
    sce, dbgp_names = _tables()
    code &= 0xffffffff
    if code in sce:
        return list(sce[code])
    found = []
    if dbgp:
        found.extend(dbgp_names.get(code, ()))
    if rdrfp and code in RDRFP_ERRORS:
        found.append(RDRFP_ERRORS[code])
    if vcp and code in VCP_ERRORS:
        found.append(VCP_ERRORS[code])
    return found


def name(code, dbgp=False, *, rdrfp=False, vcp=False):
    """CODE's name, e.g. SCE_KERNEL_ERROR_ILLEGAL_THREAD_ID, or None.

    With dbgp=True, CODE is a DBGP result: its SDBGP_RESULT_ name, else what it
    means ('module not found') for results the checks return without a name.
    """
    found = names(code, dbgp, rdrfp=rdrfp, vcp=vcp)
    if found:
        return found[0]
    if dbgp:
        return DBGP_MEANINGS.get(code & 0xffffffff)
    return None


def describe(code, dbgp=False, *, rdrfp=False, vcp=False):
    """'0x80010002 (SCE_ERROR_ERRNO_ENOENT)', or the bare hex when unknown.

    DBGP results read '0x20011 (SDBGP_RESULT_ILLEGAL_PROCESS_ID: process not found)'.
    """
    code &= 0xffffffff
    text = f'{code:#010x}' if code & 0x80000000 else f'{code:#x}'
    label = name(code, dbgp, rdrfp=rdrfp, vcp=vcp)
    if dbgp:
        meaning = DBGP_MEANINGS.get(code)
        if meaning and label != meaning:
            label = f'{label}: {meaning}'
    return f'{text} ({label})' if label else text
