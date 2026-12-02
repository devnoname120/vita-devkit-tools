"""Pure wire helpers for the SDK's native cpupd workflow."""

import struct

from deci4p_host import (LOADP_PATH_MAX, LOADP_REPORT_PROCESS_LOADING, PROTOCOL_DCMP, PROTOCOL_LOADP,
                         loadp_create_process)
from deci4p_wire import WORD, read_string
from title_lifecycle import DCMP_PROGRESS, process_load_info
from tm_network import TSMP, TSMP_HEADER


UPDATER_LOAD_TIMEOUT = 30.0
UPDATER_STATUS_TIMEOUT = 900.0


def system_update_launch(worker_path, pup_path):
    """Build the stock AppMgr LOADP request for a staged SDK worker and its PUP."""
    for path in (worker_path, pup_path):
        if (not isinstance(path, str) or not path.startswith('host0:')
                or not path[6:].strip('/\\') or '\0' in path):
            raise ValueError('The updater worker and PUP must be staged under host0:')
        if len(path.encode('utf-8')) + 1 > LOADP_PATH_MAX:
            raise ValueError('The updater host0 path exceeds the native LOADP limit')
    request = bytearray(loadp_create_process(worker_path, (pup_path,), flags=LOADP_REPORT_PROCESS_LOADING))
    # The updater serializer writes the nominal values even though the
    # priority and stack override attribute bits are both clear.
    struct.pack_into('<II', request, 12, 64, 0x10000)
    return bytes(request)


def system_update_notice(protocol, payload, *, unit):
    """Read the original updater notices from the selected native session."""
    if protocol == TSMP and payload[:2] == b'\x06\x00':
        if len(payload) < TSMP_HEADER.size + WORD.size:
            return None
        _, _, _, observed, _ = TSMP_HEADER.unpack_from(payload)
        if observed != unit:
            return None
        flags, = WORD.unpack_from(payload, TSMP_HEADER.size)
        return dict(kind='unit_attached' if flags & 1 else 'unit_detached', unit=observed, flags=flags)
    if protocol == PROTOCOL_DCMP and payload[:2] == b'\x02\x09':
        if len(payload) < DCMP_PROGRESS.size:
            return None
        _, _, _, status, value, length = DCMP_PROGRESS.unpack_from(payload)
        start = DCMP_PROGRESS.size
        if not 0 < length <= len(payload) - start:
            return None
        message = payload[start:start + length].partition(b'\0')[0].decode('utf-8', errors='replace')
        return dict(kind='updater_status', status=status, value=value, message=message)
    if protocol != PROTOCOL_LOADP or len(payload) < 8 or payload[0] != 0:
        return None
    opcode = payload[1]
    if opcode == 1:
        result, = WORD.unpack_from(payload, 4)
        if result:
            return dict(kind='load_reply', result=result)
        try:
            info = process_load_info(payload)
        except (ValueError, struct.error):
            raise ValueError('Invalid updater LOADP success reply') from None
        return dict(kind='load_reply', result=0, pid=info['pid'], path=info['path'])
    if opcode == 0x83:
        progress, = WORD.unpack_from(payload, 4)
        try:
            path, _ = read_string(payload, 8)
        except ValueError:
            return None
        return dict(kind='process_loading', progress=progress, path=path)
    if opcode == 0x81 and len(payload) >= 12:
        pid, exit_code = struct.unpack_from('<II', payload, 4)
        return dict(kind='process_exit', pid=pid, exit_code=exit_code)
    return None
