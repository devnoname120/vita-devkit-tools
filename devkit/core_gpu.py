"""Read the GPU crash-note envelope and ordered lockup history from a saved core."""

import struct


SNAPSHOT = struct.Struct('<3I6H9I')
ACTIVITY = struct.Struct('<3I')
HISTORY = struct.Struct('<4I')
PROCESS = struct.Struct('<II32s')
RECORD = struct.Struct('<4IQ')
RING_CAPACITY = 8
PROCESS_SIZE = PROCESS.size + (RING_CAPACITY + 1) * RECORD.size
HISTORY_SIZE = HISTORY.size + RING_CAPACITY * PROCESS_SIZE
MAX_ACTIVITY_BYTES = 4096


def gpu_snapshot(data):
    if len(data) < SNAPSHOT.size or len(data) % 4:
        raise ValueError('Truncated or unaligned GPU_INFO')
    (version, snapshot_version, flags, year, month, day, hour, minute, second, microsecond,
     soc, clock_second, clock_first, crossbar, cores, master, per_core, indexed) = SNAPSHOT.unpack_from(data)
    if version != 5:
        raise ValueError('Unsupported GPU_INFO version')
    # A failed firmware snapshot copy can leave the entire payload zeroed.
    if not any(data[4:]):
        return dict(version=version, size=len(data), snapshot_present=False)
    register_end = SNAPSHOT.size + 4 * (2 * master + (1 + cores) * (per_core + indexed))
    if cores == 0 or register_end > len(data):
        raise ValueError('GPU_INFO register tables exceed the saved note')
    return dict(
        version=version, size=len(data), snapshot_present=True, snapshot_version=snapshot_version,
        capture_flags=flags, soc_revision=soc, core_count=cores,
        local_time=dict(year=year, month=month, day=day, hour=hour, minute=minute,
                        second=second, microsecond=microsecond),
        clock_words=dict(first=clock_first, second=clock_second, crossbar=crossbar),
        register_counts=dict(master=master, per_core=per_core, indexed=indexed),
        trailing_bytes=len(data) - register_end,
    )


def lockup_record(data, offset):
    second, reason, first, detail, ticks = RECORD.unpack_from(data, offset)
    return dict(ticks_us=ticks, reason=reason, analysis_detail=detail,
                frame_info_first=first, frame_info_second=second)


def gpu_activity(data):
    if len(data) < ACTIVITY.size:
        raise ValueError('Truncated GPU_ACT_INFO header')
    version, recovery_count, reported = ACTIVITY.unpack_from(data)
    if version != 8:
        raise ValueError('Unsupported GPU_ACT_INFO version')
    saved = min(reported, MAX_ACTIVITY_BYTES)
    end = ACTIVITY.size + saved
    if not end <= len(data) <= ((end + 3) & ~3):
        raise ValueError('GPU_ACT_INFO payload extent disagrees with the saved note')
    info = dict(version=version, size=len(data), recovery_count=recovery_count,
                reported_bytes=reported, saved_bytes=saved, truncated=saved < reported, history=None)
    payload = memoryview(data)[ACTIVITY.size:end]
    if not any(payload):
        return info
    if len(payload) != HISTORY_SIZE or HISTORY.unpack_from(payload)[0] != 0x65:
        info['payload_hex'] = payload.hex()
        return info
    history_version, count, declared_size, _ = HISTORY.unpack_from(payload)
    if declared_size != HISTORY_SIZE:
        raise ValueError('GPU lockup history size field disagrees with its payload')
    processes = []
    # The firmware has already linearized both rings. Only the retained
    # prefixes contain current rows, even when retired slots are nonzero.
    first_process = max(0, count - RING_CAPACITY)
    for index in range(first_process, count):
        at = HISTORY.size + (index - first_process) * PROCESS_SIZE
        record_count, pid, name_bytes = PROCESS.unpack_from(payload, at)
        first_at = at + PROCESS.size
        recent_at = first_at + RECORD.size
        first_recent = max(0, record_count - RING_CAPACITY)
        recent = [dict(index=i, **lockup_record(payload, recent_at + (i - first_recent) * RECORD.size))
                  for i in range(first_recent, record_count)]
        processes.append(dict(index=index, pid=pid, name=name_bytes.split(b'\0', 1)[0].decode('utf-8', 'replace'),
                              record_count=record_count,
                              first_record=lockup_record(payload, first_at) if record_count else None,
                              records=recent))
    info['history'] = dict(version=history_version, process_count=count, processes=processes)
    return info
