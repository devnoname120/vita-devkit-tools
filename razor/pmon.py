"""Sony GPU trace container as emitted by SceRazorHud and SceGpuEs4CoreDump.

the reference GPU analyzer 3.60.0.5: 101CEE80 validates PMON/QMON, 101CE460
selects the saved bytes, 101CE4A0 maps the eight SGX windows per core, and
101CDDF0 reads the optional v3 footer. The SDK writes a wrapped buffer in
chronological order, starting at the write pointer.
"""
import struct

from metrics import GROUPS, LIVE_GROUPS
from pa import BLOCK_BYTES


HEADER = struct.Struct('<12I2H16I16I11I')
CLOCK = struct.Struct('<4s3I')
FOOTER = struct.Struct('<II')
TARGET_INFO = struct.Struct('<I32s4I')
FOOTER_NAMESPACE = 0x1c2b00
FOOTER_SIZES = {0: 0, 1: 0, 2: 4, 3: 32, 4: 12, 5: 12, 6: 4, 7: TARGET_INFO.size, 8: 288}


def read_footer(data, offset, metadata):
    chunks = []
    seen = set()
    while offset < len(data):
        if len(data) - offset < FOOTER.size:
            raise ValueError('Truncated PMON footer header')
        tag, size = FOOTER.unpack_from(data, offset)
        if tag & 0xffff00 != FOOTER_NAMESPACE or not FOOTER.size <= size <= len(data) - offset:
            raise ValueError(f'Invalid PMON footer chunk at {offset:#x}')
        kind = tag & 0xff
        payload = data[offset + FOOTER.size:offset + size]
        chunks.append(dict(tag=tag, offset=offset, bytes=size))
        offset += size
        if kind in FOOTER_SIZES:
            if kind in seen or len(payload) != FOOTER_SIZES[kind]:
                raise ValueError(f'Invalid or repeated PMON footer chunk {kind:#x}')
            seen.add(kind)
        if kind == 1:
            if offset != len(data):
                raise ValueError('Bytes after PMON footer terminator')
            break
        if kind == 2:
            metadata['soc_revision'], = struct.unpack('<I', payload)
        elif kind == 3:
            keys = ('gpu_hz', 'gpu_other_hz', 'gpu_xbar_hz', 'arm_hz', 'timebase_hz',
                    'system_hz', 'bus_hz', 'wireless_state')
            metadata['gpu_info'] = dict(zip(keys, struct.unpack('<8I', payload)))
        elif kind == 4:
            build, major, minor, revision, _ = struct.unpack('<I4H', payload)
            metadata['driver_version'] = dict(build=build, major=major, minor=minor, revision=revision)
        elif kind == 5:
            metadata['capture_time'] = list(struct.unpack('<6H', payload))
        elif kind == 6:
            metadata['core_count_word'], = struct.unpack('<I', payload)
        elif kind == 7:
            # SceRazorHud writes the capturing process's name and SDK build
            # using the process APIs, followed by the libgxm debug flag and
            # the two sizes supplied by libgxm's parameter-buffer callback.
            pid, name, sdk_version, libgxm_build, buffer_size, reserved_size = TARGET_INFO.unpack(payload)
            metadata['target_info'] = dict(
                pid=pid, process_name=name.split(b'\0', 1)[0].decode('utf-8', errors='replace'),
                sdk_version=sdk_version,
                libgxm_build={1: 'release', 2: 'debug'}.get(libgxm_build),
                libgxm_build_id=libgxm_build,
                parameter_buffer_bytes=buffer_size, parameter_buffer_reserved_bytes=reserved_size,
            )
            metadata['target_info_raw'] = payload.hex()
        elif kind == 8:
            ids = struct.unpack_from('<8I', payload)
            metadata['process_names'] = [
                dict(pid=pid, name=bytes(payload[32 + i * 32:64 + i * 32])
                     .split(b'\0', 1)[0].decode('utf-8', errors='replace'))
                for i, pid in enumerate(ids)]
    return chunks, 1 in seen


def identify_group(windows, counts_a, counts_b):
    if any(window != windows[0] for window in windows[1:]):
        return 'custom', None
    groups, starts = windows[0]
    for domain, table in (('trace', GROUPS), ('live', LIVE_GROUPS)):
        for group in table:
            if (group['hw_groups'] == groups and group['hw_bits'] == starts
                    and counts_a == [group['selects_a']] * 4
                    and counts_b == [group['selects_b']] * 4):
                return domain, group['id']
    return 'custom', None


def sdk_version_caption(version):
    return f'SDK {version >> 24:x}.{(version >> 12) & 0xfff:03x}    [0x{version:08x}]'


def capture_overview(config, metadata, *, source=None, archive=None, pids=()):
    """Project the native trace, DevKit and active process summary fields."""
    archive = archive or {}
    sdk = metadata['sdk_version']
    size = metadata['trace_size']
    counted = metadata['counted_period']
    categories = ('Low', 'Medium', 'High')
    # the reference GPU analyzer 101D4460 and 101D4420 use the raw PMON size
    # word and counted period. The DevKit caption at 101EF6F0 uses QMON.
    sizes = (4, 16, 64) if sdk < 0x01500000 else (8, 32, 96)
    group, domain = config['group'], config['domain']
    group_name = (GROUPS if domain == 'trace' else LIVE_GROUPS)[group]['name'] if group is not None else None
    names = {row['pid']: row['name'] or None for row in reversed(metadata.get('process_names', ()))}
    owner = metadata.get('target_info')
    processes = []
    for pid in sorted(pids):
        row = dict(pid=pid, process_name=names.get(pid))
        if owner is not None and pid == owner['pid']:
            row.update(owner, sdk_version_caption=sdk_version_caption(owner['sdk_version']),
                       gpu_clock_mode='Normal' if metadata['qmon_gpu_hz'] == 111_000_000 else 'High')
        processes.append(row)
    return dict(
        file=str(source) if source is not None else None,
        metric_group=dict(domain=domain, id=group, name=group_name,
                          caption=f'M{group}: {group_name}' if domain == 'trace' else 'Mx: Custom'),
        trace_size=dict(bytes=size, caption=dict(zip(sizes, categories)).get(size >> 20, 'Custom')),
        trace_rate=dict(counted_period_ticks=counted,
                        caption={3330: 'Low', 999: 'Medium', 333: 'High'}.get(counted, 'Custom')),
        archive_time=archive.get('CaptureFileCreationTime'), target_capture_time=metadata.get('capture_time'),
        capture_user=archive.get('UserName'), capture_host=archive.get('ComputerName'),
        system_software=dict(version=sdk, caption=sdk_version_caption(sdk)), processes=processes,
    )


def read_pmon(data):
    """Return capture configuration, footer metadata, and native packet bytes."""
    data = memoryview(data)
    if len(data) < HEADER.size + CLOCK.size:
        raise ValueError('Truncated PMON/QMON header')
    (magic, header_size, trace_size, version, state, position, buffers, trace_control,
     base, capacity, limit, mode, sampled_period, counted_period, *words) = HEADER.unpack_from(data)
    if magic != int.from_bytes(b'PMON', 'little') or header_size != HEADER.size:
        raise ValueError('Invalid PMON header')
    if version not in (0x10002, 0x10003):
        raise ValueError(f'Unsupported PMON version {version:#x}')
    if buffers != 1 or mode not in (1, 2, 3):
        raise ValueError(f'Unsupported PMON buffer count or GPU mode ({buffers}, {mode})')
    clock_magic, clock_size, sdk_version, qmon_gpu_hz = CLOCK.unpack_from(data, header_size)
    if clock_magic != b'QMON' or clock_size != CLOCK.size:
        raise ValueError('Invalid PMON clock record')

    # Native readers use the primary buffer's capacity on wrap and the write
    # offset otherwise. The file body is already rotated by the target writer.
    written = position - base
    if not 0 <= written <= capacity:
        raise ValueError('PMON write pointer falls outside the capture buffer')
    wrapped = bool(state & 8)
    used = capacity if wrapped else written
    start = header_size + clock_size
    end = start + used
    if end > len(data):
        raise ValueError('Truncated PMON PA buffer')
    metadata = dict(version=version, sdk_version=sdk_version, flags=state,
                    buffer_address=base, write_offset=written, buffer_limit=limit,
                    trace_control=trace_control, trace_size=trace_size, wrapped=wrapped,
                    counted_period=counted_period, sampled_period=sampled_period,
                    qmon_gpu_hz=qmon_gpu_hz, partial_block_bytes=used % BLOCK_BYTES)
    footer, ended = read_footer(data, end, metadata) if version == 0x10003 else ([], False)
    if version == 0x10002 and end != len(data):
        raise ValueError('Unexpected bytes after the PMON v2 PA buffer')
    metadata['footer'] = footer
    metadata['footer_ended'] = ended
    counts_a, counts_b = words[:4], words[4:8]
    windows = []
    for core in range(4):
        selector_words = words[16 + core:32:4]
        selectors = [word >> shift & 0xffff for word in selector_words for shift in (0, 16)]
        windows.append(([part & 0xff for part in selectors], [part >> 8 for part in selectors]))
    domain, group = identify_group(windows, counts_a, counts_b)
    gpu_info = metadata.get('gpu_info', {})
    # The official v2 reader uses the Vita PA's 333 MHz clock. Later captures
    # can override it in the GPU-info footer.
    pa_hz = gpu_info.get('timebase_hz') or 333_000_000
    gpu_hz = gpu_info.get('gpu_hz') or qmon_gpu_hz
    if gpu_hz == 166_000_000:
        gpu_hz = 166_500_000
    if not 0 < gpu_hz <= 1_000_000_000 or not 0 < pa_hz <= 1_000_000_000:
        raise ValueError('Invalid PMON clock frequency')
    config = dict(version=version, domain=domain, group=group, mode=mode,
                  period=counted_period if mode & 2 else sampled_period,
                  sampled_period=sampled_period if mode & 1 else counted_period,
                  trace_bytes=capacity, pa_hz=pa_hz, pa_mhz=pa_hz / 1_000_000,
                  gpu_hz=gpu_hz, gpu_mhz=gpu_hz / 1_000_000,
                  selects_a=counts_a, selects_b=counts_b,
                  hw_selectors=[dict(groups=groups, bits=starts) for groups, starts in windows],
                  gpu_sample_config=words[8:16])
    return config, metadata, data[start:end - used % BLOCK_BYTES]
