"""Read the serialized metadata and runtime code in a PSP2 2WAR footer."""
from bisect import bisect_right
from collections import defaultdict
import hashlib
from itertools import accumulate
import struct


CODE_ARM, CODE_THUMB, CODE_DATA = 1, 2, 3
FILETIME_EPOCH = 116444736000000000
SCREENSHOT_BGRA, SCREENSHOT_RGBA = 1, 2
EMPTY_SCREENSHOT = (SCREENSHOT_BGRA, 0, 0, b'')
SCREENSHOT_HEADER = struct.Struct('<4sIIQQI')
ARM_TRACE_FIELDS = ('etmcr', 'mode', 'timestamp_period', 'counter_period')
ARM_TRACE_DEFAULTS = {'pft': (0x10001000, 5, 0xffff, 0), 'pc-sample': (0, 6, 0, 1000)}


def arm_configuration(value):
    control, timestamp_period, counter_period = (int(part, 0) for part in value.split(':'))
    if not 0 <= control <= 0xffffffff:
        raise ValueError('ARM control must fit an unsigned 32-bit word')
    if not all(0 <= period <= 0xffff for period in (timestamp_period, counter_period)):
        raise ValueError('ARM trace periods must fit unsigned 16-bit words')
    return control, timestamp_period, counter_period


def arm_trace_configuration(mode, settings=None):
    default = ARM_TRACE_DEFAULTS[mode]
    if settings is None:
        return dict(zip(ARM_TRACE_FIELDS, default))
    control, timestamp_period, counter_period = settings
    return dict(zip(ARM_TRACE_FIELDS, (control, default[1], timestamp_period, counter_period)))


def sampling_time_metadata(timebase, span, source):
    interval = None
    if span is not None and span[0] < span[1]:
        start, stop = span
        interval = dict(start_ticks=start, stop_ticks=stop, duration_ticks=stop - start, source=source,
                        start_pa_ticks=timebase + start if timebase is not None else None,
                        stop_pa_ticks=timebase + stop if timebase is not None else None)
    return dict(pa_timebase_ticks=timebase, recorded_pa_interval=interval)


class Archive:
    def __init__(self, data, begin, end=None):
        self.data = data
        self.position = begin
        self.end = len(data) if end is None else end
        if not 0 <= begin <= self.end <= len(data):
            raise ValueError('Invalid CPU trace metadata extent')

    def skip(self, size):
        offset = self.position
        if not 0 <= size <= self.end - offset:
            raise ValueError(f'Truncated CPU trace metadata at {offset:#x}')
        self.position += size
        return offset

    def unpack(self, layout):
        fmt = struct.Struct('<' + layout)
        return fmt.unpack_from(self.data, self.skip(fmt.size))

    def u32(self):
        return self.unpack('I')[0]

    def format(self, name, version):
        if self.unpack('4sI') != (name, version):
            raise ValueError(f'Expected CPU trace metadata {name.decode()} version {version}')

    def string(self):
        size = self.u32()
        if size % 2:
            raise ValueError('Invalid CPU trace UTF-16 string length')
        start = self.skip(size)
        return self.data[start:start + size].decode('utf-16-le')

    def items(self, minimum_size):
        count = self.u32()
        if count > (self.end - self.position) // minimum_size:
            raise ValueError('CPU trace metadata array exceeds its extent')
        return range(count)


def read_code(footer):
    record_size = footer.u32()
    end = footer.position + record_size
    code = Archive(footer.data, footer.skip(record_size), end)
    regions = list(code_records(code))
    if code.position != end:
        raise ValueError('Trailing bytes in recorded CPU code')
    return regions


def code_records(archive):
    for _ in archive.items(1):
        present, = archive.unpack('B')
        if not present:
            continue
        archive.format(b'CODE', 1)
        kind, flags, address, size = archive.unpack('IIQI')
        start = archive.skip(size)
        if address + size > 1 << 32:
            raise ValueError('Recorded ARM code exceeds the address space')
        if size:
            digest = hashlib.sha256(memoryview(archive.data)[start:start + size]).hexdigest()
            yield dict(kind=kind, flags=flags, address=address, bytes=size,
                       file_offset=start, sha256=digest)


def saved_module_mappings(data):
    """Read the untimestamped runtime mapping list (MODI versions 1 and 2)."""
    archive = Archive(data, 0)
    mappings = []
    for _ in archive.items(56):
        magic, version, identifier = archive.unpack('4sIQ')
        if magic != b'MODI' or version not in (1, 2):
            raise ValueError('Expected MODI version 1 or 2 in CPU module mappings')
        name, *paths = (archive.string() for _ in range(3))
        base, = archive.unpack('Q')
        segments = []
        for _ in archive.items(17):
            segment, address, size, attributes = archive.unpack('IQIB')
            segments.append(dict(segment=segment, address=address, bytes=size, attributes=attributes))
        identity, = archive.unpack('20s')
        extension = archive.unpack('H')[0] if version == 2 else None
        mappings.append(dict(version=version, id=identifier, name=name, paths=paths, base=base,
                             segments=segments, identity=identity.hex(), extension=extension))
    if archive.position != archive.end:
        raise ValueError('Trailing bytes in CPU module mappings')
    return mappings


def saved_loaded_modules(data):
    """Read references to EXEM images in the run's loaded module list."""
    archive = Archive(data, 0)
    references = []
    for _ in archive.items(20):
        archive.format(b'LDMI', 1)
        identifier, word = archive.unpack('QI')
        references.append(dict(id=identifier, word=word))
    if archive.position != archive.end:
        raise ValueError('Trailing bytes in loaded CPU module references')
    return references


def module_range_overlaps(modules):
    ranges = sorted((region['address'], region['address'] + region['bytes'], module)
                    for module, regions in modules for region in regions if region['bytes'])
    overlaps = []
    for index, (_, stop, module) in enumerate(ranges):
        for following in range(index + 1, len(ranges)):
            other_start, other_stop, other_module = ranges[following]
            if other_start >= stop:
                break
            overlaps.append(dict(start=other_start, stop=min(stop, other_stop), ids=[module, other_module]))
    return overlaps


def executable_symbol_owners(images):
    """Resolve each EXEM symbol against executable regions before exporting by address."""
    candidates, spans = defaultdict(dict), []
    for index, image in enumerate(images):
        for address, name, size in image['symbols']:
            # Aliases belonging to the same image share one schema address.
            candidates[address].setdefault(index, (name, size))
        spans.extend((row['address'], row['address'] + row['bytes'], index)
                     for row in image['regions'] if row['bytes'])
    spans.sort()
    starts = [start for start, _, _ in spans]
    ends = list(accumulate((stop for _, stop, _ in spans), max))
    for address, owners in candidates.items():
        upper = bisect_right(starts, address)
        lower = bisect_right(ends, address, hi=upper)
        mapped = {index for _, stop, index in spans[lower:upper] if address < stop}
        if len(mapped) == 1:
            # A symbol-only catalog cannot claim an address mapped to a
            # different recorded image, even if that image has no symbol.
            index, = mapped
            if index in owners:
                yield index, address, *owners[index]
        elif not mapped and len(owners) == 1:
            # Some native EXEM catalogs retain symbols without body bytes.
            index, = owners
            yield index, address, *owners[index]


def saved_executable(data, *, header_only=False):
    """Read a PSP2Razor EXEM4 executable and its address-based function catalog."""
    archive = Archive(data, 0)
    if not archive.unpack('B')[0]:
        return None
    archive.skip(16)  # Class identifier.
    if archive.unpack('4sI') != (b'EXEM', 4):
        if header_only:
            return None
        raise ValueError('Expected CPU trace metadata EXEM version 4')
    modified, = archive.unpack('Q')
    archive.skip(16)  # Executable class.
    module_id, = archive.unpack('Q')
    archive.skip(archive.u32())  # Build identity.
    archive.skip(12)
    name, path, process = (archive.string() for _ in range(3))
    major, minor = archive.unpack('BB')
    # PSP2Razor 102C1090, 102C13F0 and 102C1410 export these saved fields.
    header = dict(name=name, path=path, process=process, id=module_id,
                  module_time=max(0, (modified - FILETIME_EPOCH) // 10_000_000),
                  prx_version=major << 8 | minor)
    if header_only:
        return header
    instruction_ranges = []
    for _ in archive.items(1):
        if archive.unpack('B')[0]:
            instruction_ranges.append(archive.unpack('QII'))
    regions = [region for region in code_records(archive) if region['flags'] & 1]
    sources = ['']  # EXEM v4 indexes files from 1. Zero means no file.
    for _ in archive.items(9):
        length = archive.u32()
        start = archive.skip(length)
        sources.append(data[start:start + length].decode('utf-8', errors='replace'))
        archive.skip(5)
    symbols = []
    function_files, lines = {}, []
    for _ in archive.items(37):
        length = archive.u32()
        offset = archive.skip(length)
        label = data[offset:offset + length].decode('utf-8', errors='replace')
        # PSP2Razor 10062F60 reads the source index immediately after the
        # 64-bit field that follows the function size.
        address, size, _, file_id, _, _, count = archive.unpack('QIQIIBI')
        if file_id >= len(sources) or count > (archive.end - archive.position) // 16:
            raise ValueError('Invalid EXEM function source table')
        entry = address & ~1
        if address < 1 << 32 and label:
            symbols.append((entry, label, size))
            if file_id:
                function_files.setdefault(entry, sources[file_id])
        # PSP2Razor 10062F60 maps each absolute address through its EXEM source index.
        for _ in range(count):
            line, line_address, file_id = archive.unpack('iQI')
            if file_id >= len(sources):
                raise ValueError('Invalid EXEM source-line file index')
            if address < 1 << 32 and label and line > 0 and line_address < 1 << 32 and file_id:
                function_files.setdefault(entry, sources[file_id])
                lines.append((entry, line_address, line, sources[file_id]))
    return dict(header, regions=regions, instruction_ranges=instruction_ranges, symbols=symbols,
                sources=sources[1:], function_files=function_files, lines=lines)


def capture_options(footer):
    # PSP2Razor 10193040 / 10192E50, the PSCO5/COPT3 serializers.
    footer.format(b'PSCO', 5)
    footer.format(b'COPT', 3)
    footer.skip(4)
    for _ in footer.items(4):
        footer.string()
    footer.skip(1)
    for _ in footer.items(4):
        footer.string()
    footer.skip(26)


def capture_info(footer):
    # PSP2Razor 10192EC0 / 10194660, also used by the RZR CPU-info chapter.
    start = footer.position
    magic, version = footer.unpack('4sI')
    if magic != b'PSCI' or not 1 <= version <= 5:
        raise ValueError('Expected CPU capture information in PSCI versions 1–5')
    _, supported, lib_version, _, _ = footer.unpack('BB3I')
    result = dict(version=version, libsceperf_supported=bool(supported), libsceperf_version=lib_version)
    for _ in range(3):
        footer.format(b'SNTL', 1)
        footer.skip(16)
    if version >= 2:
        for _ in footer.items(16):
            footer.format(b'STPR', 1)
            footer.string()
            footer.skip(4)
    if version >= 3:
        result['cpu_clock_hz'], result['timestamp_clock_hz'] = footer.unpack('QQ')
    if version >= 4:
        result['cpu_frequency_changed'] = bool(footer.unpack('B')[0])
    if version >= 5:
        result['application_suspended'] = bool(footer.unpack('B')[0])
    return dict(result, file_offset=start, bytes=footer.position - start)


def read_capture_info(data):
    archive = Archive(data, 0)
    info = capture_info(archive)
    if archive.position != archive.end:
        raise ValueError('Trailing bytes in CPU capture information')
    return info


def screenshot_records(archive):
    """Read the SSHT v1 image array shared by 2WAR and RZR."""
    images = []
    for _ in archive.items(SCREENSHOT_HEADER.size):
        archive.format(b'SSHT', 1)
        pixel_format, width, height, size = archive.unpack('IQQI')
        offset = archive.skip(size)
        if pixel_format in (SCREENSHOT_BGRA, SCREENSHOT_RGBA) and (width or height or size):
            if not width or not height or size != width * height * 4:
                raise ValueError('Invalid CPU screenshot pixel extent')
        images.append(dict(pixel_format=pixel_format, width=width, height=height,
                           bytes=size, file_offset=offset))
    return images


def read_screenshots(data):
    archive = Archive(data, 0)
    images = screenshot_records(archive)
    if archive.position != archive.end:
        raise ValueError('Trailing bytes in CPU screenshot archive')
    return images


def pack_screenshots(images):
    return struct.pack('<I', len(images)) + b''.join(
        SCREENSHOT_HEADER.pack(b'SSHT', 1, pixel_format, width, height, len(pixels)) + pixels
        for pixel_format, width, height, pixels in images)


def read_footer(data, offset):
    """Parse the observed 2WAR v5 footer records at the end of the PA extent."""
    footer = Archive(data, offset)
    result = dict(code=[], fibers=[])
    while footer.position < footer.end:
        kind = footer.u32()
        if kind == 0x40:
            size = footer.u32()
            end = footer.position + size
            process = Archive(data, footer.skip(size), end)
            process.format(b'MDPT', 1)
            result['pid'] = process.u32()
        elif kind == 3:
            etmcr, mode, periods, pid = footer.unpack('4I')
            result['ptm_config'] = dict(etmcr=etmcr, mode=mode, pid=pid,
                                        timestamp_period=periods & 0xffff, counter_period=periods >> 16)
        elif kind == 4:
            footer.skip(footer.u32())
        elif kind == 5:
            capture_options(footer)
        elif kind == 6:
            result.setdefault('screenshots', []).extend(screenshot_records(footer))
        elif kind == 8:
            for _ in footer.items(28):
                identifier = footer.u32()
                footer.format(b'FIBR', 1)
                name = footer.string()
                result['fibers'].append(dict(id=identifier, name=name, words=list(footer.unpack('3I'))))
        elif kind == 9:
            result['code'].extend(read_code(footer))
        elif kind == 10:
            result['capture_info'] = capture_info(footer)
        else:
            raise ValueError(f'Unresolved CPU trace footer record {kind:#x} at {footer.position - 4:#x}')
    return result
