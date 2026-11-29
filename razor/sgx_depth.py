"""Depth, stencil and mask surfaces backed by native SGX ZLS memory."""
import math
import struct

from sgx_pds import align, depth_storage, display_range_lut, float32, hex32, rgba_png, texel_slot, unit_byte


DEPTH_RESOURCES = ('depth_surface', 'stencil_surface', 'depth_stencil_surface')


def describe_depth_surfaces(words):
    """Describe the sample grids used by the SDK's Surfaces view."""
    control, width, height, sampling = words[:4]
    samples_x, samples_y = sampling & 0xffff, sampling >> 16
    if not (0 < width <= 4096 and 0 < height <= 4096 and
            samples_x in (1, 2) and samples_y in (1, 2)):
        return []
    stride = 32 * (((control >> 3) & 255) + 1)
    surfaces = {}
    for store, role, index in ((True, 'store', 4), (False, 'load', 6)):
        form, depth_bytes, stencil_bytes, _ = depth_storage(words, store)
        flags = control >> (4 if store else 0)
        tiled = bool(flags & 0x1000)
        # Razor pads height in pixels before expanding the sample grid.
        rows = (align(height, 32) if tiled else height) * samples_y
        layout = 'tiled' if tiled else 'linear'
        depth, stencil = words[index:index + 2]
        planes = []
        if depth and depth_bytes and flags & (0x6000 if form == 1 else 0x4000):
            masked = form == 0 and bool(flags & 0x8000)
            depth_format = {0: 'DF32M' if masked else 'DF32', 1: 'S8D24', 2: 'D16'}[form]
            kind = 'depth_stencil_surface' if form == 1 else 'depth_surface'
            aspects = ('depth', 'stencil') if form == 1 else ('depth', 'mask') if masked else ('depth',)
            planes.append((depth, depth_bytes, kind, depth_format, aspects))
        # S8D24 carries stencil in the high byte of the depth word.
        if stencil and stencil_bytes and form != 1 and flags & 0x2000:
            planes.append((stencil, stencil_bytes, 'stencil_surface', 'S8', ('stencil',)))
        for gpu, bpp, kind, fmt, aspects in planes:
            key = gpu, fmt, layout
            surface = surfaces.setdefault(key, dict(kind=kind, gpu_address=hex32(gpu), format=fmt,
                                                    layout=layout, aspects=aspects, roles=[],
                                                    width=width * samples_x, height=height * samples_y,
                                                    samples_x=samples_x, samples_y=samples_y,
                                                    stride_samples=stride, storage_rows=rows,
                                                    bytes_per_sample=bpp, bytes=stride * rows * bpp))
            surface['roles'].append(role)
    return list(surfaces.values())


def surface_slots(surface, data):
    stride, bpp = surface['stride_samples'], surface['bytes_per_sample']
    if (len(data) != surface['bytes'] or not 0 < surface['width'] <= stride or
            not 0 < surface['height'] <= surface['storage_rows']):
        return None
    level = dict(storage_width=stride, storage_height=surface['storage_rows'], stride_bytes=stride * bpp)
    return texel_slot(surface['layout'], level, bpp * 8)


def depth_samples(fmt, data, offset):
    if fmt == 'S8':
        return (data[offset] / 255,)
    if fmt == 'S8D24':
        word, = struct.unpack_from('<I', data, offset)
        return ((word & 0xffffff) / 0xffffff, (word >> 24) / 255)
    if fmt == 'D16':
        word, = struct.unpack_from('<H', data, offset)
        return (word / 0xffff,)
    if fmt == 'DF32M':
        word, = struct.unpack_from('<I', data, offset)
        magnitude, = struct.unpack('<f', struct.pack('<I', word & 0x7fffffff))
        return magnitude, word >> 31
    return struct.unpack_from('<f', data, offset)


def depth_surface_pngs(surface, data, *, skip=()):
    planes = [(index, aspect, bytearray()) for index, aspect in enumerate(surface['aspects']) if aspect not in skip]
    if not planes:
        return {}
    slot = surface_slots(surface, data)
    if slot is None:
        return {}
    width, height = surface['width'], surface['height']
    fmt, bpp = surface['format'], surface['bytes_per_sample']
    data = memoryview(data)
    for y in range(height):
        for _, _, plane in planes:
            plane.append(0)  # PNG scanline filter.
        for x in range(width):
            samples = depth_samples(fmt, data, slot(x, y) * bpp)
            for index, _, plane in planes:
                value = unit_byte(samples[index])
                plane.extend((value, value, value, 255))
    return {aspect: rgba_png(width, height, plane) for _, aspect, plane in planes}


def stock_depth_surface_png(surface, data, aspect, bounds):
    """Render Razor's captured-surface colors and scale/bias for one plane."""
    slot = surface_slots(surface, data)
    if slot is None or aspect not in surface['aspects']:
        return None
    index = surface['aspects'].index(aspect)
    width, height = surface['width'], surface['storage_rows']
    fmt, bpp = surface['format'], surface['bytes_per_sample']
    data = memoryview(data)
    auto = bounds == 'auto'
    low = high = 0.0  # Unused RGB components widen the stock range to include zero.
    values = bytearray()
    for y in range(height):
        for x in range(width):
            scalar = float32(depth_samples(fmt, data, slot(x, y) * bpp)[index])
            if auto and math.isfinite(scalar):
                low, high = min(low, scalar), max(high, scalar)
            scaled = scalar * 255
            # CreateBitmap converts the float buffer to bytes before GDI applies the matrix.
            values.append(min(255, int(scaled)) if 0 <= scaled < 2 ** 31 else 0)
    if auto:
        bounds = (low, high) if low < high else (0.0, 1.0)
    bands = display_range_lut(bounds)
    colors = [bytes((bands[0], bands[0], value, 255) if aspect == 'depth'
                    else (value, bands[0], bands[0], 255)) for value in bands]
    pixels = bytearray()
    for start in range(0, len(values), width):
        pixels.append(0)
        pixels.extend(b''.join(colors[value] for value in values[start:start + width]))
    return rgba_png(width, height, pixels), dict(range=bounds, width=width, height=height)
