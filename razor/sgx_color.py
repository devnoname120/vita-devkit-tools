"""Decode GXM color-surface storage and preview its captured pixel values."""
import struct

from sgx_pds import (FLOAT_COMPONENTS, PACKED_FLOAT_COMPONENTS, PIXEL_FORMATS,
                     SNORM_COMPONENTS, UNORM_COMPONENTS, align, float_sample,
                     hex32, packed_float_sample, packed_sample, rgba_png,
                     rgba_scanlines, texel_slot)


# Color and texture descriptors use different swizzle enums. Each entry lists
# the storage channels from the least significant field to the most significant.
RGBA_STORAGE = ('rgba', 'bgra', 'abgr', 'argb')
RGB_STORAGE = ('rgb', 'bgr')
RG_STORAGE = ('rg', 'gr')
COLOR_FORMATS = {
    0x00000000: (0x0c, RGBA_STORAGE),
    0x10000000: (0x98, RGB_STORAGE),
    0x30000000: (0x05, RGB_STORAGE),
    0x40000000: (0x04, RGBA_STORAGE),
    0x50000000: (0x02, RGBA_STORAGE),
    0x60000000: (0x03, ('bgra',)),
    0xF0000000: (0x0b, ('r', 'g')),
    0x00800000: (0x11, RG_STORAGE),
    0x10800000: (0x12, ('r',)),
    0x20800000: (0x0a, ('r', 'g')),
    0x30800000: (0x10, RG_STORAGE),
    0x40800000: (0x09, ('r', 'g')),
    0x50800000: (0x0f, RG_STORAGE),
    0x60800000: (0x0e, RGBA_STORAGE),
    0x80800000: (0x00, ('r', 'a')),
    0x90800000: (0x01, ('r', 'a')),
    0xA0800000: (0x06, RGB_STORAGE),
    0xB0800000: (0x07, (*RG_STORAGE, 'ar', 'ra')),
    0xC0800000: (0x08, (*RG_STORAGE, 'ar', 'ra')),
    0xD0800000: (0x0c, RGBA_STORAGE),
    0xE0800000: (0x0d, RGBA_STORAGE),
    0x01000000: (0x1b, RGBA_STORAGE),
    0x11000000: (0x1e, RG_STORAGE),
    0x21000000: (0x1a, RGB_STORAGE),
    0x31000000: (0x19, RGB_STORAGE),
    0x41000000: (0x9a, RGBA_STORAGE),
}
# These entries have a size in Razor's allocation table at 105BA110, but
# its Surfaces view returns the unknown pixel format for all their swizzles.
SIZE_ONLY = {0x70000000: 2, 0x80000000: 1, 0x70800000: 4}
COLOR_LAYOUTS = {0: 'linear_strided', 1: 'tiled', 2: 'swizzled'}
PACKED_WIDTHS = {
    0x03: dict(r=3, g=3, b=2, a=8),
    0x04: dict(r=5, g=5, b=5, a=1),
    0x05: dict(r=5, g=6, b=5),
    0x06: dict(r=5, g=5, b=6),
    0x0e: dict(r=10, g=10, b=10, a=2),
    0x1a: dict(r=11, g=11, b=10),
    0x9a: dict(r=10, g=10, b=10, a=2),
}
MIXED_SIGNED_CHANNELS = {0xA0800000: 'rg', 0xD0800000: 'gb'}


def color_surface(payload):
    control, address, stride, _, _, extent = struct.unpack('<6I', payload)
    format_code, layout = control & 0xf1800000, (control >> 26) & 3
    swizzle = (control >> 20) & 3
    color = COLOR_FORMATS.get(format_code)
    bpp = PIXEL_FORMATS[color[0]][1] // 8 if color else SIZE_ONLY.get(format_code)
    pitch = 2 * ((stride & 0x3fff) + 1)
    width, height = (extent & 0xfff) + 1, ((extent >> 12) & 0xfff) + 1
    rows = align(height, 32) if layout == 1 else height
    record = dict(gpu_address=hex32(address & 0xfffffffc), width=width, height=height,
                  stride_pixels=pitch, storage_rows=rows, format=hex32(format_code),
                  layout_code=layout, layout=COLOR_LAYOUTS.get(layout), swizzle=swizzle,
                  bytes_per_pixel=bpp, bytes=rows * pitch * bpp if bpp else None)
    if color and swizzle < len(color[1]):
        record['storage_channels'] = color[1][swizzle]
    return record


def color_surface_png(record, blob):
    pixels = color_surface_scanlines(record, blob)
    return None if pixels is None else rgba_png(record['width'], record['height'], pixels)


def color_surface_scanlines(record, blob):
    """Decode PNG-ready RGBA8 rows for a captured color attachment."""
    format_code, layout = int(record['format'], 16), record['layout']
    color = COLOR_FORMATS.get(format_code)
    if color is None or layout is None or record['swizzle'] >= len(color[1]):
        return None
    width, height = record['width'], record['height']
    pitch, rows = record['stride_pixels'], record['storage_rows']
    if pitch < width or (layout == 'tiled' and pitch % 32):
        return None
    if layout == 'swizzled' and (pitch & (pitch - 1) or rows & (rows - 1)):
        return None
    if len(blob) != record['bytes']:
        raise ValueError('Color surface data extent disagrees with its descriptor')

    codec, orders = color
    storage = orders[record['swizzle']]
    zero, one = len(storage), len(storage) + 1
    selectors = tuple(storage.index(channel) if channel in storage else (one if channel == 'a' else zero)
                      for channel in 'rgba')
    signed = MIXED_SIGNED_CHANNELS.get(format_code, storage if codec in SNORM_COMPONENTS else '')
    signed_mask = sum(1 << n for n, channel in enumerate(storage) if channel in signed)
    bpp = record['bytes_per_pixel']
    if codec == 0x0c and not signed_mask and layout == 'linear_strided':
        return rgba_scanlines(blob, width, height, pitch * bpp, selectors)

    widths = PACKED_WIDTHS.get(codec)
    if widths is not None:
        components = tuple(widths[channel] for channel in storage)
    else:
        components = (UNORM_COMPONENTS.get(codec) or SNORM_COMPONENTS.get(codec) or
                      PACKED_FLOAT_COMPONENTS.get(codec))
    floating = codec in FLOAT_COMPONENTS
    packed_float = codec in PACKED_FLOAT_COMPONENTS
    level = dict(storage_width=pitch, storage_height=rows, stride_bytes=pitch * bpp)
    slot = texel_slot(layout, level, bpp * 8)
    pixels = bytearray()
    blob = memoryview(blob)
    for y in range(height):
        pixels.append(0)
        for x in range(width):
            offset = slot(x, y) * bpp
            raw = blob[offset:offset + bpp]
            if floating:
                values = float_sample(codec, raw)
            elif packed_float:
                values = packed_float_sample(codec, raw, components)
            else:
                values = packed_sample(raw, components, signed_mask)
            values.extend((0, 255))
            pixels.extend(values[selector] for selector in selectors)
    return pixels
