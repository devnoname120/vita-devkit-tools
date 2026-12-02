"""Storage extents used by the native Razor texture browser's memory views."""

from sgx_pds import align


# Native texture layout records in the reference GPU analyzer, indexed by the descriptor's
# extended format bit and five-bit format code. The regular format table has
# minimum 1×1 planes. The extended records carry physical mip minima and may
# use the separate planar or palette storage paths.
_REGULAR_BITS = (8,) * 2 + (16,) * 10 + (32,) * 15 + (64,) * 5
_EXTENDED = {
    # bits, minimum width, minimum height, cube page mode, filter table, plane count, palette bytes
    0x80: (2, 8, 4, 1, False, 0, 0), 0x81: (4, 4, 4, 1, False, 0, 0),
    0x82: (2, 8, 4, 1, False, 0, 0), 0x83: (4, 4, 4, 1, False, 0, 0),
    0x84: (0, 0, 0, 1, False, 0, 0), 0x85: (4, 4, 4, 1, False, 0, 0),
    0x86: (8, 4, 4, 1, False, 0, 0), 0x87: (8, 4, 4, 1, False, 0, 0),
    0x88: (4, 4, 4, 1, False, 0, 0), 0x89: (4, 4, 4, 1, False, 0, 0),
    0x8a: (8, 4, 4, 1, False, 0, 0), 0x8b: (8, 4, 4, 1, False, 0, 0),
    0x90: (0, 1, 1, 0, False, 2, 0), 0x91: (0, 1, 1, 0, False, 3, 0),
    0x92: (16, 1, 1, 0, False, 0, 0),
    0x94: (4, 1, 1, 0, False, 0, 64), 0x95: (8, 1, 1, 2, False, 0, 1024),
    0x98: (24, 1, 1, 0, True, 0, 0), 0x99: (24, 1, 1, 0, True, 0, 0),
    0x9a: (32, 1, 1, 4, True, 0, 0),
}
_CUBE_PAGE_THRESHOLD = {0: 0, 1: 16, 2: 16, 3: 8, 4: 8, 5: 4}


def _pow2(value):
    return 1 << (value - 1).bit_length() if value else 0


def _mip_extent(layout, width, height, levels, mipmapped, stride, format_info, mip_filter):
    bits, min_width, min_height, _, filter_table, planes, _ = format_info
    next_width, next_height = _pow2(width), _pow2(height)
    # Some formats have a second, small-texture filter table before the
    # image storage. The native view includes this prefix in its extent.
    offset = 0
    if mip_filter and filter_table:
        offset = 52 * bits // 8
        for level in range(max(width, height).bit_length()):
            offset += 4 * bits * (max(width, height) >> level) // 8

    extent = offset
    first_stride = 0
    for level in range(levels):
        if layout == 6:
            row_stride = stride
            size = slot = stride * height
        elif layout == 3 and planes:
            row_stride = 0
            pitch = max(next_width if mipmapped else align(width, 8), 8)
            rows = max(next_height if mipmapped else height, 2)
            chroma_rows = max((next_height if mipmapped else height) >> 1, 1)
            chroma_slot_pitch = max((next_width >> 1) if mipmapped else align(width >> 1, 8), 8)
            chroma_pitch = max(align(width >> 1, 8), 8)
            # P3 stores its two chroma planes separately, so the second
            # starts after the padded first plane.
            first_chroma_pitch = chroma_slot_pitch if planes == 3 else chroma_pitch
            size = pitch * rows + chroma_rows * (first_chroma_pitch + chroma_pitch)
            slot = pitch * rows + 2 * chroma_rows * chroma_slot_pitch
        elif layout == 3:
            row_stride = bits * align(width, 8) // 8
            size = row_stride * height
            slot = bits * align(next_width, 8) * next_height // 8
        elif layout == 4:
            row_stride = bits * align(width, 32) // 8
            size = row_stride * align(height, 32)
            slot = bits * max(next_width, 32) * max(next_height, 32) // 8
        else:
            cols, rows = max(width, min_width), max(height, min_height)
            if layout in (5, 7):
                cols, rows = _pow2(cols), _pow2(rows)
            row_stride = bits * cols // 8
            size = slot = (bits * cols * rows + 7) // 8
        if level == 0:
            first_stride = row_stride
        extent = offset + size
        offset += slot
        width, height = width >> 1, height >> 1
        next_width, next_height = next_width >> 1, next_height >> 1
    return extent, first_stride


def _texture_storage(words):
    w0, w1, w2, w3 = words
    layout = w1 >> 29
    if layout in (0, 2):
        width, height = 1 << ((w1 >> 16) & 15), 1 << (w1 & 15)
    elif layout in (3, 4, 5, 6, 7):
        width, height = ((w1 >> 12) & 0xfff) + 1, (w1 & 0xfff) + 1
    else:
        raise ValueError('Unknown native texture storage layout')
    if max(width, height) > 4096:
        raise ValueError('Invalid native texture storage dimensions')

    code = ((w0 & 0x80000000) | (w1 & 0x1f000000)) >> 24
    if code < 0x80:
        bits = _REGULAR_BITS[code]
        page_mode = {8: 2, 16: 3, 32: 4, 64: 5}[bits]
        format_info = bits, 1, 1, page_mode, True, 0, 0
    else:
        format_info = _EXTENDED.get(code)
        if format_info is None:
            raise ValueError(f'Unknown native texture storage format {code:#x}')
    mip_field = (w0 >> 17) & 15
    mipmapped = layout != 6 and mip_field != 15
    levels = mip_field + 1 if mipmapped else 1
    mip_filter = ((w0 >> 6) & 7) >= 4 or ((w0 >> 3) & 7) >= 4
    stride = 4 * (1 + (((w0 & 6) << 12) | ((w0 >> 14) & 0x1ff8) | ((w0 >> 9) & 7)))

    cube = layout in (2, 7)
    page_threshold = _CUBE_PAGE_THRESHOLD[format_info[3]]
    page_aligned_cube = cube and mipmapped and max(width, height) > page_threshold
    if page_aligned_cube:
        levels = max(width, height).bit_length()
    extent, first_stride = _mip_extent(layout, width, height, levels, mipmapped, stride, format_info, mip_filter)
    if page_aligned_cube:
        extent += 5 * align(extent, 2048)
    elif cube:
        extent *= 6

    palette_bytes = format_info[-1]
    palette = ((w3 << 6) & 0xffffffff, palette_bytes) if palette_bytes else None
    return (w2 & 0xfffffffc, extent), palette, first_stride, mip_field + 1 if mipmapped else 0


def sdk_texture_storage(words):
    """Return the native texel and optional palette (GPU address, byte extent) views."""
    texels, palette, _, _ = _texture_storage(words)
    return texels, palette


def sdk_texture_browser_layout(words):
    """Return the stock browser stride and displayed mip count for a descriptor."""
    _, _, stride, mips = _texture_storage(words)
    return stride, mips
