"""Color conversion for GXM 4:2:0 and 4:2:2 snapshots."""
import struct


def csc_matrix(registers):
    """Decode SGX's six CSC words into RGB rows with a denominator of 512."""
    fields = struct.unpack('<12H', struct.pack('<6I', *registers))

    def signed(value, bits):
        sign = 1 << (bits - 1)
        return ((value & ((sign << 1) - 1)) ^ sign) - sign

    # The coefficients are packed by input component, followed by RGB biases.
    weights = [signed(field, 12) for field in fields[:9]]
    return [[weights[channel], weights[3 + channel], weights[6 + channel],
             signed(fields[9 + channel], 13) * 256] for channel in range(3)]


def yuv_rows(info, level, data, matrices):
    """Convert the captured planes using their scene's CSC and nearest chroma."""
    code, layout, swizzle = info['format'], info['layout'], info['swizzle']
    planar = code in (0x90, 0x91)
    if matrices is None or (planar and (layout != 'linear' or swizzle > 3)):
        return None
    if not planar and layout not in ('linear', 'linear_strided'):
        return None
    matrix = matrices[swizzle >> (1 if planar else 2)]
    width, height = level['width'], level['height']
    stride = level['stride_bytes']

    if planar:
        y_size = level['storage_width'] * level['storage_height']
        swap = swizzle & 1
        if code == 0x90:
            def sample(x, y):
                chroma = y_size + (y // 2) * stride + (x // 2) * 2
                return data[y * stride + x], data[chroma + swap], data[chroma + 1 - swap]
        else:
            u_plane = y_size + swap * (y_size // 4)
            v_plane = y_size + (1 - swap) * (y_size // 4)

            def sample(x, y):
                chroma = (y // 2) * (stride // 2) + x // 2
                return data[y * stride + x], data[u_plane + chroma], data[v_plane + chroma]
    else:
        y0, y1, u, v = ((0, 2, 1, 3), (0, 2, 3, 1),
                        (1, 3, 0, 2), (1, 3, 2, 0))[swizzle & 3]
        luma_positions = y0, y1

        def sample(x, y):
            pair = y * stride + (x // 2) * 4
            return data[pair + luma_positions[x & 1]], data[pair + u], data[pair + v]

    pixels = bytearray()
    for y in range(height):
        pixels.append(0)
        for x in range(width):
            luma, u_sample, v_sample = sample(x, y)
            for y_gain, u_gain, v_gain, bias in matrix:
                value = (y_gain * luma + u_gain * u_sample + v_gain * v_sample + bias + 256) // 512
                pixels.append(min(255, max(0, value)))
            pixels.append(255)
    return pixels
