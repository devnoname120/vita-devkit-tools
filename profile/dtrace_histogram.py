"""Read the stock DTrace histogram rows from saved aggregation records."""
import json


UINT32_MASK = (1 << 32) - 1
UINT64_MASK = (1 << 64) - 1
QUANTIZE_BUCKETS = 127
QUANTIZE_ZERO = 63
HISTOGRAMS = ('quantize', 'lquantize')
STOCK_SIGNIFICAND_BITS = 53


def signed_word(value, bits):
    sign = 1 << (bits - 1)
    return (value + sign) % (sign * 2) - sign


def quantize_bucket_value(index):
    distance = index - QUANTIZE_ZERO
    if not distance:
        return 0
    value = 1 << (abs(distance) - 1)
    return -value if distance < 0 else value


def divide_nearest_even(numerator, denominator):
    quotient, remainder = divmod(numerator, denominator)
    twice_remainder = 2 * remainder
    if twice_remainder > denominator or (twice_remainder == denominator and quotient % 2):
        quotient += 1
    return quotient


def round_stock_integer(value):
    shift = value.bit_length() - STOCK_SIGNIFICAND_BITS
    return divide_nearest_even(value, 1 << shift) << shift if shift > 0 else value


def stock_bar_depth(magnitude, width, total):
    if not magnitude:
        return 0
    numerator = round_stock_integer(magnitude * width)
    # The ratio is below 64. Scale it to the stock significand width,
    # correcting the exponent estimate when the top bit is one place lower.
    top_bit = STOCK_SIGNIFICAND_BITS - 1
    scale = 1 << (top_bit + total.bit_length() - numerator.bit_length())
    if numerator * scale < total << top_bit:
        scale *= 2
    ratio = divide_nearest_even(numerator * scale, total)
    return round_stock_integer(ratio + scale // 2) // scale


def distribution_bars(counts):
    positives = any(value > 0 for value in counts)
    negatives = any(value < 0 for value in counts)
    left_width = 20 if positives and negatives else 40 if negatives else 0
    right_width = 40 - left_width
    # The stock dtrace.exe selects 53-bit x87 precision. Each FILD loads
    # the raw magnitude exactly, then each arithmetic instruction rounds
    # to nearest-even. The printer adds 0.5 before truncating the depth.
    total = 0
    for value in counts:
        total = round_stock_integer(total + abs(value))
    if not total:
        yield from ('|' + ' ' * right_width for _ in counts)
        return

    for value in counts:
        width = left_width if value < 0 else right_width
        depth = stock_bar_depth(abs(value), width, total)
        left = '@' * depth if value < 0 else ''
        right = '@' * depth if value > 0 else ''
        yield left.rjust(left_width) + '|' + right.ljust(right_width)


def histogram(operation, words, normalization=1):
    if (not isinstance(words, list)
            or any(type(word) is not int or not -(1 << 63) <= word < 1 << 63 for word in words)):
        raise ValueError('Invalid signed DTrace histogram words')
    if type(normalization) is not int or not 0 < normalization <= UINT64_MASK:
        raise ValueError('Invalid DTrace histogram normalization')

    parameters = {}
    if operation == 'quantize':
        if len(words) != QUANTIZE_BUCKETS:
            raise ValueError('Invalid DTrace quantize bucket count')
        counts = words
        zero_window = QUANTIZE_ZERO - 1, QUANTIZE_ZERO + 1

        def label(index):
            return str(quantize_bucket_value(index))

    elif operation == 'lquantize':
        if not words:
            raise ValueError('Missing DTrace lquantize parameters')
        encoded = words[0] & UINT64_MASK
        base = signed_word(encoded & UINT32_MASK, 32)
        step = encoded >> 48
        levels = (encoded >> 32) & 0xffff
        counts = words[1:]
        if not step or not levels or len(counts) != levels + 2:
            raise ValueError('Invalid DTrace lquantize bucket count or parameters')
        parameters = dict(base=base, step=step, levels=levels)
        zero_window = 0, 2

        def label(index):
            if index == 0:
                divisor = normalization & UINT32_MASK
                if not divisor:
                    raise ValueError('DTrace lquantize underflow label has a zero native divisor')
                # The SDK divides the signed base by a uint32_t for this label.
                return f'< {signed_word((base & UINT32_MASK) // divisor, 32)}'
            if index == levels + 1:
                return f'>= {signed_word(base + levels * step, 32)}'
            return str(signed_word(base + (index - 1) * step, 32))

    else:
        raise ValueError(f'Unsupported stock DTrace histogram {operation!r}')

    limit = len(counts) - 1
    first = next((index for index, count in enumerate(counts) if count), limit + 1)
    # The stock quantize printer uses its zero window when the only
    # occupied bucket is the last one. Keep the original words in the report.
    if first > limit or operation == 'quantize' and first == limit:
        start, stop = zero_window
    else:
        last = next(index for index in range(limit, first - 1, -1) if counts[index])
        start, stop = max(0, first - 1), min(limit, last + 1)
    rows = [
        dict(index=index, label=label(index), raw_count=counts[index],
             count=signed_word((counts[index] & UINT64_MASK) // normalization, 64), distribution=distribution)
        for index, distribution in zip(range(start, stop + 1), distribution_bars(counts[start:stop + 1]))
    ]
    return dict(parameters, rows=rows)


def saved_histogram_rows(lines):
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError('Expected an object')
            operation = row.get('operation')
            if row.get('kind') != 'aggregation' or operation not in HISTOGRAMS:
                continue
            yield dict(row, histogram=histogram(operation, row.get('buckets'), row.get('normalization', 1)))
        except ValueError as error:
            raise ValueError(f'Saved DTrace record on line {number}: {error}') from error
