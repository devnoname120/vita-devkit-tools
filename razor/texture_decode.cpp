/* Headless RGBA8 decoder for the PowerVR formats used in SGX snapshots. */
#include <renderer/pvrt-dec.h>

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

static uint32_t number(std::string_view text)
{
    uint32_t value = 0;
    const auto end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, value);
    if (result.ec != std::errc{} || result.ptr != end)
        throw std::runtime_error("Expected an unsigned decimal number");
    return value;
}

static void decompress_pvrtc(const std::vector<uint32_t> &source, uint32_t width, uint32_t height,
                             bool two_bit, bool version_two, std::vector<uint8_t> &rgba)
{
    const uint32_t block_width = two_bit ? 8 : 4;
    const uint32_t columns = width / block_width;
    const uint32_t rows = height / 4;
    if (columns >= 2 && rows >= 2) {
        if (pvr::PVRTDecompressPVRTC(source.data(), two_bit, width, height, version_two, rgba.data()) !=
            source.size() * sizeof(uint32_t))
            throw std::runtime_error("Compressed block count disagrees with the decoder");
        return;
    }

    // SGX stores single rows and columns of blocks. Repeat the singleton
    // axis to supply the decoder with the same wrapped neighbors at its
    // required minimum size. The original blocks form a linear strip.
    const auto padded_columns = std::max(2u, columns);
    const auto padded_rows = std::max(2u, rows);
    const auto padded_width = padded_columns * block_width;
    const auto padded_height = padded_rows * 4;
    std::vector<uint32_t> padded_source(padded_columns * padded_rows * 2);
    for (uint32_t y = 0; y < padded_rows; ++y) {
        for (uint32_t x = 0; x < padded_columns; ++x) {
            const auto original = columns == 1 ? y % rows : x;
            // One axis has two blocks, so just its low bit participates in Morton order.
            const auto twiddled = (y & 1) + ((x & 1) << 1) + (((x | y) >> 1) << 2);
            std::copy_n(source.data() + original * 2, 2, padded_source.data() + twiddled * 2);
        }
    }
    std::vector<uint8_t> padded_rgba(padded_width * padded_height * 4);
    if (pvr::PVRTDecompressPVRTC(padded_source.data(), two_bit, padded_width, padded_height, version_two,
                                padded_rgba.data()) != padded_source.size() * sizeof(uint32_t))
        throw std::runtime_error("Compressed block count disagrees with the decoder");
    for (uint32_t row = 0; row < height; ++row)
        std::copy_n(padded_rgba.data() + row * padded_width * 4, width * 4, rgba.data() + row * width * 4);
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        std::cerr << "usage: texture_decode FORMAT WIDTH HEIGHT < encoded.bin > rgba.bin\n";
        return 2;
    }
    try {
        const auto format = number(argv[1]);
        const auto width = number(argv[2]);
        const auto height = number(argv[3]);
        if (format < 0x80 || format > 0x84 || !width || !height || width > 4096 || height > 4096)
            throw std::runtime_error("Invalid PowerVR texture format or dimensions");
        const bool etc = format == 0x84;
        const bool two_bit = !etc && !(format & 1);
        if (etc) {
            if ((width % 4) || (height % 4))
                throw std::runtime_error("ETC storage dimensions must be multiples of four");
        } else if ((width & (width - 1)) || (height & (height - 1)) ||
                   width < (two_bit ? 8u : 4u) || height < 4) {
            throw std::runtime_error("PVRTC storage requires a power-of-two grid of whole blocks");
        }
        const auto encoded_size = width * height / (two_bit ? 4u : 2u);
        // PowerVR's decoder reads aligned uint32_t compressed words.
        std::vector<uint32_t> source(encoded_size / sizeof(uint32_t));
        if (!std::cin.read(reinterpret_cast<char *>(source.data()), encoded_size) ||
            std::cin.peek() != std::char_traits<char>::eof())
            throw std::runtime_error("Texture length disagrees with its storage dimensions");
        std::vector<uint8_t> rgba(width * height * 4);
        if (etc) {
            if (pvr::PVRTDecompressETC(source.data(), width, height, rgba.data(), 0) != encoded_size)
                throw std::runtime_error("Compressed block count disagrees with the decoder");
        } else {
            decompress_pvrtc(source, width, height, two_bit, format >= 0x82, rgba);
        }
        if (!std::cout.write(reinterpret_cast<const char *>(rgba.data()), rgba.size()))
            throw std::runtime_error("Could not write the decompressed texture");
    } catch (const std::exception &error) {
        std::cerr << "texture_decode: " << error.what() << '\n';
        return 1;
    }
}
