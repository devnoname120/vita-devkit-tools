/* Host-only GXP disassembler using Vita3K's shader translator. */
#include <shader/spirv_recompiler.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <vector>

int main(int argc, char **argv)
{
    if (argc != 2) {
        std::cerr << "usage: gxp_disasm SHADER.gxp\n";
        return 2;
    }
    try {
        std::filesystem::path path(argv[1]);
        const auto size = std::filesystem::file_size(path);
        if (size < sizeof(SceGxmProgram) || size > 16 * 1024 * 1024)
            throw std::runtime_error("Invalid GXP file length");
        std::vector<char> bytes(static_cast<size_t>(size));
        std::ifstream file(path, std::ios::binary);
        if (!file.read(bytes.data(), bytes.size()) || std::memcmp(bytes.data(), "GXP\0", 4) != 0)
            throw std::runtime_error("Expected a GXP shader");
        uint32_t declared_size;
        std::memcpy(&declared_size, bytes.data() + 8, sizeof(declared_size));
        if (declared_size != bytes.size())
            throw std::runtime_error("GXP length disagrees with its header");

        const auto &program = *reinterpret_cast<const SceGxmProgram *>(bytes.data());
        FeatureState features{};
        features.support_shader_interlock = true;
        shader::Hints hints{};
        hints.color_format = SCE_GXM_COLOR_FORMAT_U8U8U8U8_ABGR;
        std::fill_n(hints.vertex_textures, SCE_GXM_MAX_TEXTURE_UNITS, SCE_GXM_TEXTURE_FORMAT_U8U8U8U8_ABGR);
        std::fill_n(hints.fragment_textures, SCE_GXM_MAX_TEXTURE_UNITS, SCE_GXM_TEXTURE_FORMAT_U8U8U8U8_ABGR);
        bool disassembled = false;
        auto dump = [&disassembled](const std::string &kind, const std::string &text) {
            if (kind == "dsm" && !text.empty()) {
                std::cout << text;
                disassembled = true;
            }
            return !std::cout.fail();
        };
        shader::convert_gxp(program, path.filename().string(), features, shader::Target::SpirVVulkan,
                            hints, false, false, dump);
        if (!disassembled)
            throw std::runtime_error("The translator did not emit USSE instructions");
        return std::cout.fail() ? 1 : 0;
    } catch (const std::exception &error) {
        std::cerr << "gxp_disasm: " << error.what() << '\n';
        return 1;
    }
}
