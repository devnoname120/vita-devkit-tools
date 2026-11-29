/* Emit an in-band clock witness for a running Occam CPU trace.
 * Link ScePamgr_stub and ScePerf_stub. Initialize the title's PMU markers first.
 * Use a fresh 32-character lowercase hex token per capture and load the test
 * SUPRX through LOADP as host0:/pa-clock-TOKEN.suprx in the same session.
 */
#pragma once

#include <psp2/kernel/threadmgr.h>
#include <psp2/pamgr.h>
#include <stdint.h>
#include <string.h>

extern int sceRazorCpuPushMarkerWithHud(const char *label, uint32_t color, uint32_t flags);
extern int sceRazorCpuPopMarker(void);

static inline int razor_pa_clock_anchor(const char *token)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    _Alignas(4) char label[60] = "pac:";
    uint8_t payload[40];
    if (strlen(token) != 32 || strspn(token, "0123456789abcdef") != 32)
        return -1;
    int result = sceRazorCpuPushMarkerWithHud("pa-clock-bracket", 0, 1);
    if (result < 0)
        return result;
    uint64_t before = sceKernelGetSystemTimeWide();
    uint64_t pa = sceKernelPaGetTimebaseValue();
    uint64_t after = sceKernelGetSystemTimeWide();
    /* The token's original 16 bytes followed by three little-endian u64s.
     * Unpadded base64url uses 54 characters for these 40 bytes. */
    for (size_t index = 0; index < 16; ++index) {
        unsigned high = (unsigned char)token[2 * index];
        unsigned low = (unsigned char)token[2 * index + 1];
        high -= high >= 'a' ? 'a' - 10 : '0';
        low -= low >= 'a' ? 'a' - 10 : '0';
        payload[index] = (uint8_t)((high << 4) | low);
    }
    for (size_t index = 0; index < 8; ++index) {
        payload[16 + index] = (uint8_t)(before >> (8 * index));
        payload[24 + index] = (uint8_t)(pa >> (8 * index));
        payload[32 + index] = (uint8_t)(after >> (8 * index));
    }
    uint32_t accumulator = 0;
    unsigned bits = 0;
    size_t offset = 4;
    for (size_t index = 0; index < sizeof(payload); ++index) {
        accumulator = (accumulator << 8) | payload[index];
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            label[offset++] = alphabet[(accumulator >> bits) & 63];
        }
    }
    label[offset++] = alphabet[(accumulator << (6 - bits)) & 63];
    label[offset] = '\0';
    result = sceRazorCpuPushMarkerWithHud(label, 0, 1);
    if (result >= 0)
        result = sceRazorCpuPopMarker();
    int outer_result = sceRazorCpuPopMarker();
    return result < 0 ? result : outer_result;
}
