#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RazorNativeLive RazorNativeLive;

// Load SCE_SYSMODULE_RAZOR_HUD before GXM and start with LIVE=1 in hud_settings.ini.
// Initialize *capture to NULL, then call start after the title's first heartbeat.
// Results stream to a new .rzlv file. Use the same calling thread throughout.
int razor_native_live_start(RazorNativeLive **capture, const char *path, unsigned group,
                            uint32_t buffer_bytes, uint32_t heartbeat);
int razor_native_live_sample(RazorNativeLive *capture, uint32_t heartbeat);

// Drain the last buffer and stop before terminating GXM. A failed native stop
// leaves the handle and buffers alive so the collector never writes freed memory.
int razor_native_live_stop(RazorNativeLive **capture, uint32_t heartbeat);

#ifdef __cplusplus
}
#endif
