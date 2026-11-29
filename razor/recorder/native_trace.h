#ifndef PSP2_TOOLING_RAZOR_NATIVE_TRACE_H
#define PSP2_TOOLING_RAZOR_NATIVE_TRACE_H

#ifdef __cplusplus
extern "C" {
#endif

/* Native exports provided by SceRazorHud_stub_weak. Some VitaSDK versions
 * provide the library entries without declarations in psp2/razor_hud.h. */
int sceRazorHudReloadSettings(void);
int sceRazorGpuPerfGetMode(void);

/* A nonzero count sets the zero-padded filename counter width. */
int sceRazorGpuTraceSetFilename(const char *filename, int count);

/* These operations require trace mode. Changing the group discards unsaved
 * data. */
int sceRazorGpuTraceSetMetricsGroup(int group);
int sceRazorGpuTraceTrigger(void);
int sceRazorGpuTraceRingBufferSize(void);
int sceRazorGpuTraceRingBufferUsed(void);

#ifdef __cplusplus
}
#endif

#endif
