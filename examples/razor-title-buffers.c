/* VitaSDK example for the two title-owned ScePerf buffers on a DevKit. */
#include <stdint.h>
#include <string.h>
#include <psp2/io/fcntl.h>
#include <psp2/kernel/clib.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/perf.h>
#include <psp2/sysmodule.h>

/* libperf.h ABI. The VitaSDK stub library supplies these exports. */
typedef struct {
    uint32_t header, thread_id, stack_level, color;
    uint64_t timestamp;
} MarkerPacket;

typedef struct {
    uint64_t system, idle, user, frame_index, cpu_id;
} ActivityPacket;

extern int sceRazorCpuStartUserMarkerTrace(void *buffer, uint32_t size);
extern int sceRazorCpuGetUserMarkerTraceBuffer(MarkerPacket **packets);
extern int sceRazorCpuStopUserMarkerTrace(void);
extern int sceRazorCpuStartActivityMonitor(void *buffer, uint32_t size);
extern int sceRazorCpuGetActivityMonitorTraceBuffer(ActivityPacket **packets);
extern int sceRazorCpuStopActivityMonitor(void);
extern int sceRazorCpuSync(void);
extern int sceRazorCpuPushMarker(const char *label);
extern int sceRazorCpuPushMarkerWithHud(const char *label, uint32_t color, uint32_t flags);
extern int sceRazorCpuPopMarker(void);

_Static_assert(sizeof(MarkerPacket) == 24, "user marker packet ABI");
_Static_assert(sizeof(ActivityPacket) == 40, "activity monitor packet ABI");

static _Alignas(8) MarkerPacket marker_buffer[2][128];
static _Alignas(8) uint8_t activity_buffer[256 * 1024];
static volatile uint32_t witness;

static int failed(const char *operation, int result)
{
    if (result < 0)
        sceClibPrintf("razor-title-buffers: %s returned 0x%08x\n", operation, (unsigned)result);
    return result < 0;
}

static int save_packets(const char *path, const void *packets, int count, unsigned stride,
                        const void *workspace, unsigned capacity)
{
    if (failed("get", count))
        return -1;
    uintptr_t offset = (uintptr_t)packets - (uintptr_t)workspace;
    if (offset > capacity || (unsigned)count > (capacity - offset) / stride) {
        sceClibPrintf("razor-title-buffers: packet array exceeds caller buffer\n");
        return -1;
    }
    SceUID file = sceIoOpen(path, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_EXCL, 0666);
    if (failed("open output", file))
        return -1;
    unsigned remaining = count * stride;
    const uint8_t *data = packets;
    int error = 0;
    while (remaining) {
        int wrote = sceIoWrite(file, data, remaining);
        if (wrote <= 0) {
            if (!failed("write output", wrote))
                sceClibPrintf("razor-title-buffers: empty output write\n");
            error = 1;
            break;
        }
        remaining -= wrote;
        data += wrote;
    }
    error |= failed("close output", sceIoClose(file));
    if (!error)
        sceClibPrintf("razor-title-buffers: %s count=%d bytes=%u offset=%u\n",
                      path, count, (unsigned)count * stride, (unsigned)offset);
    return error ? -1 : 0;
}

static int record_markers(void)
{
    static const char *const paths[] = {
        "host0:/razor-user-markers-0.bin", "host0:/razor-user-markers-1.bin"
    };
    int result = sceRazorCpuStartUserMarkerTrace(marker_buffer, sizeof(marker_buffer));
    if (failed("start user markers", result))
        return 1;
    int error = 0;
    for (unsigned i = 0; i < 2; ++i) {
        if (failed("sync", sceRazorCpuSync()) ||
            failed("push outer", sceRazorCpuPushMarkerWithHud("outer", 0x800000ff, 1)) ||
            failed("push hidden", sceRazorCpuPushMarker("hidden")) ||
            failed("push inner", sceRazorCpuPushMarkerWithHud("inner", 0x8000ff00, 1)) ||
            failed("pop inner", sceRazorCpuPopMarker()) ||
            failed("pop hidden", sceRazorCpuPopMarker()) ||
            failed("pop outer", sceRazorCpuPopMarker()) ||
            failed("sync", sceRazorCpuSync())) {
            error = 1;
            break;
        }
        MarkerPacket *packets = NULL;
        int count = sceRazorCpuGetUserMarkerTraceBuffer(&packets);
        if (save_packets(paths[i], packets, count, sizeof(*packets), marker_buffer, sizeof(marker_buffer))) {
            error = 1;
            break;
        }
        if (packets != marker_buffer[i] || count != 6) {
            sceClibPrintf("razor-title-buffers: unexpected marker buffer half or packet count\n");
            error = 1;
            break;
        }
    }
    error |= failed("stop user markers", sceRazorCpuStopUserMarkerTrace());
    return error;
}

static int markers(void)
{
    if (failed("load ScePerf", sceSysmoduleLoadModule(SCE_SYSMODULE_PERF)))
        return 1;
    SceUID self = SCE_PERF_ARM_PMON_THREAD_ID_SELF;
    int error = failed("reset PMON", scePerfArmPmonReset(self)) ||
                failed("start PMON", scePerfArmPmonStart(self));
    if (!error) {
        error = record_markers();
        error |= failed("stop PMON", scePerfArmPmonStop(self));
    }
    error |= failed("unload ScePerf", sceSysmoduleUnloadModule(SCE_SYSMODULE_PERF));
    return error;
}

static int activity(void)
{
    int result = sceRazorCpuStartActivityMonitor(activity_buffer, sizeof(activity_buffer));
    if (failed("start activity monitor", result))
        return 1;
    const uint64_t start = sceKernelGetSystemTimeWide();
    do {
        for (unsigned i = 0; i < 250000; ++i)
            witness += i;
        sceKernelDelayThread(25000);
    } while (sceKernelGetSystemTimeWide() - start < 3500000);
    ActivityPacket *packets = NULL;
    int count = sceRazorCpuGetActivityMonitorTraceBuffer(&packets);
    int error = save_packets("host0:/razor-activity.bin", packets, count, sizeof(*packets),
                             activity_buffer, sizeof(activity_buffer)) != 0;
    error |= failed("stop activity monitor", sceRazorCpuStopActivityMonitor());
    if (count == 0)
        sceClibPrintf("razor-title-buffers: activity monitor returned no samples\n");
    return error || count == 0;
}

int main(int argc, char **argv)
{
    if (argc == 1)
        return markers();
    for (int index = 1; index < argc; ++index) {
        if (!strcmp(argv[index], "marker"))
            return markers();
        if (!strcmp(argv[index], "activity"))
            return activity();
    }
    sceClibPrintf("razor-title-buffers: choose marker or activity\n");
    return 2;
}
