#include "native_live.h"
#include "native_trace.h"

#include <errno.h>
#include <malloc.h>
#include <psp2/io/fcntl.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/razor_hud.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct RazorNativeLive {
    SceUID file;
    void *buffers[2];
    uint32_t buffer_bytes;
    uint32_t sequence;
    unsigned next;
    bool installed;
};

typedef struct {
    uint32_t sequence, heartbeat, result, count, overflow, size, group, capacity;
    uint64_t start, end;
} Batch;

_Static_assert(sizeof(Batch) == 48, "RZLV batch layout");
_Static_assert(sizeof(SceRazorGpuLiveResultInfo) == 40, "Razor result ABI");

static int write_bytes(SceUID file, const void *data, uint32_t size)
{
    const unsigned char *next = data;
    while (size) {
        int written = sceIoWrite(file, next, size);
        if (written <= 0)
            return written ? written : -EIO;
        next += written;
        size -= written;
    }
    return 0;
}

static int record(RazorNativeLive *capture, const char tag[4], const void *data, uint32_t size)
{
    struct { char tag[4]; uint32_t size; } header;
    static const unsigned char padding[3] = {0};
    if (capture->file < 0)
        return -EIO;
    memcpy(header.tag, tag, 4);
    header.size = size;
    int result = write_bytes(capture->file, &header, sizeof(header));
    if (result >= 0)
        result = write_bytes(capture->file, data, size);
    if (result >= 0)
        result = write_bytes(capture->file, padding, (4u - size % 4u) % 4u);
    if (result < 0) {
        sceIoClose(capture->file);
        capture->file = -1;
    }
    return result;
}

static int release(RazorNativeLive *capture)
{
    int result = 0;
    if (capture->file >= 0)
        result = sceIoClose(capture->file);
    free(capture->buffers[0]);
    free(capture->buffers[1]);
    free(capture);
    return result;
}

static int buffer_size(const SceRazorGpuLiveResultInfo *old, const void *previous,
                       uint32_t capacity, uint32_t *size)
{
    if (old->result_data != previous || old->buffer_size > capacity)
        return -EINVAL;
    if (!previous && old->entry_count)
        return -EINVAL;
    const unsigned char *source = old->result_data;
    for (uint32_t i = 0; i < old->entry_count; ++i) {
        uint16_t entry;
        if (old->buffer_size - *size < sizeof(SceRazorGpuLiveEntryHeader))
            return -EINVAL;
        memcpy(&entry, source + *size, sizeof(entry));
        if (entry < sizeof(SceRazorGpuLiveEntryHeader) || entry > old->buffer_size - *size)
            return -EINVAL;
        *size += entry;
    }
    return 0;
}

int razor_native_live_sample(RazorNativeLive *capture, uint32_t heartbeat)
{
    if (!capture || capture->file < 0)
        return capture ? -EIO : -EINVAL;
    SceRazorGpuLiveResultInfo old = {0};
    int result = sceRazorGpuLiveSetBuffer(capture->buffers[capture->next], capture->buffer_bytes, &old);
    uint32_t size = 0;
    if (result >= 0) {
        const void *previous = capture->installed ? capture->buffers[capture->next ^ 1u] : NULL;
        capture->next ^= 1u;
        capture->installed = true;
        result = buffer_size(&old, previous, capture->buffer_bytes, &size);
    }
    Batch batch = { capture->sequence++, heartbeat, (uint32_t)result, 0, 0, 0, 0, 0, 0, 0 };
    if (result >= 0) {
        batch.count = old.entry_count;
        batch.overflow = old.overflow_count;
        batch.size = size;
        batch.group = old.metric_group;
        batch.capacity = old.buffer_size;
        batch.start = old.start_time;
        batch.end = old.end_time;
    }
    int io = record(capture, "BATS", &batch, sizeof(batch));
    if (io >= 0 && batch.size)
        io = record(capture, "DATA", old.result_data, batch.size);
    return result < 0 ? result : io;
}

int razor_native_live_start(RazorNativeLive **out, const char *path, unsigned group,
                            uint32_t buffer_bytes, uint32_t heartbeat)
{
    if (!out || *out || !path || group > 3 || !buffer_bytes || buffer_bytes > INT32_MAX)
        return -EINVAL;
    const uint32_t mode = sceRazorGpuPerfGetMode();
    if (mode != 3)
        return (int)0x8008c002u;
    RazorNativeLive *capture = calloc(1, sizeof(*capture));
    if (!capture)
        return -ENOMEM;
    capture->file = -1;
    capture->buffer_bytes = buffer_bytes;
    capture->buffers[0] = memalign(8, buffer_bytes);
    capture->buffers[1] = memalign(8, buffer_bytes);
    int result = -ENOMEM;
    if (capture->buffers[0] && capture->buffers[1]) {
        capture->file = sceIoOpen(path, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_EXCL, 0666);
        result = capture->file < 0 ? capture->file : 0;
    }
    if (result >= 0) {
        static const unsigned char header[8] = {'R', 'Z', 'L', 'V', 1, 0, 0, 0};
        char metadata[192];
        const int length = snprintf(metadata, sizeof(metadata),
            "pid=0x%08x\ngroup=%u\nsource=Sony Razor GPU Live Metrics\nclock=PA microseconds\n",
            (unsigned)sceKernelGetProcessId(), group);
        result = write_bytes(capture->file, header, sizeof(header));
        if (result >= 0)
            result = record(capture, "META", metadata, (uint32_t)length);
        if (result >= 0)
            result = record(capture, "MODE", &mode, sizeof(mode));
    }
    if (result >= 0)
        result = sceRazorGpuLiveSetMetricsGroup(group);
    if (result >= 0)
        result = sceRazorGpuLiveStart();
    if (result < 0) {
        if (capture->file >= 0)
            record(capture, "STAT", &result, sizeof(result));
        release(capture);
        return result;
    }
    *out = capture;
    result = record(capture, "STAT", &result, sizeof(result));
    if (result >= 0)
        result = razor_native_live_sample(capture, heartbeat);
    if (result < 0)
        razor_native_live_stop(out, heartbeat);
    return result;
}

int razor_native_live_stop(RazorNativeLive **out, uint32_t heartbeat)
{
    if (!out || !*out)
        return -EINVAL;
    RazorNativeLive *capture = *out;
    const int drained = capture->installed ? razor_native_live_sample(capture, heartbeat) : 0;
    const int result = sceRazorGpuLiveStop();
    const int written = record(capture, "STOP", &result, sizeof(result));
    if (result < 0)
        return result;
    const int closed = release(capture);
    *out = NULL;
    if (drained < 0)
        return drained;
    return written < 0 ? written : closed;
}
