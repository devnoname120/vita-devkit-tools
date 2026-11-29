#include "rep_format.h"

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <psp2/gxm.h>
#include <psp2/kernel/clib.h>
#include <psp2/kernel/sysmem.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/power.h>
#include <psp2/razor_capture.h>
#include <psp2/sysmodule.h>
#include <stdlib.h>
#include <string.h>

// Public GXM runtime API with separate depth/stencil load and store surfaces.
int sceGxmBeginSceneEx(SceGxmContext *context, unsigned int flags,
    const SceGxmRenderTarget *target, const SceGxmValidRegion *region,
    SceGxmSyncObject *vertex_sync, SceGxmSyncObject *fragment_sync,
    const SceGxmColorSurface *color, const SceGxmDepthStencilSurface *load,
    const SceGxmDepthStencilSurface *store);

int sceGxmRazorReplayReserveVdm(SceGxmContext *context, unsigned int bytes, void **commands);
int sceRazorHudDisable(void);

SceUID sceKernelDeci4pOpen(const char *name, uint32_t protocol, uint32_t receive_bytes);
int sceKernelDeci4pRegisterCallback(SceUID port, SceUID callback);
int sceKernelDeci4pRead(SceUID port, void *buffer, uint32_t bytes, unsigned int flags);
int sceKernelDeci4pWrite(SceUID port, const void *buffer, uint32_t bytes, unsigned int flags);
int sceKernelDeci4pClose(SceUID port);

typedef struct {
    SceUID uid;
    unsigned int type;
    bool mapped;
    uint8_t *base;
    uint8_t *data;
    uint32_t gpu_address;
} Buffer;

typedef struct {
    RepImage image;
    Buffer pools[REP_POOL_COUNT];
    SceGxmRenderTarget *targets[REP_MAX_TARGETS];
    uint32_t draw_count;
    uint8_t draw_mask[(REP_MAX_DRAWS + 7) / 8];
    uint8_t clear_mask[(REP_MAX_SCENES + 7) / 8];
} Replay;

typedef struct {
    bool initialized;
    SceGxmContext *context;
    SceGxmSyncObject *display_sync[2];
    unsigned int back;
    bool has_color;
    SceGxmColorSurface last_color;
    void *host_memory;
    Buffer vdm, vertex, fragment, fragment_usse, visibility;
} Graphics;

typedef struct {
    uint32_t scene, draw;
    bool clear, force_store, finish_each_scene, all_draws, ignore_clear_mask;
} RenderOptions;

enum { VDM_RING_BYTES = 2 * 1024 * 1024 };

static bool gxm_ok(const char *operation, int code)
{
    if (code >= 0)
        return true;
    sceClibPrintf("replay: %s failed: 0x%08x\n", operation, (unsigned int)code);
    return false;
}

static bool create_buffer(Buffer *buffer, uint32_t bytes, uint32_t alignment, unsigned int pool,
                          SceGxmMemoryAttribFlags flags)
{
    uint32_t granule = pool >= 4 ? 0x40000 : 0x1000;
    uint32_t extra = alignment > granule ? alignment - granule : 0;
    uint64_t extent = ((uint64_t)bytes + extra + granule - 1) & ~(uint64_t)(granule - 1);
    if (extent > UINT32_MAX)
        return false;
    buffer->type = pool & 3;
    buffer->uid = sceKernelAllocMemBlock("rep", pool >= 4 ? SCE_KERNEL_MEMBLOCK_TYPE_USER_CDRAM_RW :
                                        SCE_KERNEL_MEMBLOCK_TYPE_USER_RW_UNCACHE, (uint32_t)extent, NULL);
    if (!gxm_ok("allocate replay memory", buffer->uid))
        return false;
    void *base = NULL;
    if (!gxm_ok("get replay memory base", sceKernelGetMemBlockBase(buffer->uid, &base)) || !base)
        return false;
    buffer->base = base;
    uint32_t address = (uint32_t)(uintptr_t)base;
    buffer->data = buffer->base + ((0u - address) & (alignment - 1));
    int result = 0;
    switch (buffer->type) {
    case REP_GPU_MEMORY:
        result = sceGxmMapMemory(base, (uint32_t)extent, flags);
        break;
    case REP_COMMAND_MEMORY:
        break;
    case REP_VERTEX_USSE:
        result = sceGxmMapVertexUsseMemory(base, (uint32_t)extent, &address);
        break;
    case REP_FRAGMENT_USSE:
        result = sceGxmMapFragmentUsseMemory(base, (uint32_t)extent, &address);
        break;
    }
    if (!gxm_ok("map replay memory", result))
        return false;
    buffer->mapped = buffer->type != REP_COMMAND_MEMORY;
    buffer->gpu_address = address + (buffer->data - buffer->base);
    memset(buffer->data, 0, bytes);
    return true;
}

static void destroy_buffer(Buffer *buffer)
{
    if (buffer->mapped) {
        if (buffer->type == REP_VERTEX_USSE)
            sceGxmUnmapVertexUsseMemory(buffer->base);
        else if (buffer->type == REP_FRAGMENT_USSE)
            sceGxmUnmapFragmentUsseMemory(buffer->base);
        else
            sceGxmUnmapMemory(buffer->base);
    }
    if (buffer->uid > 0)
        sceKernelFreeMemBlock(buffer->uid);
}

static void display_callback(const void *unused)
{
    (void)unused;
}

static void request_max_clocks(void)
{
    gxm_ok("set CPU clock to 444 MHz", scePowerSetArmClockFrequency(444));
    gxm_ok("set bus clock to 222 MHz", scePowerSetBusClockFrequency(222));
    gxm_ok("set GPU crossbar clock to 166 MHz", scePowerSetGpuXbarClockFrequency(166));
    int gpu = scePowerSetGpuClockFrequency(222);
    // The public setter limits ordinary processes to 166 MHz.
    if ((uint32_t)gpu == UINT32_C(0x802b0000))
        gpu = scePowerSetGpuClockFrequency(166);
    gxm_ok("set GPU clock", gpu);
    sceClibPrintf("replay: requested clocks (MHz): CPU %d, GPU %d, bus %d, GPU crossbar %d\n",
                  scePowerGetArmClockFrequency(), scePowerGetGpuClockFrequency(),
                  scePowerGetBusClockFrequency(), scePowerGetGpuXbarClockFrequency());
}

static bool graphics_init(Graphics *gpu)
{
    SceGxmInitializeParams init = {
        .displayQueueMaxPendingCount = 1,
        .displayQueueCallback = display_callback,
        .displayQueueCallbackDataSize = sizeof(uint32_t),
        .parameterBufferSize = SCE_GXM_DEFAULT_PARAMETER_BUFFER_SIZE,
    };
    if (!gxm_ok("initialize GXM", sceGxmInitialize(&init)))
        return false;
    gpu->initialized = true;
    gpu->host_memory = malloc(SCE_GXM_MINIMUM_CONTEXT_HOST_MEM_SIZE);
    if (!gpu->host_memory ||
        !create_buffer(&gpu->vdm, VDM_RING_BYTES, 16, REP_GPU_MEMORY, SCE_GXM_MEMORY_ATTRIB_READ) ||
        !create_buffer(&gpu->vertex, SCE_GXM_DEFAULT_VERTEX_RING_BUFFER_SIZE, 16,
                       REP_GPU_MEMORY, SCE_GXM_MEMORY_ATTRIB_READ) ||
        !create_buffer(&gpu->fragment, SCE_GXM_DEFAULT_FRAGMENT_RING_BUFFER_SIZE, 16,
                       REP_GPU_MEMORY, SCE_GXM_MEMORY_ATTRIB_READ) ||
        !create_buffer(&gpu->fragment_usse, SCE_GXM_DEFAULT_FRAGMENT_USSE_RING_BUFFER_SIZE, 16,
                       REP_FRAGMENT_USSE, SCE_GXM_MEMORY_ATTRIB_READ) ||
        !create_buffer(&gpu->visibility, 0x8000, 16, REP_GPU_MEMORY,
                       SCE_GXM_MEMORY_ATTRIB_READ | SCE_GXM_MEMORY_ATTRIB_WRITE))
        return false;
    SceGxmContextParams params = {
        .hostMem = gpu->host_memory,
        .hostMemSize = SCE_GXM_MINIMUM_CONTEXT_HOST_MEM_SIZE,
        .vdmRingBufferMem = gpu->vdm.data,
        .vdmRingBufferMemSize = VDM_RING_BYTES,
        .vertexRingBufferMem = gpu->vertex.data,
        .vertexRingBufferMemSize = SCE_GXM_DEFAULT_VERTEX_RING_BUFFER_SIZE,
        .fragmentRingBufferMem = gpu->fragment.data,
        .fragmentRingBufferMemSize = SCE_GXM_DEFAULT_FRAGMENT_RING_BUFFER_SIZE,
        .fragmentUsseRingBufferMem = gpu->fragment_usse.data,
        .fragmentUsseRingBufferMemSize = SCE_GXM_DEFAULT_FRAGMENT_USSE_RING_BUFFER_SIZE,
        .fragmentUsseRingBufferOffset = gpu->fragment_usse.gpu_address,
    };
    if (!gxm_ok("create GXM context", sceGxmCreateContext(&params, &gpu->context)) ||
        !gxm_ok("create first display sync", sceGxmSyncObjectCreate(&gpu->display_sync[0])) ||
        !gxm_ok("create second display sync", sceGxmSyncObjectCreate(&gpu->display_sync[1])) ||
        !gxm_ok("set visibility buffer", sceGxmSetVisibilityBuffer(gpu->context, gpu->visibility.data, 0x2000)))
        return false;
    request_max_clocks();
    return true;
}

static void graphics_destroy(Graphics *gpu)
{
    if (gpu->context) {
        sceGxmFinish(gpu->context);
        sceGxmDisplayQueueFinish();
        sceGxmDestroyContext(gpu->context);
    }
    for (unsigned int i = 0; i < 2; ++i) {
        if (gpu->display_sync[i])
            sceGxmSyncObjectDestroy(gpu->display_sync[i]);
    }
    destroy_buffer(&gpu->visibility);
    destroy_buffer(&gpu->fragment_usse);
    destroy_buffer(&gpu->fragment);
    destroy_buffer(&gpu->vertex);
    destroy_buffer(&gpu->vdm);
    free(gpu->host_memory);
    if (gpu->initialized)
        sceGxmTerminate();
}

static bool create_targets(Replay *replay)
{
    for (uint32_t i = 0; i < replay->image.target_count; ++i) {
        const RepTarget *target = &replay->image.targets[i];
        unsigned int msaa = SCE_GXM_MULTISAMPLE_NONE;
        if (target->samples_y == 2)
            msaa = target->samples_x == 2 ? SCE_GXM_MULTISAMPLE_4X : SCE_GXM_MULTISAMPLE_2X;
        const SceGxmRenderTargetParams params = {
            .flags = target->flags & 1 ? 3 | ((target->custom_samples & 0xff) << 8) |
                                               (((target->custom_samples >> 8) & 0xff) << 12) : 1,
            .width = target->width,
            .height = target->height,
            .scenesPerFrame = target->scenes_per_target / 2,
            .multisampleMode = msaa,
            .multisampleLocations = target->sample_locations,
            .driverMemBlock = -1,
        };
        if (!gxm_ok("create render target", sceGxmCreateRenderTarget(&params, &replay->targets[i])))
            return false;
    }
    return true;
}

typedef bool (*LoadProgress)(void *context, uint32_t percent);

static bool read_allocations(FILE *file, Replay *replay, LoadProgress progress, void *context)
{
    RepImage *image = &replay->image;
    uint64_t total = 0, loaded = 0;
    uint32_t previous = 0;
    if (progress) {
        for (uint32_t i = 0; i < image->allocation_count; ++i) {
            if (image->allocations[i].file_offset >= 0)
                total += image->allocations[i].size;
        }
    }
    for (unsigned int i = 0; i < REP_POOL_COUNT; ++i) {
        RepPoolLayout pool = image->layout[i];
        if (pool.bytes && !create_buffer(&replay->pools[i], pool.bytes, pool.alignment, i,
                                         SCE_GXM_MEMORY_ATTRIB_READ | SCE_GXM_MEMORY_ATTRIB_WRITE))
            return false;
    }
    for (uint32_t i = 0; i < image->allocation_count; ++i) {
        RepAllocation *entry = &image->allocations[i];
        if (!entry->size)
            continue;
        const Buffer *pool = &replay->pools[entry->pool];
        entry->data = pool->data + entry->pool_offset;
        entry->gpu_address = pool->gpu_address + entry->pool_offset;
        if (entry->file_offset < 0)
            continue;
        if (fseek(file, entry->file_offset, SEEK_SET) != 0 ||
            fread(entry->data, 1, entry->size, file) != entry->size)
            return false;
        if (progress) {
            loaded += entry->size;
            uint32_t percent = loaded * 100 / total;
            if (percent != previous && !progress(context, percent))
                return false;
            previous = percent;
        }
    }
    if (progress && !total && !progress(context, 100))
        return false;
    return rep_relocate(image);
}

static bool load_replay(const char *path, Replay *replay, LoadProgress progress, void *context)
{
    FILE *file = fopen(path, "rb");
    if (!file)
        return false;
    bool loaded = rep_read(file, &replay->image) && rep_validate(&replay->image) &&
                  read_allocations(file, replay, progress, context);
    fclose(file);
    if (!loaded)
        return false;
    for (uint32_t i = 0; i < replay->image.job_count; ++i) {
        uint32_t end = replay->image.jobs[i].end_draw;
        if (end > replay->draw_count)
            replay->draw_count = end;
    }
    memset(replay->draw_mask, 255, (replay->draw_count + 7) / 8);
    return create_targets(replay);
}

static void destroy_replay(Replay *replay)
{
    for (uint32_t i = 0; i < replay->image.target_count; ++i) {
        if (replay->targets[i])
            sceGxmDestroyRenderTarget(replay->targets[i]);
    }
    for (unsigned int i = 0; i < REP_POOL_COUNT; ++i)
        destroy_buffer(&replay->pools[i]);
    rep_destroy(&replay->image);
}

static uint8_t *ref_address(const RepImage *image, RepRef ref)
{
    return ref.handle == REP_NO_HANDLE ? NULL : image->allocations[ref.handle].data + ref.offset;
}

static void clear_pattern(uint8_t *data, uint32_t bytes, const void *value, uint32_t width)
{
    if (!data || !width)
        return;
    for (uint32_t i = 0; i < bytes; i += width) {
        uint32_t remaining = bytes - i;
        memcpy(data + i, value, width < remaining ? width : remaining);
    }
}

static void clear_surfaces(const RepImage *image, const RepScene *scene, bool clear_color)
{
    // Each scene clears the first color, depth and stencil allocations it writes.
    bool color = !clear_color, depth = false, stencil = false;
    for (uint32_t j = 0; j < scene->job_count && !(color && depth && stencil); ++j) {
        const RepJob *job = &image->jobs[scene->first_job + j];
        if (!color && job->color.handle != REP_NO_HANDLE) {
            clear_pattern(ref_address(image, job->color), scene->color_bytes,
                          scene->color_clear, scene->color_clear_width);
            color = true;
        }
        if (!depth && job->store_depth.handle != REP_NO_HANDLE) {
            clear_pattern(ref_address(image, job->store_depth), scene->store_depth_bytes,
                          &scene->depth_clear, scene->depth_clear_width);
            depth = true;
        }
        if (!stencil && job->store_stencil.handle != REP_NO_HANDLE) {
            if (scene->stencil_clear_width)
                memset(ref_address(image, job->store_stencil), (uint8_t)scene->stencil_clear,
                       scene->store_stencil_bytes);
            stencil = true;
        }
    }
}

static SceGxmDepthStencilSurface depth_surface(const RepImage *image, const RepJob *job,
                                               RepRef depth, RepRef stencil)
{
    SceGxmDepthStencilSurface surface = {
        .zlsControl = job->depth_control,
        .depthData = ref_address(image, depth),
        .stencilData = ref_address(image, stencil),
        .backgroundControl = job->background_control,
    };
    memcpy(&surface.backgroundDepth, &job->background_depth, sizeof(surface.backgroundDepth));
    return surface;
}

static bool begin_scene(Graphics *gpu, const Replay *replay, const RepJob *job, bool force_store)
{
    // The two CSC units can select four GXM profiles. These are the six
    // register words for each preset in the SDK's profile order.
    static const uint32_t profiles[4][6] = {
        {0x02540254, 0x0254, 0x04090f37, 0x0e600331, 0x1e420000, 0x1dd6010f},
        {0x02540254, 0x0254, 0x043a0f93, 0x0eef0396, 0x1e100000, 0x1dbe009a},
        {0x02000200, 0x0200, 0x038b0f50, 0x0e9202ce, 0x1e990000, 0x1e3a010f},
        {0x02000200, 0x0200, 0x03b60fa0, 0x0f100326, 0x1e6d0000, 0x1e2500a8},
    };
    for (unsigned int i = 0; i < 2; ++i) {
        for (unsigned int p = 0; p < 4; ++p) {
            if (memcmp(job->yuv_profile[i], profiles[p], sizeof(profiles[p])) == 0 &&
                !gxm_ok("set YUV profile", sceGxmSetYuvProfile(gpu->context, i, (SceGxmYuvProfile)p)))
                return false;
        }
    }
    const RepImage *image = &replay->image;
    SceGxmColorSurface color;
    memcpy(&color, job->color_surface, sizeof(color));
    if (job->color.handle == REP_NO_HANDLE)
        sceGxmColorSurfaceInitDisabled(&color);
    else {
        if (!gxm_ok("set replay color surface", sceGxmColorSurfaceSetData(&color, ref_address(image, job->color))))
            return false;
        gpu->last_color = color;
        gpu->has_color = true;
    }
    SceGxmDepthStencilSurface store = depth_surface(image, job, job->store_depth, job->store_stencil);
    SceGxmDepthStencilSurface load = depth_surface(image, job, job->load_depth, job->load_stencil);
    // Captures can use on-chip depth without a mapped load/store surface.
    if (!store.depthData && !store.stencilData) {
        sceGxmDepthStencilSurfaceSetForceLoadMode(&store, SCE_GXM_DEPTH_STENCIL_FORCE_LOAD_DISABLED);
        sceGxmDepthStencilSurfaceSetForceStoreMode(&store, SCE_GXM_DEPTH_STENCIL_FORCE_STORE_DISABLED);
    } else if (force_store) {
        sceGxmDepthStencilSurfaceSetForceStoreMode(&store, SCE_GXM_DEPTH_STENCIL_FORCE_STORE_ENABLED);
    }
    bool same_surface = store.depthData == load.depthData && store.stencilData == load.stencilData;
    if (!same_surface) {
        sceGxmDepthStencilSurfaceSetForceLoadMode(&store, SCE_GXM_DEPTH_STENCIL_FORCE_LOAD_DISABLED);
        sceGxmDepthStencilSurfaceSetForceStoreMode(&load, SCE_GXM_DEPTH_STENCIL_FORCE_STORE_DISABLED);
        if (!load.depthData && !load.stencilData)
            sceGxmDepthStencilSurfaceSetForceLoadMode(&load, SCE_GXM_DEPTH_STENCIL_FORCE_LOAD_DISABLED);
    }
    unsigned int flags = ((job->flags >> 23) & 1) << 1 | ((job->flags >> 24) & 1) |
                         ((job->flags >> 18) & 8) | ((job->flags >> 20) & 4);
    SceGxmValidRegion region = {job->x_max, job->y_max};
    return gxm_ok("begin replay scene",
        sceGxmBeginSceneEx(gpu->context, flags, replay->targets[job->target], &region,
                           NULL, gpu->display_sync[gpu->back], &color, same_surface ? &store : &load, &store));
}

static bool active_command(const Replay *replay, const RepCommand *command, const RepJob *job,
                           const RenderOptions *options)
{
    uint32_t draw = command->draw >> 3;
    // State updates still execute when their following draw is hidden.
    return draw >= job->first_draw && draw < job->end_draw &&
           ((command->draw & 7) || (draw <= options->draw &&
             (options->all_draws || ((replay->draw_mask[draw / 8] >> (draw % 8)) & 1))));
}

static bool submit_job(Graphics *gpu, const Replay *replay, const RepJob *job, const RenderOptions *options)
{
    const RepImage *image = &replay->image;
    uint64_t bytes = 0;
    for (uint32_t i = 0; i < image->command_count; ++i) {
        const RepCommand *command = &image->commands[i];
        if (active_command(replay, command, job, options))
            bytes += image->allocations[command->handle].size;
    }
    if (!bytes)
        return true;
    if (bytes > VDM_RING_BYTES)
        return false;
    void *vdm = NULL;
    if (!gxm_ok("reserve VDM", sceGxmRazorReplayReserveVdm(gpu->context, (unsigned int)bytes, &vdm)) || !vdm)
        return false;
    uint8_t *next = vdm;
    for (uint32_t i = 0; i < image->command_count; ++i) {
        const RepCommand *command = &image->commands[i];
        if (active_command(replay, command, job, options)) {
            const RepAllocation *allocation = &image->allocations[command->handle];
            memcpy(next, allocation->data, allocation->size);
            next += allocation->size;
        }
    }
    return true;
}

static bool render(Graphics *gpu, const Replay *replay, const RenderOptions *options)
{
    const RepImage *image = &replay->image;
    if (options->scene >= image->scene_count)
        return false;
    gpu->has_color = false;
    if (options->clear) {
        for (uint32_t i = 0; i <= options->scene; ++i)
            clear_surfaces(image, &image->scenes[i], true);
    }
    for (uint32_t i = 0; i < image->result_count; ++i) {
        const RepResult *result = &image->results[i];
        if (result->kind == 1) {
            const RepAllocation *allocation = &image->allocations[result->handle];
            memset(allocation->data, 255, allocation->size);
            uint32_t cursor = allocation->gpu_address + 8;
            memcpy(allocation->data, &cursor, sizeof(cursor));
        }
    }
    for (uint32_t i = 0; i <= options->scene; ++i) {
        const RepScene *scene = &image->scenes[i];
        const RepJob *first = &image->jobs[scene->first_job];
        bool clear_scene = !options->ignore_clear_mask && (replay->clear_mask[i / 8] & (1u << (i % 8)));
        if (clear_scene) {
            if (i && !options->finish_each_scene)
                sceGxmFinish(gpu->context);
            clear_surfaces(image, scene, true);
        } else if (!options->clear && options->force_store && !(first->depth_control & 6)) {
            sceGxmFinish(gpu->context);
            clear_surfaces(image, scene, false);
        }
        if (!begin_scene(gpu, replay, first, options->force_store)) {
            sceGxmFinish(gpu->context);
            return false;
        }
        bool submitted = true;
        for (uint32_t j = 0; j < scene->job_count && submitted; ++j) {
            submitted = submit_job(gpu, replay, first + j, options);
            if (submitted && j + 1 < scene->job_count)
                submitted = gxm_ok("flush replay job", sceGxmMidSceneFlush(gpu->context, 1, NULL, NULL));
        }
        bool ended = gxm_ok("end replay scene", sceGxmEndScene(gpu->context, NULL, NULL));
        if (options->finish_each_scene || i == options->scene || !submitted || !ended)
            sceGxmFinish(gpu->context);
        if (!submitted || !ended)
            return false;
    }
    return true;
}

static bool number(const char *text, uint32_t *value)
{
    char *end;
    errno = 0;
    unsigned long long n = strtoull(text, &end, 0);
    if (errno || end == text || *end || *text == '-' || n > UINT32_MAX)
        return false;
    *value = (uint32_t)n;
    return true;
}

static bool write_output(const char *path, const uint8_t *data, uint32_t bytes)
{
    FILE *output = fopen(path, "wbx");
    if (!output)
        return false;
    bool wrote = fwrite(data, 1, bytes, output) == bytes;
    return fclose(output) == 0 && wrote;
}

enum ReplayOperation {
    GET_STATUS = 0, LOAD = 1, DRAW = 2, GET_SURFACE = 3,
    SET_POWER_MODE = 4, PREPARE_TRACE = 5, STOP_TRACE = 6, SET_DRAWS = 7,
    SET_CLEAR = 8, GET_MEMORY = 9, SWITCH_SLOT = 10, TRIGGER_CAPTURE = 11,
    SET_JOB_OVERLAP = 12, GET_SURFACE_ENABLE_DRAWS = 13
};

enum {
    REPLAY_PROTOCOL = 0x2d000,
    PACKET_BYTES = 0x10800,
    BAD_REQUEST = 0x40001,
    BAD_DATA = 0x40003,
    BAD_RANGE = 0x40006,
    POWER_FAILED = 0x40008,
    REPLAY_UNLOADED = 0x40009,
    REQUEST_CANCELLED = 0x40011,
    NO_REPLAY = 0x40014
};

#define REPLAY_LOADED UINT32_C(0x80000000)
#define LOAD_PROGRESS UINT32_C(0x80000001)
#define GET_DATA UINT32_C(0x80000002)

typedef struct {
    uint32_t operation, request, bytes, reserved[2];
} Request;

typedef struct {
    uint32_t operation, request, bytes, result, reserved[2];
} Reply;

_Static_assert(sizeof(Request) == 20 && sizeof(Reply) == 24, "REPLAYP headers");

typedef struct {
    bool active;
    uint32_t operation, request_id, length;
    unsigned int slot;
    uint8_t mask[(REP_MAX_DRAWS + 7) / 8];
} MaskUpdate;

typedef struct {
    SceUID port, callback;
    uint32_t received;
    uint8_t input[PACKET_BYTES], output[PACKET_BYTES];
    Graphics graphics;
    Replay *slots[2];
    unsigned int active;
    bool trace, trace_clear, trace_finish, capture_available;
    MaskUpdate mask_update;
} ReplayServer;

static bool signal_frame(Graphics *gpu);

static bool send_reply(ReplayServer *server, const Request *request, uint32_t operation,
                       uint32_t result, const void *data, uint32_t bytes)
{
    Reply reply = {operation, request->request, bytes, result, {0}};
    memcpy(server->output, &reply, sizeof(reply));
    if (bytes && data != server->output + sizeof(reply))
        memcpy(server->output + sizeof(reply), data, bytes);
    return sceKernelDeci4pWrite(server->port, server->output, sizeof(reply) + bytes, 0) >= 0;
}

typedef struct {
    ReplayServer *server;
    const Request *request;
} LoadReply;

static bool send_load_progress(void *context, uint32_t percent)
{
    LoadReply *load = context;
    return send_reply(load->server, load->request, LOAD_PROGRESS, 0, &percent, sizeof(percent));
}

static void free_slot(Replay *replay)
{
    if (replay) {
        destroy_replay(replay);
        free(replay);
    }
}

static void load_slot(ReplayServer *server, const Request *request, const uint8_t *body)
{
    uint32_t length = request->bytes;
    if (length < 8 || length > 260 || body[0] > 1 || body[length - 1] != 0 ||
        strlen((const char *)(body + 1)) != length - 2 || memcmp(body + 1, "host0:/", 7) != 0) {
        send_reply(server, request, LOAD, BAD_REQUEST, NULL, 0);
        return;
    }
    if (!send_reply(server, request, LOAD, 0, NULL, 0))
        return;
    unsigned int slot = body[0];
    Replay *staged = calloc(1, sizeof(*staged));
    uint32_t result = 0;
    LoadReply notification = {server, request};
    if (staged && load_replay((const char *)(body + 1), staged, send_load_progress, &notification)) {
        free_slot(server->slots[slot]);
        server->slots[slot] = staged;
        server->active = slot;
        server->trace = false;
    } else {
        free_slot(staged);
        result = BAD_REQUEST;
    }
    uint32_t payload[2] = {result, server->active};
    send_reply(server, request, REPLAY_LOADED, 0, payload, sizeof(payload));
}

static void send_readback(ReplayServer *server, const Request *request, const uint8_t *body)
{
    bool memory_only = request->operation == GET_MEMORY;
    uint32_t fields[6] = {0};
    if (request->bytes != (memory_only ? 12 : sizeof(fields))) {
        send_reply(server, request, GET_DATA, BAD_REQUEST, NULL, 0);
        return;
    }
    memcpy(fields, body, request->bytes);
    Replay *replay = server->slots[server->active];
    RepRef ref = {fields[0], fields[1]};
    uint32_t remaining = fields[2];
    if (!replay || !remaining || !rep_has_range(&replay->image, ref, remaining)) {
        send_reply(server, request, GET_DATA, replay ? BAD_RANGE : NO_REPLAY, NULL, 0);
        return;
    }
    if (!memory_only) {
        RenderOptions options = {
            .scene = fields[5], .draw = fields[4], .clear = body[12] != 0,
            .force_store = body[13] != 0, .finish_each_scene = true,
            .all_draws = request->operation == GET_SURFACE_ENABLE_DRAWS,
            .ignore_clear_mask = request->operation == GET_SURFACE_ENABLE_DRAWS,
        };
        if (!render(&server->graphics, replay, &options) || !signal_frame(&server->graphics)) {
            send_reply(server, request, GET_DATA, BAD_RANGE, NULL, 0);
            return;
        }
    }
    const uint8_t *data = ref_address(&replay->image, ref);
    uint8_t *payload = server->output + sizeof(Reply);
    const uint32_t capacity = PACKET_BYTES - sizeof(Reply) - sizeof(uint32_t);
    while (remaining) {
        uint32_t chunk = remaining < capacity ? remaining : capacity;
        uint32_t last = chunk == remaining;
        memcpy(payload, &last, sizeof(last));
        memcpy(payload + sizeof(last), data, chunk);
        if (!send_reply(server, request, GET_DATA, 0, payload, chunk + sizeof(last)))
            return;
        remaining -= chunk;
        data += chunk;
    }
}

static uint32_t choose_draw(ReplayServer *server, const uint8_t *body, uint32_t bytes)
{
    if (bytes != 8 || body[5] > 1)
        return BAD_REQUEST;
    unsigned int slot = body[5];
    Replay *replay = server->slots[slot];
    if (!replay)
        return NO_REPLAY;
    uint32_t draw;
    memcpy(&draw, body, sizeof(draw));
    if (draw >= replay->draw_count)
        return BAD_RANGE;
    RenderOptions options = {
        .scene = replay->image.scene_count - 1, .draw = draw, .clear = body[4] != 0,
        .finish_each_scene = true, .all_draws = true,
    };
    if (!render(&server->graphics, replay, &options) || !signal_frame(&server->graphics))
        return BAD_RANGE;
    server->active = slot;
    server->trace = false;
    uint32_t index = draw / 8;
    memset(replay->draw_mask, 0, (replay->draw_count + 7) / 8);
    memset(replay->draw_mask, 255, index);
    replay->draw_mask[index] = (1u << (1 + draw % 8)) - 1;
    return 0;
}

static void set_mask(ReplayServer *server, const Request *request, const uint8_t *body)
{
    MaskUpdate *update = &server->mask_update;
    uint32_t result = 0;
    if (request->bytes < 2) {
        result = BAD_DATA;
    } else if (server->trace) {
        result = BAD_REQUEST;
    } else {
        if (!update->active) {
            update->operation = request->operation;
            update->slot = body[1];
            update->request_id = request->request;
            update->length = 0;
            update->active = true;
        }
        if (update->slot >= 2) {
            result = NO_REPLAY;
        } else if (!server->slots[update->slot]) {
            result = REPLAY_UNLOADED;
        } else {
            Replay *replay = server->slots[update->slot];
            bool clear = request->operation == SET_CLEAR;
            uint8_t *destination = clear ? replay->clear_mask : replay->draw_mask;
            uint32_t bits = clear ? replay->image.scene_count : replay->draw_count;
            uint32_t total = (bits + 7) / 8;
            uint32_t remaining = total - update->length;
            uint32_t count = request->bytes - 2;
            if (count > remaining)
                count = remaining;
            memcpy(update->mask + update->length, body + 2, count);
            update->length += count;
            if (!body[0])
                return;
            if (update->length == total)
                memcpy(destination, update->mask, total);
            else
                result = BAD_DATA;
        }
    }
    update->active = false;
    send_reply(server, request, request->operation, result, NULL, 0);
}

static void process_request(ReplayServer *server, unsigned int bytes)
{
    Request request;
    if (bytes < sizeof(request))
        return;
    memcpy(&request, server->input, sizeof(request));
    if (request.bytes != bytes - sizeof(request)) {
        send_reply(server, &request, request.operation, BAD_REQUEST, NULL, 0);
        return;
    }
    MaskUpdate *update = &server->mask_update;
    if (update->active && (request.operation != update->operation || request.request != update->request_id)) {
        Request cancelled = {.operation = update->operation, .request = update->request_id};
        update->active = false;
        send_reply(server, &cancelled, cancelled.operation, REQUEST_CANCELLED, NULL, 0);
    }
    const uint8_t *body = server->input + sizeof(request);
    uint32_t result = BAD_REQUEST;
    switch (request.operation) {
    case GET_STATUS: {
        uint32_t payload[3] = {server->trace ? 2 : 0, 0, server->slots[server->active] != NULL};
        send_reply(server, &request, GET_STATUS, 0, payload, sizeof(payload));
        return;
    }
    case LOAD:
        load_slot(server, &request, body);
        return;
    case GET_SURFACE:
    case GET_SURFACE_ENABLE_DRAWS:
    case GET_MEMORY:
        send_readback(server, &request, body);
        return;
    case DRAW:
        result = choose_draw(server, body, request.bytes);
        break;
    case SWITCH_SLOT:
        if (request.bytes == 1 && body[0] <= 1) {
            server->active = body[0];
            server->trace = false;
            result = 0;
        }
        break;
    case SET_DRAWS:
    case SET_CLEAR:
        set_mask(server, &request, body);
        return;
    case SET_POWER_MODE:
        if (request.bytes == sizeof(uint32_t)) {
            static const int configuration_modes[] = {0x80, 0x800, 0x10880};
            uint32_t mode;
            memcpy(&mode, body, sizeof(mode));
            int power_result = scePowerSetConfigurationMode(configuration_modes[mode < 3 ? mode : 0]);
            send_reply(server, &request, SET_POWER_MODE, power_result < 0 ? POWER_FAILED : 0,
                       &power_result, sizeof(power_result));
            return;
        }
        break;
    case TRIGGER_CAPTURE:
        if (server->trace) {
            // The SDK uses a StopTraceRender error reply outside the ready state.
            send_reply(server, &request, STOP_TRACE, BAD_REQUEST, NULL, 0);
            return;
        }
        result = BAD_DATA;
        if (request.bytes > 8 && request.bytes <= 512 && body[request.bytes - 1] == 0 &&
            strlen((const char *)body) == request.bytes - 1 && memcmp(body, "host0:/", 7) == 0) {
            result = BAD_REQUEST;
            if (server->capture_available) {
                sceRazorGpuCaptureSetTriggerNextFrame((const char *)body);
                result = 0;
            }
        }
        break;
    case SET_JOB_OVERLAP:
        if (request.bytes == sizeof(uint32_t)) {
            uint32_t serial;
            memcpy(&serial, body, sizeof(serial));
            server->trace_finish = serial != 0;
            uint32_t payload = 0;
            send_reply(server, &request, SET_JOB_OVERLAP, 0, &payload, sizeof(payload));
            return;
        }
        break;
    case PREPARE_TRACE:
        if (request.bytes == 2 && !server->trace) {
            if (server->slots[server->active]) {
                server->trace_finish = body[0] != 0;
                server->trace_clear = body[1] != 0;
                server->trace = true;
                result = 0;
            } else {
                result = REPLAY_UNLOADED;
            }
        }
        break;
    case STOP_TRACE:
        if (!request.bytes && server->trace) {
            server->trace = false;
            result = 0;
        }
        break;
    }
    send_reply(server, &request, request.operation, result, NULL, 0);
}

static int data_ready(int notify_id, int count, int value, void *user)
{
    (void)notify_id;
    (void)count;
    ReplayServer *server = user;
    uint32_t notice = (uint32_t)value;
    server->received = notice >> 24 == 0x10 ? notice & 0xffffff : 0;
    return 0;
}

static bool signal_frame(Graphics *gpu)
{
    if (!gpu->has_color)
        return gxm_ok("signal replay frame", sceGxmPadHeartbeat(NULL, NULL));
    SceGxmSyncObject *back = gpu->display_sync[gpu->back];
    if (!gxm_ok("signal replay frame", sceGxmPadHeartbeat(&gpu->last_color, back)))
        return false;
    // Drive the same GXM display-queue boundary as the SDK player. The
    // callback is empty because this player renders surfaces for readback.
    uint32_t callback_data = 0;
    unsigned int front = gpu->back ^ 1;
    if (!gxm_ok("queue replay frame", sceGxmDisplayQueueAddEntry(gpu->display_sync[front], back,
                                                                 &callback_data)))
        return false;
    gpu->back = front;
    return true;
}

static void serve(ReplayServer *server)
{
    sceClibPrintf("replay: protocol 0x%x ready\n", REPLAY_PROTOCOL);
    for (;;) {
        sceKernelCheckCallback();
        if (server->received) {
            int bytes = sceKernelDeci4pRead(server->port, server->input, sizeof(server->input), 0);
            if (bytes > 0) {
                server->received = (uint32_t)bytes < server->received ? server->received - bytes : 0;
                process_request(server, (unsigned int)bytes);
            } else {
                server->received = 0;
                sceKernelDelayThreadCB(1000);
            }
        } else if (server->trace) {
            Replay *replay = server->slots[server->active];
            RenderOptions options = {
                .scene = replay->image.scene_count - 1, .draw = UINT32_MAX,
                .clear = server->trace_clear, .finish_each_scene = server->trace_finish, .all_draws = true,
                .ignore_clear_mask = true,
            };
            server->trace = render(&server->graphics, replay, &options) && signal_frame(&server->graphics);
        } else {
            sceKernelDelayThreadCB(1000);
        }
    }
}

static int server_main(void)
{
    ReplayServer *server = calloc(1, sizeof(*server));
    if (!server)
        return 1;
    server->port = -1;
    server->callback = -1;
    // The same DevKit modules can profile the player through target.py.
    int capture = sceSysmoduleLoadModule(SCE_SYSMODULE_RAZOR_CAPTURE);
    server->capture_available = capture >= 0;
    int hud = sceSysmoduleLoadModule(SCE_SYSMODULE_RAZOR_HUD);
    int perf = sceSysmoduleLoadModule(SCE_SYSMODULE_PERF);
    if (graphics_init(&server->graphics)) {
        if (hud >= 0)
            sceRazorHudDisable();
        server->port = sceKernelDeci4pOpen("ReplayPlayer", REPLAY_PROTOCOL, 0x100000);
        if (gxm_ok("open replay protocol", server->port)) {
            server->callback = sceKernelCreateCallback("ReplayData", 0, data_ready, server);
            if (gxm_ok("create replay callback", server->callback) &&
                gxm_ok("register replay callback", sceKernelDeci4pRegisterCallback(server->port, server->callback)))
                serve(server);
        }
    }
    if (server->port >= 0)
        sceKernelDeci4pClose(server->port);
    if (server->callback >= 0)
        sceKernelDeleteCallback(server->callback);
    graphics_destroy(&server->graphics);
    if (perf >= 0)
        sceSysmoduleUnloadModule(SCE_SYSMODULE_PERF);
    if (hud >= 0)
        sceSysmoduleUnloadModule(SCE_SYSMODULE_RAZOR_HUD);
    if (capture >= 0)
        sceSysmoduleUnloadModule(SCE_SYSMODULE_RAZOR_CAPTURE);
    free(server);
    return 1;
}

static int batch(int argc, char **argv)
{
    RepRef readback;
    uint32_t bytes, scene, draw;
    if (argc != 7 || !number(argv[2], &readback.handle) || !number(argv[3], &readback.offset) ||
        !number(argv[4], &bytes) || !bytes || !number(argv[5], &scene) || !number(argv[6], &draw)) {
        sceClibPrintf("Usage: replay input.rep output.bin handle offset bytes scene last-draw\n");
        return 1;
    }
    Graphics graphics = {0};
    Replay *replay = calloc(1, sizeof(*replay));
    RenderOptions options = {
        .scene = scene, .draw = draw, .clear = true, .force_store = true,
        .finish_each_scene = true, .all_draws = true,
    };
    bool success = replay && graphics_init(&graphics) && load_replay(argv[0], replay, NULL, NULL) &&
                   rep_has_range(&replay->image, readback, bytes) &&
                   render(&graphics, replay, &options) &&
                   write_output(argv[1], ref_address(&replay->image, readback), bytes);
    if (replay) {
        destroy_replay(replay);
        free(replay);
    }
    graphics_destroy(&graphics);
    if (!success) {
        sceClibPrintf("replay: could not render %s\n", argv[0]);
        return 1;
    }
    sceClibPrintf("replay: wrote %lu bytes to %s\n", (unsigned long)bytes, argv[1]);
    return 0;
}

int main(int argc, char **argv)
{
    // LOADP passes an empty runtime name followed by the executable path
    // and any title ID argument before the application's own arguments.
    int first = argc ? 1 : 0;
    if (argc > first && !argv[0][0])
        ++first;
    if (argc - first >= 2 && strcmp(argv[first], "-titleid") == 0)
        first += 2;
    return argc == first ? server_main() : batch(argc - first, argv + first);
}
