#include "rep_format.h"

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <psp2/gxm.h>
#include <psp2/io/stat.h>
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
SceBool sceRazorGpuCaptureIsInProgress(void);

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

typedef uint8_t DrawMask[(REP_MAX_DRAWS + 7) / 8];
typedef uint8_t ClearMask[(REP_MAX_SCENES + 7) / 8];

typedef struct {
    RepImage image;
    Buffer pools[REP_POOL_COUNT];
    SceGxmRenderTarget *targets[REP_MAX_TARGETS];
    uint32_t draw_count;
    DrawMask draw_mask;
    ClearMask clear_mask;
} Replay;

typedef struct {
    bool initialized;
    SceGxmContext *context;
    SceGxmSyncObject *display_sync[2];
    unsigned int back;
    bool has_color, pending, display_color, capture_armed, capture_busy;
    SceGxmColorSurface last_color;
    void *host_memory;
    Buffer vdm, vertex, fragment, fragment_usse, visibility;
} Graphics;

typedef struct {
    uint32_t scene, draw;
    bool clear, force_store, finish_each_scene, all_draws, ignore_clear_mask;
} RenderOptions;

enum { VDM_RING_BYTES = 2 * 1024 * 1024 };
enum { REPLAY_INVALID_VERSION = 0x1007 };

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
            .flags = target->flags & 1 ? 3 | ((target->macrotile_counts & 0xff) << 8) |
                                               (((target->macrotile_counts >> 8) & 0xff) << 12) : 1,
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

static RepLoadResult read_allocations(FILE *file, Replay *replay, RepLoadProgress progress, void *context)
{
    RepImage *image = &replay->image;
    for (unsigned int i = 0; i < REP_POOL_COUNT; ++i) {
        RepPoolLayout pool = image->layout[i];
        if (pool.bytes && !create_buffer(&replay->pools[i], pool.bytes, pool.alignment, i,
                                         SCE_GXM_MEMORY_ATTRIB_READ | SCE_GXM_MEMORY_ATTRIB_WRITE))
            return REP_LOAD_ALLOCATION_ERROR;
    }
    for (uint32_t i = 0; i < image->allocation_count; ++i) {
        RepAllocation *entry = &image->allocations[i];
        if (!entry->size)
            continue;
        const Buffer *pool = &replay->pools[entry->pool];
        entry->data = pool->data + entry->pool_offset;
        entry->gpu_address = pool->gpu_address + entry->pool_offset;
    }
    RepLoadResult result = rep_read_payloads(file, image, progress, context);
    if (result == REP_LOAD_OK && !rep_relocate(image))
        result = REP_LOAD_ALLOCATION_ERROR;
    return result;
}

static uint32_t load_replay(const char *path, Replay *replay, RepLoadProgress progress, void *context)
{
    FILE *file = fopen(path, "rb");
    if (!file)
        return REP_LOAD_OPEN_ERROR;
    RepLoadResult result = rep_read_result(file, &replay->image);
    if (result == REP_LOAD_OK) {
        if (!rep_validate(&replay->image))
            result = REP_LOAD_INVALID_IMAGE;
        else
            result = read_allocations(file, replay, progress, context);
    }
    fclose(file);
    if (result)
        return result;
    for (uint32_t i = 0; i < replay->image.job_count; ++i) {
        uint32_t end = replay->image.jobs[i].end_draw;
        if (end > replay->draw_count)
            replay->draw_count = end;
    }
    memset(replay->draw_mask, 255, (replay->draw_count + 7) / 8);
    return create_targets(replay) ? REP_LOAD_OK : REP_LOAD_ALLOCATION_ERROR;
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

static void select_frame_color(Graphics *gpu, const SceGxmColorSurface *surface)
{
    if (!sceGxmColorSurfaceGetData(surface))
        return;
    const SceGxmTexture *texture = &surface->backgroundTex;
    // 480x272 is the smallest of the stock display sizes.
    bool display = sceGxmTextureGetFormat(texture) == SCE_GXM_TEXTURE_FORMAT_U8U8U8U8_ABGR &&
                   sceGxmTextureGetWidth(texture) >= 480 && sceGxmTextureGetHeight(texture) >= 272;
    if (display || (gpu->capture_armed && !gpu->display_color)) {
        gpu->last_color = *surface;
        gpu->has_color = true;
        gpu->display_color = display;
    }
}

static bool begin_scene(Graphics *gpu, const Replay *replay, const RepJob *job, bool force_store,
                        bool full_frame)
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
        if (full_frame)
            select_frame_color(gpu, &color);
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

static void finish_pending(Graphics *gpu)
{
    if (gpu->pending) {
        sceGxmFinish(gpu->context);
        gpu->pending = false;
    }
}

static bool render(Graphics *gpu, const Replay *replay, const RenderOptions *options)
{
    const RepImage *image = &replay->image;
    if (options->scene >= image->scene_count)
        return false;
    gpu->has_color = false;
    gpu->display_color = false;
    bool full_frame = options->scene + 1 == image->scene_count;
    if (options->clear) {
        finish_pending(gpu);
        for (uint32_t i = 0; i <= options->scene; ++i)
            clear_surfaces(image, &image->scenes[i], true);
    }
    for (uint32_t i = 0; i < image->result_count; ++i) {
        const RepResult *result = &image->results[i];
        if (result->kind == 1) {
            finish_pending(gpu);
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
            finish_pending(gpu);
            clear_surfaces(image, scene, true);
        } else if (!options->clear && options->force_store && !(first->depth_control & 6)) {
            finish_pending(gpu);
            clear_surfaces(image, scene, false);
        }
        if (!begin_scene(gpu, replay, first, options->force_store, full_frame)) {
            finish_pending(gpu);
            return false;
        }
        gpu->pending = true;
        bool submitted = true;
        for (uint32_t j = 0; j < scene->job_count && submitted; ++j) {
            submitted = submit_job(gpu, replay, first + j, options);
            if (submitted && j + 1 < scene->job_count)
                submitted = gxm_ok("flush replay job", sceGxmMidSceneFlush(gpu->context, 1, NULL, NULL));
        }
        bool ended = gxm_ok("end replay scene", sceGxmEndScene(gpu->context, NULL, NULL));
        if (options->finish_each_scene || !submitted || !ended)
            finish_pending(gpu);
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
    REPLAY_STATUS_VALUE = 0x01040300,
    PACKET_BYTES = 0x10800,
    BAD_REQUEST = 0x40001,
    UNKNOWN_COMMAND = 0x40002,
    BAD_DATA = 0x40003,
    REPLAY_FILE_NOT_FOUND = 0x40004,
    REPLAY_LOAD_FAILED = 0x40005,
    BAD_RANGE = 0x40006,
    INVALID_HANDLE = 0x40007,
    POWER_FAILED = 0x40008,
    REPLAY_UNLOADED = 0x40009,
    INVALID_DRAW = 0x40010,
    REQUEST_CANCELLED = 0x40011,
    INVALID_SLOT = 0x40013,
    NO_REPLAY = 0x40014,
    REPLAY_FAILED = 0x40015,
    NO_ACTIVE_SLOT = 0xff,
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
    DrawMask mask;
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
    DrawMask alternate_draw_mask;
    ClearMask alternate_clear_mask;
} ReplayServer;

static bool signal_frame(Graphics *gpu);

static Replay *active_replay(const ReplayServer *server)
{
    return server->active < 2 ? server->slots[server->active] : NULL;
}

static const Replay *slot_layout(const ReplayServer *server, unsigned int slot)
{
    return server->slots[slot] ? server->slots[slot] : server->slots[0];
}

static uint8_t *slot_mask(ReplayServer *server, unsigned int slot, bool clear)
{
    Replay *replay = server->slots[slot];
    if (replay)
        return clear ? replay->clear_mask : replay->draw_mask;
    return clear ? server->alternate_clear_mask : server->alternate_draw_mask;
}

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
    const char *path = (const char *)(body + 1);
    SceIoStat info;
    uint32_t refusal = 0;
    if (length < 9 || length > 260 || body[length - 1] != 0 ||
        strlen(path) != length - 2 || memcmp(path, "host0:/", 7) != 0)
        refusal = BAD_DATA;
    else if (body[0] >= 2)
        refusal = INVALID_SLOT;
    else if (sceIoGetstat(path, &info) < 0)
        refusal = REPLAY_FILE_NOT_FOUND;
    if (!send_reply(server, request, LOAD, refusal, NULL, 0) || refusal)
        return;
    unsigned int slot = body[0];
    Replay *staged = NULL;
    uint32_t result = REPLAY_INVALID_VERSION;
    LoadReply notification = {server, request};
    if (slot == 0 || server->slots[0]) {
        staged = calloc(1, sizeof(*staged));
        result = staged ? load_replay(path, staged, send_load_progress, &notification) : REP_LOAD_ALLOCATION_ERROR;
    }
    if (result == 0) {
        finish_pending(&server->graphics);
        Replay *previous = server->slots[slot];
        if (slot == 0) {
            free_slot(server->slots[1]);
            server->slots[1] = NULL;
            // Both slots start with the base draw layout, including before an alternate file is loaded.
            memcpy(server->alternate_draw_mask, staged->draw_mask, sizeof(staged->draw_mask));
            memcpy(server->alternate_clear_mask, staged->clear_mask, sizeof(staged->clear_mask));
        } else if (rep_same_draw_layout(&slot_layout(server, slot)->image, &staged->image)) {
            memcpy(staged->draw_mask, slot_mask(server, slot, false), sizeof(staged->draw_mask));
            memcpy(staged->clear_mask, slot_mask(server, slot, true), sizeof(staged->clear_mask));
        }
        free_slot(previous);
        server->slots[slot] = staged;
        if (server->active > slot)
            server->active = slot;
    } else {
        free_slot(staged);
    }
    uint32_t payload[2] = {result, server->active};
    send_reply(server, request, REPLAY_LOADED, result ? REPLAY_LOAD_FAILED : 0, payload, sizeof(payload));
}

static bool send_readback_error(ReplayServer *server, const Request *request, uint32_t result)
{
    const uint32_t last = 1;
    return send_reply(server, request, GET_DATA, result, &last, sizeof(last));
}

static bool has_readback_handle(const Replay *replay, uint32_t handle)
{
    return replay && handle < replay->image.allocation_count && replay->image.allocations[handle].size;
}

static const Replay *memory_slot(const ReplayServer *server, uint32_t handle)
{
    const Replay *active = server->slots[server->active];
    if (has_readback_handle(active, handle))
        return active;
    const Replay *other = server->slots[server->active ^ 1];
    return has_readback_handle(other, handle) ? other : NULL;
}

static uint32_t readback_range_result(const Replay *replay, RepRef ref, uint32_t bytes)
{
    if (!replay)
        return INVALID_HANDLE;
    return rep_has_range(&replay->image, ref, bytes) ? 0 : BAD_RANGE;
}

static bool send_memory_block(ReplayServer *server, const Request *request, const Replay *replay,
                              RepRef ref, uint32_t remaining)
{
    uint32_t result = readback_range_result(replay, ref, remaining);
    if (result)
        return send_readback_error(server, request, result);
    if (!remaining)
        return true;
    const uint8_t *data = ref_address(&replay->image, ref);
    uint8_t *payload = server->output + sizeof(Reply);
    const uint32_t capacity = PACKET_BYTES - sizeof(Reply) - sizeof(uint32_t);
    while (remaining) {
        uint32_t chunk = remaining < capacity ? remaining : capacity;
        uint32_t last = chunk == remaining;
        memcpy(payload, &last, sizeof(last));
        memcpy(payload + sizeof(last), data, chunk);
        if (!send_reply(server, request, GET_DATA, 0, payload, chunk + sizeof(last)))
            return false;
        remaining -= chunk;
        data += chunk;
    }
    return true;
}

static void send_readback(ReplayServer *server, const Request *request, const uint8_t *body)
{
    const bool memory_only = request->operation == GET_MEMORY;
    uint32_t fields[6];
    const uint32_t range_bytes = 3 * sizeof(uint32_t);
    Replay *replay = active_replay(server);
    uint32_t refusal = 0;
    if (server->trace)
        refusal = BAD_REQUEST;
    else if (!replay)
        refusal = memory_only && !server->slots[0] ? REPLAY_UNLOADED : NO_REPLAY;
    else if (memory_only ? (!request->bytes || request->bytes % range_bytes) : request->bytes != sizeof(fields))
        refusal = BAD_REQUEST;
    if (refusal) {
        send_readback_error(server, request, refusal);
        return;
    }
    if (memory_only) {
        for (uint32_t offset = 0; offset < request->bytes; offset += range_bytes) {
            memcpy(fields, body + offset, range_bytes);
            RepRef ref = {fields[0], fields[1]};
            if (!send_memory_block(server, request, memory_slot(server, ref.handle), ref, fields[2]))
                break;
        }
        return;
    }
    memcpy(fields, body, sizeof(fields));
    RepRef ref = {fields[0], fields[1]};
    const Replay *memory = memory_slot(server, ref.handle);
    uint32_t result = readback_range_result(memory, ref, fields[2]);
    if (replay->draw_count && fields[4] >= replay->draw_count)
        result = INVALID_DRAW;
    else if (!fields[2] && !result)
        result = BAD_RANGE;
    if (result) {
        send_readback_error(server, request, result);
        return;
    }
    uint32_t last_scene = replay->image.scene_count - 1;
    RenderOptions options = {
        .scene = fields[5] < last_scene ? fields[5] : last_scene,
        .draw = fields[4], .clear = body[12] != 0, .force_store = body[13] != 0, .finish_each_scene = true,
        .all_draws = request->operation == GET_SURFACE_ENABLE_DRAWS,
        .ignore_clear_mask = request->operation == GET_SURFACE_ENABLE_DRAWS,
    };
    if (!render(&server->graphics, replay, &options) || !signal_frame(&server->graphics)) {
        send_readback_error(server, request, BAD_RANGE);
        return;
    }
    send_memory_block(server, request, memory, ref, fields[2]);
}

static uint32_t choose_draw(ReplayServer *server, const uint8_t *body, uint32_t bytes)
{
    if (bytes != 8 || body[5] > 1 || server->trace)
        return BAD_REQUEST;
    if (!server->slots[0])
        return REPLAY_UNLOADED;
    Replay *active = active_replay(server);
    if (!active)
        return NO_REPLAY;
    unsigned int slot = body[5];
    uint32_t draw_count = slot_layout(server, slot)->draw_count;
    uint32_t draw;
    memcpy(&draw, body, sizeof(draw));
    if (draw >= draw_count)
        return INVALID_DRAW;
    bool active_slot = server->active == slot;
    RenderOptions options = {
        .scene = active->image.scene_count - 1, .draw = active_slot ? draw : UINT32_MAX,
        .clear = body[4] != 0, .force_store = true, .finish_each_scene = true,
        .all_draws = active_slot,
    };
    if (!render(&server->graphics, active, &options) || !signal_frame(&server->graphics))
        return BAD_RANGE;
    uint32_t index = draw / 8;
    uint8_t *mask = slot_mask(server, slot, false);
    memset(mask, 0, (draw_count + 7) / 8);
    memset(mask, 255, index);
    mask[index] = (1u << (1 + draw % 8)) - 1;
    return 0;
}

static uint32_t switch_slot(ReplayServer *server, unsigned int slot)
{
    if (server->trace)
        return BAD_REQUEST;
    if (!server->slots[0])
        return REPLAY_UNLOADED;
    if (slot >= 2)
        return INVALID_SLOT;
    Replay *replay = server->slots[slot];
    if (!replay) {
        server->active = NO_ACTIVE_SLOT;
        return REPLAY_FAILED;
    }
    server->active = slot;
    RenderOptions options = {
        .scene = replay->image.scene_count - 1, .draw = UINT32_MAX,
        .force_store = true, .finish_each_scene = true,
    };
    if (render(&server->graphics, replay, &options))
        signal_frame(&server->graphics);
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
        } else if (!server->slots[0]) {
            result = REPLAY_UNLOADED;
        } else {
            const Replay *layout = slot_layout(server, update->slot);
            bool clear = request->operation == SET_CLEAR;
            uint8_t *destination = slot_mask(server, update->slot, clear);
            uint32_t bits = clear ? layout->image.scene_count : layout->draw_count;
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
        uint32_t payload[3] = {server->trace ? 2 : 0, REPLAY_STATUS_VALUE, server->slots[0] != NULL};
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
        if (request.bytes == 1)
            result = switch_slot(server, body[0]);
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
                server->graphics.capture_armed = true;
                server->graphics.capture_busy = false;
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
            if (active_replay(server)) {
                server->trace_finish = body[0] != 0;
                server->trace_clear = body[1] != 0;
                server->trace = true;
                result = 0;
            } else {
                result = server->slots[0] ? NO_REPLAY : REPLAY_UNLOADED;
            }
        }
        break;
    case STOP_TRACE:
        if (!request.bytes && server->trace) {
            finish_pending(&server->graphics);
            server->trace = false;
            result = 0;
        }
        break;
    default:
        result = UNKNOWN_COMMAND;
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
    if (gpu->capture_armed) {
        bool busy = sceRazorGpuCaptureIsInProgress() != SCE_FALSE;
        if (gpu->capture_busy && !busy)
            gpu->capture_armed = false;
        gpu->capture_busy = busy;
    }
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
            if (!server->trace)
                finish_pending(&server->graphics);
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
    server->active = NO_ACTIVE_SLOT;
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
    bool success = replay && graphics_init(&graphics) && load_replay(argv[0], replay, NULL, NULL) == 0 &&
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
