#ifndef PSP2_REP_FORMAT_H
#define PSP2_REP_FORMAT_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

enum {
    REP_MAX_ALLOCATIONS = 0x14000,
    REP_MAX_TARGETS = 64,
    REP_MAX_JOBS = 512,
    REP_MAX_SCENES = 128,
    REP_MAX_RESULTS = 128,
    REP_MAX_DRAWS = 0x32000 / 8 - 1,
    REP_POOL_COUNT = 8
};

#define REP_NO_HANDLE UINT32_C(0xffffffff)
#define REP_NULL_ADDRESS UINT32_C(0xfffffffe)

enum RepMemoryType {
    REP_GPU_MEMORY, REP_COMMAND_MEMORY, REP_VERTEX_USSE, REP_FRAGMENT_USSE
};

typedef enum {
    REP_LOAD_OK = 0,
    REP_LOAD_OPEN_ERROR = 1,
    REP_LOAD_READ_ERROR = 2,
    REP_LOAD_ALLOCATION_ERROR = 4,
    REP_LOAD_INVALID_IMAGE = 6,
    REP_LOAD_TOO_MANY_SCENES = 7,
    REP_LOAD_TOO_MANY_JOBS = 8,
    REP_LOAD_TOO_MANY_TARGETS = 9,
    REP_LOAD_TOO_MANY_COMMANDS = 10,
    REP_LOAD_TOO_MANY_RESULTS = 15,
    REP_LOAD_TOO_MANY_PATCHES = 0x1005,
} RepLoadResult;

typedef bool (*RepLoadProgress)(void *context, uint32_t percent);

typedef struct {
    uint32_t handle;
    uint32_t offset;
} RepRef;

typedef struct {
    uint32_t flags;
    uint32_t reserved;
    uint32_t first_draw;
    uint32_t end_draw;
    uint32_t target;
    RepRef color;
    uint32_t color_surface[12];
    RepRef store_depth, store_stencil;
    RepRef load_depth, load_stencil;
    uint32_t depth_control, background_depth, background_control;
    uint32_t x_max, y_max;
    uint32_t yuv_profile[2][6];
} RepJob;

typedef struct {
    uint32_t id;
    uint32_t first_job, job_count;
    uint32_t color_bytes;
    uint32_t store_depth_bytes, store_stencil_bytes, load_depth_bytes, load_stencil_bytes;
    uint32_t color_clear_width;
    uint16_t depth_clear_width, load_depth_clear_width;
    uint16_t stencil_clear_width, load_stencil_clear_width;
    uint32_t color_clear[2], depth_clear, load_depth_clear, stencil_clear;
} RepScene;

typedef struct {
    uint32_t flags, width, height;
    uint16_t samples_x, samples_y;
    uint32_t tiling[4], scenes_per_target, sample_locations;
    uint32_t tile_indices[6], macrotile_counts, reserved[3];
} RepTarget;

typedef struct {
    uint32_t handle;
    uint32_t draw;
} RepCommand;

typedef struct {
    uint32_t destination, source, kind, destination_offset, source_offset;
} RepPatch;

typedef struct {
    uint32_t handle, kind;
} RepResult;

typedef struct {
    uint32_t size, pool_offset, gpu_address;
    unsigned int pool;
    long file_offset;
    uint8_t *data;
} RepAllocation;

typedef struct {
    uint32_t bytes, alignment;
} RepPoolLayout;

typedef struct {
    RepAllocation *allocations;
    uint32_t allocation_count;
    RepPoolLayout layout[REP_POOL_COUNT];
    RepTarget targets[REP_MAX_TARGETS];
    RepJob jobs[REP_MAX_JOBS];
    RepScene scenes[REP_MAX_SCENES];
    RepResult results[REP_MAX_RESULTS];
    uint32_t target_count, job_count, scene_count, result_count;
    RepCommand *commands;
    RepPatch *patches;
    uint32_t command_count, patch_count;
} RepImage;

bool rep_read(FILE *file, RepImage *image);
RepLoadResult rep_read_result(FILE *file, RepImage *image);
// Read validated payloads into the mapped allocation destinations in file order.
RepLoadResult rep_read_payloads(FILE *file, RepImage *image, RepLoadProgress progress, void *context);
bool rep_validate(const RepImage *image);
bool rep_same_draw_layout(const RepImage *base, const RepImage *alternate);
bool rep_relocate(RepImage *image);
bool rep_has_range(const RepImage *image, RepRef ref, uint32_t bytes);
void rep_destroy(RepImage *image);

#endif
