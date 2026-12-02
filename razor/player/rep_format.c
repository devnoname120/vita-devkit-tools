#include "rep_format.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* On-disk little-endian formats, matching the host REP compiler. */
typedef struct {
    uint32_t tag, size;
} BlockHeader;

typedef struct {
    uint32_t handle, bytes, alignment;
    uint16_t type, flags;
    uint32_t original_address;
} AllocationHeader;

_Static_assert(sizeof(BlockHeader) == 8, "REP block header");
_Static_assert(sizeof(AllocationHeader) == 20, "REP allocation descriptor");
_Static_assert(sizeof(RepTarget) == 80, "REP render target descriptor");
_Static_assert(sizeof(RepJob) == 176, "REP job descriptor");
_Static_assert(sizeof(RepScene) == 64, "REP scene descriptor");
_Static_assert(sizeof(RepPatch) == 20, "REP relocation entry");
_Static_assert(sizeof(RepCommand) == 8, "REP draw table entry");
_Static_assert(sizeof(RepResult) == 8, "REP result buffer descriptor");

static RepLoadResult allocation(FILE *file, RepImage *image, uint32_t bytes, long end)
{
    AllocationHeader disk;
    if (bytes < sizeof(disk))
        return REP_LOAD_INVALID_IMAGE;
    if (fread(&disk, sizeof(disk), 1, file) != 1)
        return REP_LOAD_READ_ERROR;
    if (disk.bytes != bytes - sizeof(disk) || !disk.bytes || !disk.alignment ||
        (disk.alignment & (disk.alignment - 1)) || disk.handle >= REP_MAX_ALLOCATIONS ||
        disk.type > REP_FRAGMENT_USSE || (disk.flags & ~3u))
        return REP_LOAD_INVALID_IMAGE;
    RepAllocation *entry = &image->allocations[disk.handle];
    if (entry->size)
        return REP_LOAD_INVALID_IMAGE;
    unsigned int pool = disk.type;
    if (pool != REP_COMMAND_MEMORY && (disk.flags & 1))
        pool += 4;
    RepPoolLayout *layout = &image->layout[pool];
    uint64_t offset = ((uint64_t)layout->bytes + disk.alignment - 1) & ~(uint64_t)(disk.alignment - 1);
    long position = ftell(file);
    if (offset + disk.bytes > UINT32_MAX)
        return REP_LOAD_ALLOCATION_ERROR;
    if (position < 0 || position > end ||
        (!(disk.flags & 2) && disk.bytes > (uint64_t)(end - position)))
        return REP_LOAD_READ_ERROR;
    *entry = (RepAllocation){
        .size = disk.bytes,
        .pool = pool,
        .pool_offset = (uint32_t)offset,
        .file_offset = disk.flags & 2 ? -1 : position,
    };
    if (disk.handle >= image->allocation_count)
        image->allocation_count = disk.handle + 1;
    layout->bytes = (uint32_t)offset + disk.bytes;
    if (disk.alignment > layout->alignment)
        layout->alignment = disk.alignment;
    return (disk.flags & 2) || fseek(file, (long)disk.bytes, SEEK_CUR) == 0
           ? REP_LOAD_OK : REP_LOAD_READ_ERROR;
}

static RepLoadResult table(FILE *file, void **table_data, uint32_t *count, uint32_t bytes,
                           uint32_t row_size, uint32_t capacity, RepLoadResult full)
{
    if (bytes / row_size > capacity - *count)
        return full;
    if (bytes % row_size)
        return REP_LOAD_INVALID_IMAGE;
    uint32_t rows = bytes / row_size;
    if (!rows)
        return REP_LOAD_OK;
    void *data = realloc(*table_data, (size_t)(*count + rows) * row_size);
    if (!data)
        return REP_LOAD_ALLOCATION_ERROR;
    *table_data = data;
    if (fread((uint8_t *)data + (size_t)*count * row_size, 1, bytes, file) != bytes)
        return REP_LOAD_READ_ERROR;
    *count += rows;
    return REP_LOAD_OK;
}

RepLoadResult rep_read_result(FILE *file, RepImage *image)
{
    if (fseek(file, 0, SEEK_END) != 0)
        return REP_LOAD_READ_ERROR;
    long end = ftell(file);
    if (end < (long)sizeof(BlockHeader) || fseek(file, 0, SEEK_SET) != 0)
        return REP_LOAD_READ_ERROR;
    image->allocations = calloc(REP_MAX_ALLOCATIONS, sizeof(*image->allocations));
    if (!image->allocations)
        return REP_LOAD_ALLOCATION_ERROR;

    bool draw_table_seen = false;
    for (long pos = 0; pos < end; pos = ftell(file)) {
        BlockHeader header;
        if (pos < 0 || fread(&header, sizeof(header), 1, file) != 1)
            return REP_LOAD_READ_ERROR;
        if ((header.tag & 0xffff00) != 0x1b2b00 || header.size < sizeof(header))
            return REP_LOAD_INVALID_IMAGE;
        uint32_t kind = header.tag & 255;
        uint32_t bytes = header.size - sizeof(header);
        // The stock writer can start directly with its allocation records.
        if (kind == 0 && pos != 0)
            return REP_LOAD_INVALID_IMAGE;
        if (kind == 1) {
            RepLoadResult result = allocation(file, image, bytes, end);
            if (result != REP_LOAD_OK)
                return result;
            continue;
        }
        if (header.size > (uint64_t)(end - pos))
            return REP_LOAD_READ_ERROR;
        switch (kind) {
        case 0:
            if (bytes)
                return REP_LOAD_INVALID_IMAGE;
            break;
        case 2: {
            void *rows = image->patches;
            RepLoadResult result = table(file, &rows, &image->patch_count, bytes,
                                         sizeof(RepPatch), 0x1f4000 / sizeof(RepPatch) - 1,
                                         REP_LOAD_TOO_MANY_PATCHES);
            image->patches = rows;
            if (result != REP_LOAD_OK)
                return result;
            break;
        }
        case 3:
            if (bytes != sizeof(RepJob))
                return REP_LOAD_INVALID_IMAGE;
            if (image->job_count == REP_MAX_JOBS)
                return REP_LOAD_TOO_MANY_JOBS;
            if (fread(&image->jobs[image->job_count++], bytes, 1, file) != 1)
                return REP_LOAD_READ_ERROR;
            break;
        case 4:
            if (bytes != sizeof(RepScene))
                return REP_LOAD_INVALID_IMAGE;
            if (image->scene_count == REP_MAX_SCENES)
                return REP_LOAD_TOO_MANY_SCENES;
            if (fread(&image->scenes[image->scene_count++], bytes, 1, file) != 1)
                return REP_LOAD_READ_ERROR;
            break;
        case 5:
            if (bytes != sizeof(RepTarget))
                return REP_LOAD_INVALID_IMAGE;
            if (image->target_count == REP_MAX_TARGETS)
                return REP_LOAD_TOO_MANY_TARGETS;
            if (fread(&image->targets[image->target_count++], bytes, 1, file) != 1)
                return REP_LOAD_READ_ERROR;
            break;
        case 6: {
            void *rows = image->commands;
            RepLoadResult result = table(file, &rows, &image->command_count, bytes, sizeof(RepCommand),
                                         REP_MAX_DRAWS, REP_LOAD_TOO_MANY_COMMANDS);
            image->commands = rows;
            if (result != REP_LOAD_OK)
                return result;
            draw_table_seen = true;
            break;
        }
        case 7:
            if (bytes != sizeof(RepResult))
                return REP_LOAD_INVALID_IMAGE;
            if (image->result_count == REP_MAX_RESULTS)
                return REP_LOAD_TOO_MANY_RESULTS;
            if (fread(&image->results[image->result_count++], bytes, 1, file) != 1)
                return REP_LOAD_READ_ERROR;
            break;
        default:
            return REP_LOAD_INVALID_IMAGE;
        }
    }
    return image->scene_count && image->job_count && draw_table_seen && image->target_count
           ? REP_LOAD_OK : REP_LOAD_INVALID_IMAGE;
}

bool rep_read(FILE *file, RepImage *image)
{
    return rep_read_result(file, image) == REP_LOAD_OK;
}

static int compare_file_offsets(const void *first, const void *second)
{
    long lhs = (*(const RepAllocation *const *)first)->file_offset;
    long rhs = (*(const RepAllocation *const *)second)->file_offset;
    return (lhs > rhs) - (lhs < rhs);
}

RepLoadResult rep_read_payloads(FILE *file, RepImage *image, RepLoadProgress progress, void *context)
{
    enum { REPLAY_FILE_WINDOW_BYTES = 2 * 1024 * 1024 };
    // The metadata pass leaves the stream at the validated file end.
    long extent = ftell(file);
    if (extent <= 0 || fseek(file, 0, SEEK_SET) != 0)
        return REP_LOAD_READ_ERROR;
    const RepAllocation **ordered = NULL;
    if (image->allocation_count) {
        ordered = malloc((size_t)image->allocation_count * sizeof(*ordered));
        if (!ordered)
            return REP_LOAD_ALLOCATION_ERROR;
    }
    uint32_t count = 0;
    for (uint32_t i = 0; i < image->allocation_count; ++i) {
        const RepAllocation *entry = &image->allocations[i];
        if (entry->size && entry->file_offset >= 0)
            ordered[count++] = entry;
    }
    if (count > 1)
        qsort(ordered, count, sizeof(*ordered), compare_file_offsets);

    size_t capacity = extent < REPLAY_FILE_WINDOW_BYTES ? (size_t)extent : REPLAY_FILE_WINDOW_BYTES;
    uint8_t *window = malloc(capacity);
    if (!window) {
        free(ordered);
        return REP_LOAD_ALLOCATION_ERROR;
    }
    RepLoadResult result = REP_LOAD_READ_ERROR;
    uint32_t index = 0;
    for (uint64_t start = 0; start < (uint64_t)extent;) {
        uint64_t remaining = (uint64_t)extent - start;
        size_t bytes = remaining < capacity ? (size_t)remaining : capacity;
        if (fread(window, 1, bytes, file) != bytes)
            goto done;
        uint64_t end = start + bytes;
        while (index < count && (uint64_t)ordered[index]->file_offset < end) {
            const RepAllocation *entry = ordered[index];
            uint64_t offset = (uint64_t)entry->file_offset;
            uint64_t stop = offset + entry->size;
            uint64_t first = start > offset ? start : offset;
            uint64_t last = end < stop ? end : stop;
            memcpy(entry->data + (first - offset), window + (first - start), (size_t)(last - first));
            if (stop > end)
                break;
            ++index;
        }
        start = end;
        if (progress && !progress(context, (uint32_t)(start * 100 / (uint64_t)extent)))
            goto done;
    }
    // The stock buffered reader publishes the last percentage again at EOF.
    if (index == count && (!progress || progress(context, 100)))
        result = REP_LOAD_OK;
done:
    free(window);
    free(ordered);
    return result;
}

bool rep_has_range(const RepImage *image, RepRef ref, uint32_t bytes)
{
    if (ref.handle >= image->allocation_count)
        return false;
    uint32_t size = image->allocations[ref.handle].size;
    return size && ref.offset <= size && bytes <= size - ref.offset;
}

static bool gpu_range(const RepImage *image, RepRef ref, uint32_t bytes)
{
    return ref.handle == REP_NO_HANDLE || (rep_has_range(image, ref, bytes) &&
           (image->allocations[ref.handle].pool & 3) == REP_GPU_MEMORY);
}

bool rep_validate(const RepImage *image)
{
    for (uint32_t i = 0; i < image->result_count; ++i) {
        const RepResult *result = &image->results[i];
        if (result->handle == REP_NO_HANDLE ||
            !gpu_range(image, (RepRef){result->handle, 0}, result->kind == 1 ? 8 : 1))
            return false;
    }
    for (uint32_t i = 0; i < image->target_count; ++i) {
        const RepTarget *target = &image->targets[i];
        if (!target->width || !target->height || target->width > 4096 || target->height > 4096 ||
            !target->samples_x || !target->samples_y || target->samples_x > 2 || target->samples_y > 2 ||
            !(target->scenes_per_target / 2) || target->scenes_per_target / 2 > UINT16_MAX)
            return false;
    }
    for (uint32_t i = 0; i < image->scene_count; ++i) {
        const RepScene *scene = &image->scenes[i];
        if (!scene->job_count || scene->first_job >= image->job_count ||
            scene->job_count > image->job_count - scene->first_job ||
            scene->color_clear_width > sizeof(scene->color_clear) ||
            scene->depth_clear_width > sizeof(scene->depth_clear))
            return false;
        for (uint32_t j = 0; j < scene->job_count; ++j) {
            const RepJob *job = &image->jobs[scene->first_job + j];
            if (job->target >= image->target_count || job->first_draw > job->end_draw ||
                job->end_draw > REP_MAX_DRAWS ||
                (!image->command_count && job->first_draw != job->end_draw) ||
                !gpu_range(image, job->color, scene->color_bytes) ||
                !gpu_range(image, job->store_depth, scene->store_depth_bytes) ||
                !gpu_range(image, job->store_stencil, scene->store_stencil_bytes) ||
                !gpu_range(image, job->load_depth, scene->load_depth_bytes) ||
                !gpu_range(image, job->load_stencil, scene->load_stencil_bytes))
                return false;
        }
    }
    uint32_t previous = 0;
    for (uint32_t i = 0; i < image->command_count; ++i) {
        const RepCommand *command = &image->commands[i];
        if ((command->draw >> 3) < previous ||
            !rep_has_range(image, (RepRef){command->handle, 0}, sizeof(uint32_t)))
            return false;
        const RepAllocation *allocation = &image->allocations[command->handle];
        if (allocation->pool != REP_COMMAND_MEMORY || allocation->size % 4 ||
            allocation->file_offset < 0)
            return false;
        previous = command->draw >> 3;
    }
    return true;
}

bool rep_same_draw_layout(const RepImage *base, const RepImage *alternate)
{
    // Mask bits keep their meaning when the draw and scene ranges agree.
    if (base->job_count != alternate->job_count || base->scene_count != alternate->scene_count)
        return false;
    for (uint32_t i = 0; i < base->job_count; ++i) {
        if (base->jobs[i].first_draw != alternate->jobs[i].first_draw ||
            base->jobs[i].end_draw != alternate->jobs[i].end_draw)
            return false;
    }
    for (uint32_t i = 0; i < base->scene_count; ++i) {
        if (base->scenes[i].first_job != alternate->scenes[i].first_job ||
            base->scenes[i].job_count != alternate->scenes[i].job_count)
            return false;
    }
    return true;
}

static bool patch_word(RepImage *image, const RepPatch *patch)
{
    RepRef dest = {patch->destination, patch->destination_offset};
    if ((dest.offset & 3) || !rep_has_range(image, dest, 4))
        return false;
    const RepAllocation *destination = &image->allocations[dest.handle];
    if ((uintptr_t)(destination->data + dest.offset) & 3)
        return false;
    uint32_t *word = (uint32_t *)(destination->data + dest.offset);
    uint32_t address = 0;
    if (patch->source != REP_NULL_ADDRESS) {
        RepRef src = {patch->source, patch->source_offset};
        if ((patch->kind == 1 || patch->kind == 11 || patch->kind == 13) && (int32_t)src.offset < 0) {
            // The shader may add a byte or vertex offset to a base preceding
            // the saved range. Keep the signed offset for the patch itself.
            src.offset = 0;
        }
        if (!rep_has_range(image, src, 1) ||
            image->allocations[src.handle].pool == REP_COMMAND_MEMORY)
            return false;
        address = image->allocations[src.handle].gpu_address + patch->source_offset;
    }
    switch (patch->kind) {
    case 0:   // Vertex Processing State PDS base.
        *word = (*word & 0xf0000000) | (address >> 4);
        break;
    case 1:   // DOUTD DMA address.
    case 11:  // PDS buffer.
        *word = address;
        break;
    case 2:   // DOUTU instruction page and aligned byte offset.
        *word = (*word & 0xff000000) | ((address >> 24) & 15) | ((address & 0x7ffff8) << 1);
        break;
    case 3:   // Texture base.
        *word = (*word & 3) | (address & ~3u);
        break;
    case 4:   // Secondary fragment PDS base.
    case 6:   // Primary fragment PDS base.
        *word = (*word & 0xf8000000) | ((address >> 4) & 0x7ffffff);
        break;
    case 5:
        *word = (*word & ~0x4000u) | ((address >> 31) << 14);
        break;
    case 7:
        *word = (*word & ~0x2000u) | ((address >> 31) << 13);
        break;
    case 8: { // Indexed draw PDS base follows the optional index and instance words.
        unsigned int offset = 2 + ((*word >> 22) & 1) + ((*word >> 23) & 1);
        if (!rep_has_range(image, dest, 4 * (offset + 1)))
            return false;
        word[offset] = (word[offset] & 0xf0000000) | (address >> 4);
        break;
    }
    case 9:
        if (!rep_has_range(image, dest, 8))
            return false;
        word[1] = (word[1] & 1) | (address & ~1u);
        break;
    case 10:  // PHAS and absolute branch address in the current shader page.
        *word = (*word & 0xfff00000) | ((address >> 3) & 0xfffff);
        break;
    case 12:
        if (patch->destination == patch->source)
            address = 0;
        *word = (*word & 0xfc000000) | (address >> 6);
        break;
    case 13:  // 32-bit immediate split across two USSE words.
        if (!rep_has_range(image, dest, 8))
            return false;
        word[0] = (word[0] & 0xffe00000) | (address & 0x1fffff);
        word[1] = (word[1] & 0xfffc0e0f) | (((address >> 21) & 31) << 4) | ((address >> 26) << 12);
        break;
    default:
        return false;
    }
    return true;
}

bool rep_relocate(RepImage *image)
{
    for (uint32_t i = 0; i < image->patch_count; ++i) {
        if (!patch_word(image, &image->patches[i])) {
            fprintf(stderr, "Invalid REP relocation %lu (type %lu)\n",
                    (unsigned long)i, (unsigned long)image->patches[i].kind);
            return false;
        }
    }
    return true;
}

void rep_destroy(RepImage *image)
{
    free(image->allocations);
    free(image->commands);
    free(image->patches);
}
