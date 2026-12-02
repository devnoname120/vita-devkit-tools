/* OpenCSD bridge for a single, already deframed PTM stream. */
#include <opencsd/c_api/opencsd_c_api.h>
#include <opencsd/ptm/trc_pkt_types_ptm.h>

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/* The Python consumer opts into this little-endian internal stream. The
 * high nibble is the record kind and the low nibble is its field count. */
enum packed_kind {
    PACKED_RANGE = 1, PACKED_TIMESTAMP, PACKED_BOUNDARY, PACKED_CONTEXT,
    PACKED_WAYPOINT, PACKED_SYNC, PACKED_RESTART, PACKED_CYCLE, PACKED_GAP,
    PACKED_STAMP, PACKED_EXCEPTION,
};

static int packed_output;
static char packed_buffer[256 * 1024];

static int write_packed(uint8_t kind, const uint64_t *values, size_t count)
{
    uint8_t record[1 + 9 * sizeof(uint64_t)];
    record[0] = (uint8_t)((kind << 4) | count);
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    memcpy(record + 1, values, count * sizeof(uint64_t));
#else
    for (size_t i = 0; i < count; ++i) {
        uint64_t value = values[i];
        for (unsigned j = 0; j < sizeof value; ++j)
            record[1 + i * sizeof value + j] = (uint8_t)(value >> (8 * j));
    }
#endif
    size_t size = 1 + count * sizeof(uint64_t);
    return fwrite(record, 1, size, stdout) == size ? 0 : -1;
}

#define WRITE_RECORD(kind, format, ...) \
    (packed_output ? write_packed(kind, (const uint64_t[]){__VA_ARGS__}, \
                                  sizeof((const uint64_t[]){__VA_ARGS__}) / sizeof(uint64_t)) \
                   : printf(format, __VA_ARGS__))

struct executable_image {
    uint8_t *data;
    size_t size;
};

struct executable_region {
    uint32_t address;
    uint32_t size;
    const uint8_t *data;
};

struct executable_map {
    struct executable_region *regions;
    size_t count;
};

struct decode_output {
    const struct executable_map *code;
    int instruction_ranges;
    int is_waypoint;
    ocsd_trc_index_t waypoint_index;
    ocsd_vaddr_t waypoint_address;
    unsigned waypoint_address_bits;
};

static int compare_regions(const void *a, const void *b)
{
    uint32_t left = ((const struct executable_region *)a)->address;
    uint32_t right = ((const struct executable_region *)b)->address;
    return (left > right) - (left < right);
}

static uint32_t read_code(const void *context, ocsd_vaddr_t address, ocsd_mem_space_acc_t space,
                          uint32_t requested, uint8_t *destination)
{
    (void)space;
    const struct executable_map *map = context;
    size_t low = 0, high = map->count;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        if ((uint64_t)map->regions[middle].address + map->regions[middle].size <= address)
            low = middle + 1;
        else
            high = middle;
    }
    uint32_t copied = 0;
    for (size_t i = low; i < map->count && copied < requested; ++i) {
        const struct executable_region *region = &map->regions[i];
        if (address < region->address)
            break;
        uint32_t offset = (uint32_t)(address - region->address);
        uint32_t available = region->size - offset;
        uint32_t remaining = requested - copied;
        uint32_t bytes = available < remaining ? available : remaining;
        memcpy(destination + copied, region->data + offset, bytes);
        copied += bytes;
        address += bytes;
    }
    return copied;
}

static ocsd_err_t map_image(const char *path, struct executable_image *image)
{
    int file = open(path, O_RDONLY);
    if (file < 0) {
        perror(path);
        return OCSD_ERR_MEM_ACC_FILE_NOT_FOUND;
    }
    struct stat info;
    if (fstat(file, &info) < 0 || info.st_size <= 0 || (uintmax_t)info.st_size > SIZE_MAX) {
        fprintf(stderr, "ptm_decode: invalid executable image extent in %s\n", path);
        close(file);
        return OCSD_ERR_MEM_ACC_RANGE_INVALID;
    }
    image->size = (size_t)info.st_size;
    image->data = mmap(NULL, image->size, PROT_READ, MAP_PRIVATE, file, 0);
    int map_error = errno;
    close(file);
    if (image->data == MAP_FAILED) {
        errno = map_error;
        perror(path);
        return OCSD_ERR_MEM;
    }
    return OCSD_OK;
}

static int64_t direct_call_target(const struct executable_map *code, const ocsd_generic_trace_elem *item)
{
    if (!item->last_instr_exec || item->last_i_subtype != OCSD_S_INSTR_BR_LINK || item->last_instr_sz != 4 ||
        item->last_i_type != OCSD_INSTR_BR)
        return -1;
    uint32_t site = (uint32_t)(item->en_addr - 4);
    uint8_t instruction[4];
    if (read_code(code, site, OCSD_MEM_SPACE_ANY, sizeof(instruction), instruction) != sizeof(instruction))
        return -1;
    uint32_t first = instruction[0] | (uint32_t)instruction[1] << 8;
    uint32_t second = instruction[2] | (uint32_t)instruction[3] << 8;
    uint32_t target;
    if (item->isa == ocsd_isa_arm) {
        uint32_t word = first | second << 16;
        int blx = (word & 0xfe000000) == 0xfa000000;
        if (!blx && (word & 0x0f000000) != 0x0b000000)
            return -1;
        uint32_t displacement = (word & 0xffffff) << 2;
        if (blx)
            displacement |= (word >> 23) & 2;
        target = site + 8 + displacement - ((displacement & 0x2000000) << 1);
    } else if (item->isa == ocsd_isa_thumb2) {
        uint32_t kind = second & 0xd000;
        if ((first & 0xf800) != 0xf000 || (kind != 0xc000 && kind != 0xd000))
            return -1;
        uint32_t sign = first >> 10 & 1;
        uint32_t i1 = ~((second >> 13) ^ sign) & 1;
        uint32_t i2 = ~((second >> 11) ^ sign) & 1;
        uint32_t displacement = sign << 24 | i1 << 23 | i2 << 22 |
                                (first & 0x3ff) << 12 | (second & 0x7ff) << 1;
        uint32_t base = site + 4;
        if (kind == 0xc000)
            base &= ~UINT32_C(3);
        target = base + displacement - (sign << 25);
    } else {
        return -1;
    }
    return target;
}

static void observe_waypoint(const void *context, ocsd_datapath_op_t operation,
                             ocsd_trc_index_t index, const void *packet,
                             uint32_t bytes, const uint8_t *raw)
{
    (void)bytes;
    (void)raw;
    if (operation != OCSD_OP_DATA || !packet)
        return;
    struct decode_output *output = (struct decode_output *)context;
    const ocsd_ptm_pkt *item = packet;
    output->is_waypoint = item->type == PTM_PKT_WPOINT_UPDATE;
    if (output->is_waypoint) {
        output->waypoint_index = index;
        output->waypoint_address = item->addr.val;
        output->waypoint_address_bits = item->addr.valid_bits;
    }
}

static int confirmed_range(const struct decode_output *output, ocsd_trc_index_t packet,
                           const ocsd_generic_trace_elem *item)
{
    if (!output->is_waypoint || output->waypoint_index != packet)
        return 1;
    // OpenCSD can emit its incomplete walk before reporting unavailable memory.
    // A waypoint confirms the range only if it falls in the final instruction.
    ocsd_vaddr_t address = output->waypoint_address;
    return output->waypoint_address_bits == 32 && item->st_addr <= address && address < item->en_addr &&
           item->en_addr - address <= item->last_instr_sz;
}

static ocsd_datapath_resp_t emit(const void *context, ocsd_trc_index_t packet,
                                uint8_t source, const ocsd_generic_trace_elem *item)
{
    const struct decode_output *output = context;
    (void)source;
    if (output->instruction_ranges && item->elem_type != OCSD_GEN_TRC_ELEM_INSTR_RANGE)
        return OCSD_RESP_CONT;

    int result;
    switch (item->elem_type) {
    case OCSD_GEN_TRC_ELEM_INSTR_RANGE:
        if (!confirmed_range(output, packet, item)) {
            if (output->instruction_ranges)
                return OCSD_RESP_CONT;
            result = WRITE_RECORD(PACKED_BOUNDARY, "boundary %" PRIu64 " %d %d\n",
                                  (uint64_t)packet, OCSD_GEN_TRC_ELEM_I_RANGE_NOPATH, 0);
        } else if (output->instruction_ranges) {
            if (!item->num_instr_range || (item->isa != ocsd_isa_arm && item->isa != ocsd_isa_thumb2))
                return OCSD_RESP_CONT;
            result = printf("instruction-range %" PRIu64 " %" PRIu64 " %" PRIu64 " %u\n",
                            (uint64_t)packet, (uint64_t)item->st_addr, (uint64_t)item->en_addr,
                            item->isa == ocsd_isa_arm ? 1 : 2);
        } else {
            result = WRITE_RECORD(PACKED_RANGE, "range %" PRIu64 " %" PRIu64 " %" PRIu64 " %u %d %u %u %d %" PRId64 "\n",
                            (uint64_t)packet, (uint64_t)item->st_addr, (uint64_t)item->en_addr,
                            item->num_instr_range, (int)item->last_i_subtype,
                            item->last_instr_exec, item->last_instr_sz,
                            item->has_cc && item->cycle_count <= INT32_MAX ? (int)item->cycle_count : -1,
                            direct_call_target(output->code, item));
        }
        break;
    case OCSD_GEN_TRC_ELEM_TIMESTAMP:
        result = WRITE_RECORD(PACKED_TIMESTAMP, "timestamp %" PRIu64 " %" PRIu64 " %d\n",
                        (uint64_t)packet, item->timestamp,
                        item->has_cc && item->cycle_count <= INT32_MAX ? (int)item->cycle_count : -1);
        break;
    case OCSD_GEN_TRC_ELEM_NO_SYNC:
        result = WRITE_RECORD(PACKED_BOUNDARY, "boundary %" PRIu64 " %d %u\n", (uint64_t)packet,
                        (int)item->elem_type, (unsigned)item->unsync_eot_info);
        break;
    case OCSD_GEN_TRC_ELEM_TRACE_ON:
        result = WRITE_RECORD(PACKED_BOUNDARY, "boundary %" PRIu64 " %d %u\n", (uint64_t)packet,
                        (int)item->elem_type, (unsigned)item->trace_on_reason);
        break;
    case OCSD_GEN_TRC_ELEM_EXCEPTION:
        result = WRITE_RECORD(PACKED_BOUNDARY, "boundary %" PRIu64 " %d %" PRIu64 " %u\n", (uint64_t)packet,
                        (int)item->elem_type, item->excep_ret_addr ? (uint64_t)item->en_addr : 0,
                        (unsigned)item->exception_number);
        break;
    case OCSD_GEN_TRC_ELEM_ADDR_NACC:
    case OCSD_GEN_TRC_ELEM_ADDR_UNKNOWN:
    case OCSD_GEN_TRC_ELEM_EXCEPTION_RET:
    case OCSD_GEN_TRC_ELEM_I_RANGE_NOPATH:
    case OCSD_GEN_TRC_ELEM_EO_TRACE:
        result = WRITE_RECORD(PACKED_BOUNDARY, "boundary %" PRIu64 " %d %" PRIu64 "\n",
                        (uint64_t)packet, (int)item->elem_type,
                        item->elem_type == OCSD_GEN_TRC_ELEM_ADDR_NACC ? (uint64_t)item->st_addr : 0);
        break;
    case OCSD_GEN_TRC_ELEM_PE_CONTEXT:
        result = WRITE_RECORD(PACKED_CONTEXT, "context %" PRIu64 " %u %u\n",
                        (uint64_t)packet, item->context.ctxt_id_valid, item->context.context_id);
        break;
    default:
        return OCSD_RESP_CONT;
    }
    return result >= 0 ? OCSD_RESP_CONT : OCSD_RESP_FATAL_SYS_ERR;
}

static ocsd_datapath_resp_t accept_packet(const void *context, ocsd_datapath_op_t operation,
                                         ocsd_trc_index_t index, const void *packet)
{
    (void)context;
    (void)operation;
    (void)index;
    (void)packet;
    return OCSD_RESP_CONT;
}

struct packet_index_state {
    int needs_address;
    int has_timestamp;
};

static void emit_packet_index(const void *context, ocsd_datapath_op_t operation,
                              ocsd_trc_index_t index, const void *packet,
                              uint32_t bytes, const uint8_t *raw)
{
    (void)raw;
    if (operation != OCSD_OP_DATA || !packet)
        return;
    const ocsd_ptm_pkt *item = packet;
    struct packet_index_state *state = (struct packet_index_state *)context;
    switch (item->type) {
    case PTM_PKT_I_SYNC:
        printf("isync %" PRIu64 " %d\n", (uint64_t)index, (int)item->i_sync_reason);
        state->needs_address = 0;
        break;
    case PTM_PKT_TIMESTAMP:
        printf("stamp %" PRIu64 " %u %" PRIu64 " %u\n",
               (uint64_t)index, bytes, item->timestamp, item->ts_update_bits);
        state->needs_address = 1;
        break;
    case PTM_PKT_A_SYNC:
        printf("align %" PRIu64 " %u\n", (uint64_t)index, bytes);
        break;
    case PTM_PKT_BRANCH_ADDRESS:
        if (state->needs_address && !item->exception.bits.present && item->addr.pkt_bits == 32 &&
            (item->curr_isa == ocsd_isa_arm || item->curr_isa == ocsd_isa_thumb2)) {
            uint32_t address = (uint32_t)item->addr.val | (item->curr_isa == ocsd_isa_thumb2);
            unsigned flags = item->context.curr_NS << 3 | item->context.curr_Hyp << 1;
            printf("branch %" PRIu64 " %u %" PRIu32 " %u\n", (uint64_t)index, bytes, address, flags);
            state->needs_address = 0;
        }
        break;
    case PTM_PKT_ATOM:
    case PTM_PKT_WPOINT_UPDATE:
        break;
    default:
        // A native RZR decoder only accepts the packet types above.
        printf("gap %" PRIu64 "\n", (uint64_t)index);
        state->needs_address = 0;
        break;
    }
}

static void emit_cycle_index(const void *context, ocsd_datapath_op_t operation,
                             ocsd_trc_index_t index, const void *packet,
                             uint32_t bytes, const uint8_t *raw)
{
    if (operation != OCSD_OP_DATA || !packet)
        return;
    const ocsd_ptm_pkt *item = packet;
    struct packet_index_state *state = (struct packet_index_state *)context;
    switch (item->type) {
    case PTM_PKT_A_SYNC:
        return;
    case PTM_PKT_WPOINT_UPDATE:
        // A waypoint update records an executed address without a cycle delta.
        if (item->addr.valid_bits == 32) {
            // Five address bytes encode the ISA in the waypoint itself.
            if (bytes >= 6 && item->curr_isa == ocsd_isa_arm)
                WRITE_RECORD(PACKED_WAYPOINT, "cycle_waypoint %" PRIu64 " %" PRIu64 "\n",
                             (uint64_t)index, (uint64_t)item->addr.val);
            else
                WRITE_RECORD(PACKED_WAYPOINT, "cycle_waypoint %" PRIu64 "\n", (uint64_t)index);
            return;
        }
        break;
    case PTM_PKT_I_SYNC:
        if (item->i_sync_reason == iSync_Periodic && item->addr.valid_bits == 32) {
            WRITE_RECORD(PACKED_SYNC, "cycle_sync %" PRIu64 " %" PRIu64 "\n",
                   (uint64_t)index, (uint64_t)item->addr.val & ~UINT64_C(1));
            return;
        }
        if (item->i_sync_reason == iSync_TraceEnable && item->addr.valid_bits == 32) {
            uint64_t target = (uint64_t)item->addr.val & ~UINT64_C(1);
            if (state->has_timestamp && item->cc_valid && item->cycle_count && item->cycle_count != UINT32_MAX)
                WRITE_RECORD(PACKED_RESTART, "cycle_restart %" PRIu64 " %" PRIu64 " %" PRIu32 "\n",
                             (uint64_t)index, target, item->cycle_count);
            else
                WRITE_RECORD(PACKED_RESTART, "cycle_restart %" PRIu64 " %" PRIu64 "\n", (uint64_t)index, target);
            return;
        }
        break;
    case PTM_PKT_TIMESTAMP:
        state->has_timestamp = 1;
        // A valid timestamp supplies clock bits independently of whether
        // cycle-accurate tracing also supplies a cycle count.
        if (item->cc_valid) {
            if (item->cycle_count != UINT32_MAX)
                WRITE_RECORD(PACKED_CYCLE, "cycle %" PRIu64 " %" PRIu32 " %d %d\n",
                             (uint64_t)index, item->cycle_count, 0, -1);
            else
                WRITE_RECORD(PACKED_GAP, "cycle_gap %" PRIu64 "\n", (uint64_t)index);
        }
        // The PFT R bit signals a change since the previous timestamp.
        if (bytes && raw && (raw[0] & 4))
            WRITE_RECORD(PACKED_STAMP, "cycle_stamp %" PRIu64 " %" PRIu64 " %u %d\n",
                         (uint64_t)index, item->timestamp, item->ts_update_bits, 1);
        else
            WRITE_RECORD(PACKED_STAMP, "cycle_stamp %" PRIu64 " %" PRIu64 " %u\n",
                         (uint64_t)index, item->timestamp, item->ts_update_bits);
        return;
    case PTM_PKT_ATOM:
    case PTM_PKT_BRANCH_ADDRESS:
        if (item->cc_valid && item->cycle_count != UINT32_MAX &&
            (item->type != PTM_PKT_ATOM || item->atom.num == 1)) {
            int64_t target = -1;
            if (item->type == PTM_PKT_BRANCH_ADDRESS) {
                if (item->addr.valid_bits != 32)
                    break;
                if (item->exception.bits.present) {
                    WRITE_RECORD(PACKED_EXCEPTION, "cycle_exception %" PRIu64 " %" PRIu32 "\n",
                                 (uint64_t)index, item->cycle_count);
                    return;
                }
                target = (int64_t)(item->addr.val & ~UINT64_C(1));
            }
            WRITE_RECORD(PACKED_CYCLE, "cycle %" PRIu64 " %" PRIu32 " %d %" PRIi64 "\n",
                         (uint64_t)index, item->cycle_count, 1, target);
            return;
        }
        break;
    default:
        break;
    }
    WRITE_RECORD(PACKED_GAP, "cycle_gap %" PRIu64 "\n", (uint64_t)index);
}

/* Stock PFT timing advances across exceptions and counted I-sync packets. */
static void emit_stock_clock_index(const void *context, ocsd_datapath_op_t operation,
                                   ocsd_trc_index_t index, const void *packet,
                                   uint32_t bytes, const uint8_t *raw)
{
    (void)context;
    (void)bytes;
    (void)raw;
    if (operation != OCSD_OP_DATA || !packet)
        return;
    const ocsd_ptm_pkt *item = packet;
    switch (item->type) {
    case PTM_PKT_A_SYNC:
        if (!index)   /* The archive reader supplies initial transport sync. */
            return;
        break;
    case PTM_PKT_WPOINT_UPDATE:
        return;
    case PTM_PKT_I_SYNC:
        if (item->i_sync_reason == iSync_Periodic)
            return;
        if (item->i_sync_reason != iSync_TraceEnable && item->i_sync_reason != iSync_TraceRestartAfterOverflow)
            break;
        /* Fall through to advance the stock PA clock on a counted overflow I-sync.
           The ordinary cycle index still marks that packet as loss. */
    case PTM_PKT_ATOM:
    case PTM_PKT_BRANCH_ADDRESS:
    case PTM_PKT_TIMESTAMP:
        if (!item->cc_valid || item->cycle_count == UINT32_MAX ||
            (item->type == PTM_PKT_ATOM && item->atom.num != 1))
            break;
        unsigned flow = item->type == PTM_PKT_BRANCH_ADDRESS || item->type == PTM_PKT_ATOM;
        printf("stock_step %" PRIu64 " %" PRIu32 " %u\n", (uint64_t)index, item->cycle_count, flow);
        if (item->type == PTM_PKT_TIMESTAMP)
            printf("stock_stamp %" PRIu64 " %" PRIu64 " %u\n",
                   (uint64_t)index, item->timestamp, item->ts_update_bits);
        return;
    default:
        break;
    }
    printf("stock_gap %" PRIu64 "\n", (uint64_t)index);
}

static uint32_t word(const char *argument)
{
    char *end;
    errno = 0;
    unsigned long long value = strtoull(argument, &end, 0);
    if (errno || end == argument || *end || value > UINT32_MAX) {
        fprintf(stderr, "ptm_decode: invalid unsigned word %s\n", argument);
        exit(2);
    }
    return (uint32_t)value;
}

static int feed(dcd_tree_handle_t decoder, FILE *trace)
{
    static uint8_t buffer[65536];
    uint64_t index = 0;
    size_t bytes;
    while ((bytes = fread(buffer, 1, sizeof buffer, trace)) != 0) {
        uint32_t used;
        if ((uint64_t)(ocsd_trc_index_t)(index + bytes) != index + bytes) {
            fputs("ptm_decode: input exceeds OpenCSD's index width\n", stderr);
            return 1;
        }
        ocsd_datapath_resp_t result = ocsd_dt_process_data(decoder, OCSD_OP_DATA, index, (uint32_t)bytes,
                                                        buffer, &used);
        if (!OCSD_DATA_RESP_IS_CONT(result) || used != bytes)
            return 1;
        index += used;
    }
    uint32_t used = 0;
    return ferror(trace) ||
           !OCSD_DATA_RESP_IS_CONT(ocsd_dt_process_data(decoder, OCSD_OP_EOT, index, 0, NULL, &used));
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--packed-v1") == 0) {
        if (argc == 2)
            return puts("PTM1") < 0;
        packed_output = 1;
        setvbuf(stdout, packed_buffer, _IOFBF, sizeof packed_buffer);
        --argc;
        ++argv;
    }
    int packet_index = argc > 1 && strcmp(argv[1], "--packet-index") == 0;
    int cycle_index = argc > 1 && strcmp(argv[1], "--cycle-index") == 0;
    int stock_clock_index = argc > 1 && strcmp(argv[1], "--stock-clock-index") == 0;
    int instruction_ranges = argc > 1 && strcmp(argv[1], "--instruction-ranges") == 0;
    int packets_only = packet_index || cycle_index || stock_clock_index;
    if (packets_only || instruction_ranges) {
        --argc;
        ++argv;
    }
    if (argc < 6 || (argc - 6) % 4 != 0 || (packets_only && argc != 6)
        || (packed_output && (packet_index || stock_clock_index || instruction_ranges))) {
        fputs("usage: ptm_decode [--packet-index|--cycle-index|--stock-clock-index|--instruction-ranges] "
              "TRACE SOURCE ETMCR ETMIDR ETMCCER "
              "[FILE ADDRESS OFFSET BYTES]...\n",
              stderr);
        return 2;
    }
    ocsd_ptm_cfg cfg = {.reg_idr = word(argv[4]), .reg_ctrl = word(argv[3]), .reg_ccer = word(argv[5]),
                        .reg_trc_id = word(argv[2]), .arch_ver = ARCH_V7, .core_prof = profile_CortexA};
    FILE *trace = strcmp(argv[1], "-") == 0 ? stdin : fopen(argv[1], "rb");
    if (!trace) {
        perror(argv[1]);
        return 1;
    }
    dcd_tree_handle_t decoder = ocsd_create_dcd_tree(OCSD_TRC_SRC_SINGLE, 0);
    if (!decoder) {
        fputs("ptm_decode: could not allocate an OpenCSD decoder\n", stderr);
        fclose(trace);
        return 1;
    }
    uint8_t channel = 0;
    struct packet_index_state index_state = {0};
    ocsd_err_t error = ocsd_dt_create_decoder(decoder, OCSD_BUILTIN_DCD_PTM,
                                              packets_only ? OCSD_CREATE_FLG_PACKET_PROC :
                                              OCSD_CREATE_FLG_FULL_DECODER, &cfg, &channel);
    unsigned num_images = 0;
    struct executable_image *images = NULL;
    struct executable_map code = {0};
    struct decode_output output = {.code = &code, .instruction_ranges = instruction_ranges};
    if (error == OCSD_OK && argc > 6) {
        size_t count = (size_t)(argc - 6) / 4;
        images = calloc(count, sizeof(*images));
        code.regions = calloc(count, sizeof(*code.regions));
        if (!images || !code.regions)
            error = OCSD_ERR_MEM;
    }
    for (int i = 6; error == OCSD_OK && i < argc;) {
        const char *path = argv[i];
        struct executable_image *image = &images[num_images];
        error = map_image(path, image);
        if (error != OCSD_OK)
            break;
        ++num_images;
        do {
            uint32_t address = word(argv[i + 1]);
            uint32_t offset = word(argv[i + 2]);
            uint32_t size = word(argv[i + 3]);
            if (!size || (uint64_t)offset + size > image->size ||
                (uint64_t)address + size > UINT64_C(0x100000000)) {
                fprintf(stderr, "ptm_decode: executable mapping outside file or address space in %s\n", path);
                error = OCSD_ERR_MEM_ACC_RANGE_INVALID;
                break;
            }
            code.regions[code.count++] = (struct executable_region){address, size, image->data + offset};
            i += 4;
        } while (error == OCSD_OK && i < argc && strcmp(argv[i], path) == 0);
    }
    if (error == OCSD_OK && code.count) {
        qsort(code.regions, code.count, sizeof(*code.regions), compare_regions);
        for (size_t i = 1; i < code.count; ++i) {
            const struct executable_region *previous = &code.regions[i - 1];
            if ((uint64_t)previous->address + previous->size > code.regions[i].address) {
                fputs("ptm_decode: overlapping executable mappings\n", stderr);
                error = OCSD_ERR_MEM_ACC_OVERLAP;
                break;
            }
        }
        if (error == OCSD_OK) {
            // Keep declared address holes even when regions share a file.
            // Adjacent regions can still supply one instruction together.
            error = ocsd_dt_add_callback_mem_acc(decoder, 0, UINT32_MAX, OCSD_MEM_SPACE_ANY, read_code, &code);
        }
    }
    if (error == OCSD_OK && packets_only) {
        error = ocsd_dt_attach_packet_callback(decoder, channel, OCSD_C_API_CB_PKT_MON,
                                               stock_clock_index ? (void *)emit_stock_clock_index :
                                               cycle_index ? (void *)emit_cycle_index : (void *)emit_packet_index,
                                               &index_state);
        if (error == OCSD_OK)
            error = ocsd_dt_attach_packet_callback(decoder, channel, OCSD_C_API_CB_PKT_SINK,
                                                   (void *)accept_packet, NULL);
    } else if (error == OCSD_OK) {
        error = ocsd_dt_attach_packet_callback(decoder, channel, OCSD_C_API_CB_PKT_MON,
                                               (void *)observe_waypoint, &output);
        if (error == OCSD_OK)
            error = ocsd_dt_set_gen_elem_outfn(decoder, emit, &output);
    }
    int failed = error != OCSD_OK || feed(decoder, trace) || fflush(stdout);
    if (failed) {
        char message[512] = {0};
        if (error == OCSD_OK) {
            ocsd_trc_index_t index;
            error = ocsd_get_last_err(&index, &channel, message, sizeof message);
        }
        fprintf(stderr, "ptm_decode: OpenCSD stopped (%d) %s\n", error, message);
    }
    ocsd_destroy_dcd_tree(decoder);
    for (unsigned i = 0; i < num_images; ++i)
        munmap(images[i].data, images[i].size);
    free(images);
    free(code.regions);
    fclose(trace);
    return failed;
}
