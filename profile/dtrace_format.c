/* Render native DTrace records using the host libdtrace consumer. */
#define _GNU_SOURCE
#include <dtrace.h>
#include <errno.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef DTRACE_O_NOSYS
#define DTRACE_O_NOSYS 0
#endif

/* stdin and stdout carry length-prefixed records from dtrace_script.py. */
struct request {
    uint32_t format_size;
    uint32_t count;
    uint32_t data_size;
};

struct vita_record {
    uint16_t action, reserved;
    uint32_t size, offset;
    uint16_t alignment, format;
    uint64_t arg, uarg;
};

_Static_assert(sizeof(struct vita_record) == 32, "Vita record layout");
enum { MAX_FORMAT = 0x10000, MAX_RECORDS = 2048, MAX_DATA = 128 * 1024,
       MAX_AGG_DATA = 2 * MAX_DATA, MAX_TEXT = 1024 * 1024, VITA_CPUS = 4 };
#define AGG_SNAPSHOT UINT32_MAX
#define AGG_RESULTS (UINT32_MAX - 1)
#define TARGET_SYMBOLS (UINT32_MAX - 2)
#define PROCESS_SYMBOLS (UINT32_MAX - 3)
#define FORMAT_OPTION (UINT32_MAX - 4)
#define FORMAT_TYPE (UINT32_MAX - 5)
#define FORMAT_BUFFERED (UINT32_MAX - 6)
#define AGG_PRINT (UINT32_MAX - 7)
#define AGG_SORTED_RESULTS (UINT32_MAX - 8)
#define BUFFER_FRAME UINT32_MAX

/* libdtrace already loads the CTF library. Keep formatter builds that link
   only libdtrace working on installations with a separate CTF library. */
#pragma weak ctf_type_name

/* The opaque formats live for this one capture and are reused by ID. */
static void *formats[UINT16_MAX + 1];
static unsigned char data[MAX_AGG_DATA + 1];
static char text[MAX_TEXT];

struct agg_layout {
    struct agg_layout *next;
    dtrace_aggdesc_t desc;
};

struct printed_aggregation {
    struct printed_aggregation *next;
    dtrace_aggdesc_t *desc;
};

struct target_symbol {
    uint64_t begin, end, highest_end;
    char *module, *name;
    uint32_t pid;
};

struct consumer {
    struct agg_layout *layouts;
    dtrace_eprobedesc_t *event;
    const char *pattern;
    size_t pending;
    struct target_symbol *symbols;
    size_t symbol_count;
    unsigned char options[MAX_FORMAT];
    unsigned int cpus;
    uint32_t pending_cpu;
    int buffered;
    int buffered_registered;
    int sorted_results;
    size_t *buffered_text_size;
};

/* The formatter process opens one vectored libdtrace session. Its user
   symbol callback shares that session's explicitly supplied target maps. */
static struct consumer consumer;

static int copy_snapshot(dtrace_bufdesc_t *buf, struct consumer *consumer, uint32_t cpu, size_t limit)
{
    if (buf->dtbd_cpu >= consumer->cpus || consumer->pending > limit) {
        errno = EINVAL;
        return -1;
    }
    buf->dtbd_size = 0;
    if (buf->dtbd_cpu == cpu) {
        buf->dtbd_size = consumer->pending;
        if (consumer->pending)
            memcpy(buf->dtbd_data, data, consumer->pending);
        consumer->pending = 0;
    }
    buf->dtbd_oldest = buf->dtbd_drops = buf->dtbd_errors = 0;
    return 0;
}

static void options_cpu_all(void *options)
{
    /* The native library supplies an options DOF to this vector. In
       per-CPU mode, emulate the target's default all-CPU option readback. */
    dof_hdr_t *hdr = options;
    dof_sec_t *sections = (void *)((char *)options + hdr->dofh_secoff);
    for (uint32_t i = 0; i < hdr->dofh_secnum; ++i) {
        const dof_sec_t *section = &sections[i];
        if (section->dofs_type != DOF_SECT_OPTDESC)
            continue;
        dof_optdesc_t *values = (void *)((char *)options + section->dofs_offset);
        for (size_t j = 0; j < section->dofs_size / sizeof(*values); ++j) {
            if (values[j].dofo_option == DTRACEOPT_CPU)
                values[j].dofo_value = (uint64_t)DTRACE_CPUALL;
        }
    }
}

static int ioctl_device(void *context, int command, void *argument)
{
    struct consumer *consumer = context;
    switch ((unsigned)command) {
    case DTRACEIOC_CONF:
        *(dtrace_conf_t *)argument = (dtrace_conf_t) {
            .dtc_difversion = 2, .dtc_difintregs = 8, .dtc_diftupregs = 8,
            .dtc_ctfmodel = 1, .dtc_maxbufs = consumer->cpus,
        };
        return 0;
    case DTRACEIOC_ENABLE: {
        const dof_hdr_t *options = argument;
        if (options->dofh_loadsz > sizeof(consumer->options))
            break;
        memcpy(consumer->options, argument, options->dofh_loadsz);
        if (consumer->cpus > 1)
            options_cpu_all(consumer->options);
        return 0;
    }
    case DTRACEIOC_DOFGET: {
        dof_hdr_t *options = argument;
        const dof_hdr_t *saved = (void *)consumer->options;
        size_t size = options->dofh_loadsz;
        if (size > saved->dofh_loadsz)
            size = saved->dofh_loadsz;
        memcpy(options, saved, size);
        return 0;
    }
    case DTRACEIOC_GO:
    case DTRACEIOC_STOP:
        *(processorid_t *)argument = 0;
        return 0;
    case DTRACEIOC_STATUS:
        memset(argument, 0, sizeof(dtrace_status_t));
        return 0;
    case DTRACEIOC_BUFSNAP:
        return copy_snapshot(argument, consumer, 0, MAX_DATA);
    case DTRACEIOC_AGGSNAP:
        return copy_snapshot(argument, consumer, consumer->pending_cpu, MAX_AGG_DATA);
    case DTRACEIOC_AGGDESC: {
        dtrace_aggdesc_t *request = argument;
        for (struct agg_layout *row = consumer->layouts; row; row = row->next) {
            if (row->desc.dtagd_id != request->dtagd_id)
                continue;
            int count = request->dtagd_nrecs;
            if (count > row->desc.dtagd_nrecs)
                count = row->desc.dtagd_nrecs;
            memcpy(request, &row->desc, offsetof(dtrace_aggdesc_t, dtagd_rec) +
                   (size_t)count * sizeof(row->desc.dtagd_rec[0]));
            return 0;
        }
        break;
    }
    case DTRACEIOC_EPROBE: {
        dtrace_eprobedesc_t *request = argument;
        if (request->dtepd_epid == 1) {
            /* Aggregation layouts have a local metadata-only owner. */
            *request = (dtrace_eprobedesc_t) { .dtepd_epid = 1, .dtepd_probeid = 1 };
            return 0;
        }
        const dtrace_eprobedesc_t *event = consumer->event;
        if (!event || request->dtepd_epid != event->dtepd_epid)
            break;
        int count = request->dtepd_nrecs;
        if (count > event->dtepd_nrecs)
            count = event->dtepd_nrecs;
        memcpy(request, event, offsetof(dtrace_eprobedesc_t, dtepd_rec) +
               (size_t)count * sizeof(event->dtepd_rec[0]));
        return 0;
    }
    case DTRACEIOC_PROBES: {
        dtrace_probedesc_t *desc = argument;
        *desc = (dtrace_probedesc_t) { .dtpd_id = 1, .dtpd_provider = "dtrace",
                                      .dtpd_name = "record" };
        return 0;
    }
    case DTRACEIOC_FORMAT: {
        dtrace_fmtdesc_t *desc = argument;
        if (!consumer->pattern)
            break;
        int size = strlen(consumer->pattern) + 1;
        if (desc->dtfd_length >= size)
            memcpy(desc->dtfd_string, consumer->pattern, size);
        desc->dtfd_length = size;
        return 0;
    }
    }
    errno = ENOENT;
    return -1;
}

static int cpu_online(void *context, int cpu)
{
    const struct consumer *consumer = context;
    return cpu >= 0 && (unsigned int)cpu < consumer->cpus ? 0 : -1;
}

static long system_option(void *context, int option)
{
    const struct consumer *consumer = context;
    if (option == _SC_NPROCESSORS_CONF || option == _SC_NPROCESSORS_ONLN)
        return consumer->cpus;
    return sysconf(option);
}

static const struct target_symbol *find_symbol(const struct consumer *state, uint32_t pid, uint64_t address)
{
    size_t lo = 0, hi = state->symbol_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const struct target_symbol *row = &state->symbols[mid];
        if (row->pid < pid || (row->pid == pid && row->begin <= address))
            lo = mid + 1;
        else
            hi = mid;
    }
    while (lo > 0) {
        const struct target_symbol *row = &state->symbols[--lo];
        if (row->pid != pid || row->highest_end <= address)
            break;
        if (row->end > address)
            return row;
    }
    return NULL;
}

static int lookup_symbol(void *context, GElf_Addr address, GElf_Sym *symbol, dtrace_syminfo_t *info)
{
    const struct target_symbol *row = find_symbol(context, 0, address);
    if (row) {
        if (symbol) {
            *symbol = (GElf_Sym) {
                .st_value = row->begin, .st_size = row->end - row->begin,
                .st_info = GELF_ST_INFO(STB_GLOBAL, STT_FUNC),
            };
        }
        if (info) {
            *info = (dtrace_syminfo_t) { .dts_object = row->module, .dts_name = row->name };
        }
        return 0;
    }
    errno = ENOENT;
    return -1;
}

/* Classic Linux libdtrace calls this public entry for %A and uaddr().
   Its default implementation would interpret the Vita PID as a host PID. */
int dtrace_uaddr2str(dtrace_hdl_t *dt, pid_t pid, uint64_t address, char *output, int capacity)
{
    (void)dt;
    const struct target_symbol *row = pid ? find_symbol(&consumer, (uint32_t)pid, address) : NULL;
    if (!row)
        return snprintf(output, capacity, "0x%" PRIx64, address);
    if (address == row->begin)
        return snprintf(output, capacity, "%s`%s", row->module, row->name);
    return snprintf(output, capacity, "%s`%s+0x%" PRIx64, row->module, row->name, address - row->begin);
}

static const dtrace_vector_t device = {
    .dtv_ioctl = ioctl_device, .dtv_lookup_by_addr = lookup_symbol,
    .dtv_cpu_status = cpu_online, .dtv_sysconf = system_option,
};

static int acknowledge(void)
{
    const uint32_t ack[2] = {0, 0};
    return fwrite(ack, sizeof(ack), 1, stdout) != 1 || fflush(stdout) != 0;
}

static char *read_string(uint32_t size)
{
    if (!size || size > MAX_FORMAT)
        return NULL;
    char *result = malloc(size);
    if (!result)
        return NULL;
    if (fread(result, 1, size, stdin) != size || memchr(result, 0, size) != result + size - 1) {
        free(result);
        return NULL;
    }
    return result;
}

static int read_symbols(struct consumer *consumer, uint32_t count, int scoped)
{
    if (consumer->symbols || !count)
        return 1;
    consumer->symbols = calloc(count, sizeof(consumer->symbols[0]));
    if (!consumer->symbols)
        return 1;
    for (uint32_t i = 0; i < count; ++i) {
        struct target_symbol *row = &consumer->symbols[i];
        uint64_t bounds[2];
        uint32_t lengths[2];
        if ((scoped && fread(&row->pid, sizeof(row->pid), 1, stdin) != 1) ||
            fread(bounds, sizeof(bounds), 1, stdin) != 1 || bounds[0] >= bounds[1] ||
            fread(lengths, sizeof(lengths), 1, stdin) != 1)
            return 1;
        if (i && (row[-1].pid > row->pid || (row[-1].pid == row->pid && bounds[0] <= row[-1].begin)))
            return 1;
        row->begin = bounds[0];
        row->end = bounds[1];
        row->highest_end = bounds[1];
        if (i && row[-1].pid == row->pid && row[-1].highest_end > row->highest_end)
            row->highest_end = row[-1].highest_end;
        consumer->symbol_count = i + 1;
        row->module = read_string(lengths[0]);
        if (!row->module)
            return 1;
        row->name = read_string(lengths[1]);
        if (!row->name)
            return 1;
    }
    return acknowledge();
}

static int read_layout(dtrace_recdesc_t *native, uint32_t count, uint32_t extent)
{
    for (uint32_t i = 0; i < count; ++i) {
        struct vita_record field;
        if (fread(&field, sizeof(field), 1, stdin) != 1 || field.offset > extent ||
            field.size > extent - field.offset) {
            fputs("Invalid DTrace record extent\n", stderr);
            return 1;
        }
        if (field.action == DTRACEACT_USTACK || field.action == DTRACEACT_JSTACK) {
            uint32_t depth = DTRACE_USTACK_NFRAMES(field.arg);
            uint64_t bytes = ((uint64_t)depth + 2) * 8 + DTRACE_USTACK_STRSIZE(field.arg);
            if (!depth || bytes > field.size || field.size - bytes >= 8)
                return 1;
        }
        if (field.action == DTRACEACT_STACK && (!field.arg || field.size / 4 != field.arg || field.size % 4))
            return 1;
        native[i] = (dtrace_recdesc_t) {
            .dtrd_action = field.action, .dtrd_size = field.size, .dtrd_offset = field.offset,
            .dtrd_alignment = field.alignment, .dtrd_format = field.format,
            .dtrd_arg = field.arg, .dtrd_uarg = field.uarg,
        };
    }
    return 0;
}

static int snapshot(dtrace_hdl_t *dt, struct consumer *consumer, const struct request *request)
{
    if (consumer->cpus > 1 &&
        (fread(&consumer->pending_cpu, sizeof(consumer->pending_cpu), 1, stdin) != 1 ||
         consumer->pending_cpu >= consumer->cpus))
        return 1;
    for (uint32_t i = 0; i < request->count; ++i) {
        uint32_t header[3];
        if (fread(header, sizeof(header), 1, stdin) != 1 || !header[0] || header[1] > MAX_AGG_DATA ||
            header[2] < 2 || header[2] > MAX_RECORDS)
            return 1;
        struct agg_layout *row = calloc(1, offsetof(struct agg_layout, desc.dtagd_rec) +
                                           header[2] * sizeof(row->desc.dtagd_rec[0]));
        if (!row)
            return 1;
        row->next = consumer->layouts;
        consumer->layouts = row;
        row->desc.dtagd_id = header[0];
        row->desc.dtagd_epid = 1;
        row->desc.dtagd_size = header[1];
        row->desc.dtagd_nrecs = header[2];
        if (read_layout(row->desc.dtagd_rec, header[2], header[1]))
            return 1;
        /* llquantize is absent from the Vita SDK. Oracle's reducer divides
           by the parameter word, which is zero in a new per-CPU slot. */
        if (consumer->cpus > 1 && row->desc.dtagd_rec[header[2] - 1].dtrd_action == DTRACEAGG_LLQUANTIZE)
            return 1;
        /* A compiler statement pointer is meaningful only in the compiler
           process. The aggregate payload already contains its variable ID. */
        for (uint32_t record = 0; record < header[2]; ++record)
            row->desc.dtagd_rec[record].dtrd_uarg = 0;
    }
    if (fread(data, 1, request->data_size, stdin) != request->data_size)
        return 1;
    consumer->pending = request->data_size;
    if (dtrace_aggregate_snap(dt) < 0 || consumer->pending)
        return 1;
    return acknowledge();
}

static int write_aggregation(const dtrace_aggdata_t *row, void *arg)
{
    const struct consumer *consumer = arg;
    uint32_t size = row->dtada_size;
    if (fwrite(&size, sizeof(size), 1, stdout) != 1 ||
        fwrite(&row->dtada_normal, sizeof(row->dtada_normal), 1, stdout) != 1 ||
        fwrite(row->dtada_data, 1, size, stdout) != size)
        return DTRACE_AGGWALK_ERROR;
    if (consumer->cpus > 1) {
        size_t extent = row->dtada_desc->dtagd_rec[row->dtada_desc->dtagd_nrecs - 1].dtrd_size;
        if (!row->dtada_percpu)
            return DTRACE_AGGWALK_ERROR;
        for (unsigned int cpu = 0; cpu < consumer->cpus; ++cpu) {
            if (fwrite(row->dtada_percpu[cpu], 1, extent, stdout) != extent)
                return DTRACE_AGGWALK_ERROR;
        }
    }
    return DTRACE_AGGWALK_NEXT;
}

static int format_option(dtrace_hdl_t *dt, const struct request *request)
{
    const char *const names[] = {
        [12] = "quiet", [19] = "stackindent", [20] = "rawbytes",
        [23] = "aggsortkey", [24] = "aggsortrev", [25] = "aggsortpos", [26] = "aggsortkeypos",
    };
    uint32_t value;
    uint32_t option = request->count;
    if (option >= sizeof(names) / sizeof(names[0]) || !names[option])
        return 1;
    if (!request->data_size && (option == 19 || option >= 23))
        return dtrace_setopt(dt, names[option], "unset") || acknowledge();
    if (request->data_size != sizeof(value) || fread(&value, sizeof(value), 1, stdin) != 1)
        return 1;
    /* Positions beyond the largest input tuple or join fall back to zero. */
    if ((option == 25 || option == 26) && value >= MAX_RECORDS)
        value = 0;
    char number[16];
    snprintf(number, sizeof(number), "%" PRIu32, value);
    int boolean = option == 12 || option == 20;
    const char *argument = boolean ? (value ? "true" : "false") : number;
    return dtrace_setopt(dt, names[option], argument) || acknowledge();
}

static int format_type(dtrace_hdl_t *dt, const struct request *request)
{
    char declaration[128], resolved[512];
    uint32_t extent = request->data_size;
    if (request->count || !extent || extent > sizeof(declaration) ||
        fread(declaration, 1, extent, stdin) != extent ||
        memchr(declaration, 0, extent) != declaration + extent - 1)
        return 1;

    dtrace_typeinfo_t info;
    const char *name = "(unknown)";
    if (ctf_type_name && !dtrace_type_strcompile(dt, declaration, &info) &&
        ctf_type_name(info.dtt_ctfp, info.dtt_type, resolved, sizeof(resolved)))
        name = resolved;
    uint32_t length = strlen(name);
    return fwrite(&length, sizeof(length), 1, stdout) != 1 ||
           fwrite(name, 1, length, stdout) != length || fflush(stdout) != 0;
}

static int buffered_output(const dtrace_bufdata_t *chunk, void *arg)
{
    struct consumer *consumer = arg;
    const dtrace_recdesc_t *record = chunk->dtbda_recdesc;
    const dtrace_aggdata_t *aggregate = chunk->dtbda_aggdata;
    if (consumer->sorted_results) {
        if (!(chunk->dtbda_flags & DTRACE_BUFDATA_AGGLAST))
            return DTRACE_HANDLE_OK;
        return aggregate && write_aggregation(aggregate, consumer) == DTRACE_AGGWALK_NEXT ?
               DTRACE_HANDLE_OK : DTRACE_HANDLE_ABORT;
    }
    size_t length = strlen(chunk->dtbda_buffered);
    if (length > sizeof(text))
        return DTRACE_HANDLE_ABORT;
    if (consumer->buffered_text_size) {
        size_t *used = consumer->buffered_text_size;
        if (length > sizeof(text) - *used)
            return DTRACE_HANDLE_ABORT;
        memcpy(text + *used, chunk->dtbda_buffered, length);
        *used += length;
    }
    uint64_t variable = aggregate ? aggregate->dtada_desc->dtagd_varid : 0;
    uint32_t header[] = {
        BUFFER_FRAME, length, (chunk->dtbda_probe ? 1 : 0) | (record ? 2 : 0) | (aggregate ? 4 : 0),
        chunk->dtbda_flags, record ? record->dtrd_action : 0, record ? record->dtrd_size : 0,
        record ? record->dtrd_offset : 0, aggregate ? aggregate->dtada_desc->dtagd_id : 0,
        variable, variable >> 32,
        aggregate ? aggregate->dtada_desc->dtagd_nrecs : 0,
    };
    unsigned char data_prefix[16] = {0};
    if (aggregate && record) {
        if (record->dtrd_offset > aggregate->dtada_size ||
            record->dtrd_size > aggregate->dtada_size - record->dtrd_offset)
            return DTRACE_HANDLE_ABORT;
        size_t size = record->dtrd_size < sizeof(data_prefix) ? record->dtrd_size : sizeof(data_prefix);
        memcpy(data_prefix, aggregate->dtada_data + record->dtrd_offset, size);
    }
    return fwrite(header, sizeof(header), 1, stdout) != 1 ||
           fwrite(data_prefix, sizeof(data_prefix), 1, stdout) != 1 ||
           fwrite(chunk->dtbda_buffered, 1, length, stdout) != length
        ? DTRACE_HANDLE_ABORT : DTRACE_HANDLE_OK;
}

static int register_buffered(dtrace_hdl_t *dt, struct consumer *consumer)
{
    if (!consumer->buffered_registered && dtrace_handle_buffered(dt, buffered_output, consumer))
        return 1;
    consumer->buffered_registered = 1;
    return 0;
}

static int start_buffered(dtrace_hdl_t *dt, struct consumer *consumer, const struct request *request)
{
    if (consumer->buffered || request->count || request->data_size ||
        register_buffered(dt, consumer))
        return 1;
    consumer->buffered = 1;
    return acknowledge();
}

static int include_printed(const dtrace_aggdata_t *row, void *arg)
{
    if (row->dtada_desc->dtagd_flags & DTRACE_AGD_PRINTED) {
        struct printed_aggregation **list = arg;
        struct printed_aggregation *saved = malloc(sizeof(*saved));
        if (!saved)
            return DTRACE_AGGWALK_ERROR;
        *saved = (struct printed_aggregation){ *list, row->dtada_desc };
        *list = saved;
        row->dtada_desc->dtagd_flags &= ~DTRACE_AGD_PRINTED;
    }
    return DTRACE_AGGWALK_NEXT;
}

static int sorted_aggregations(dtrace_hdl_t *dt, struct consumer *consumer)
{
    if (register_buffered(dt, consumer))
        return -1;
    /* The public printer reaches the option-aware sorted walk in libdtrace.
       Make previously printed rows available and keep the raw row at AGGLAST. */
    struct printed_aggregation *printed = NULL;
    int result = dtrace_aggregate_walk(dt, include_printed, &printed);
    if (result == 0) {
        consumer->sorted_results = 1;
        result = dtrace_aggregate_print(dt, NULL, NULL);
        consumer->sorted_results = 0;
    }
    while (printed) {
        struct printed_aggregation *saved = printed;
        printed = saved->next;
        saved->desc->dtagd_flags |= DTRACE_AGD_PRINTED;
        free(saved);
    }
    return result;
}

static int results(dtrace_hdl_t *dt, struct consumer *consumer, int sorted)
{
    const uint32_t end = 0;
    int result = sorted ? sorted_aggregations(dt, consumer) :
                          dtrace_aggregate_walk(dt, write_aggregation, consumer);
    return result < 0 ||
           fwrite(&end, sizeof(end), 1, stdout) != 1 || fflush(stdout) != 0;
}

static ssize_t save_text(void *cookie, const char *bytes, size_t size)
{
    size_t *used = cookie;
    if (size > sizeof(text) - *used) {
        errno = EOVERFLOW;
        return 0;
    }
    memcpy(text + *used, bytes, size);
    *used += size;
    return size;
}

static int consume_record(const dtrace_probedata_t *probe, const dtrace_recdesc_t *record, void *arg)
{
    (void)probe;
    (void)arg;
    return record ? DTRACE_CONSUME_THIS : DTRACE_CONSUME_NEXT;
}

static int consume_action(dtrace_hdl_t *dt, FILE *output, struct consumer *consumer,
                          const dtrace_recdesc_t *fields, const struct request *request, const char *pattern)
{
    /* The caller sends exactly one action here. Offsets still refer to the
       complete event, but its first word identifies this local descriptor. */
    size_t size = offsetof(dtrace_eprobedesc_t, dtepd_rec) + request->count * sizeof(*fields);
    dtrace_eprobedesc_t *event = calloc(1, size);
    if (!event)
        return -1;
    memcpy(&event->dtepd_epid, data, sizeof(event->dtepd_epid));
    event->dtepd_probeid = 1;
    event->dtepd_size = request->data_size;
    event->dtepd_nrecs = request->count;
    memcpy(event->dtepd_rec, fields, request->count * sizeof(*fields));
    /* Only the first record of an action selects the format. */
    for (uint32_t i = 1; i < request->count; ++i)
        event->dtepd_rec[i].dtrd_format = 0;
    consumer->event = event;
    consumer->pattern = pattern;
    consumer->pending = request->data_size;
    int result = dtrace_consume(dt, output, NULL, consume_record, NULL);
    free(event);
    consumer->event = NULL;
    consumer->pattern = NULL;
    return result < 0 || consumer->pending ? -1 : (int)request->count;
}

static int render(dtrace_hdl_t *dt, struct consumer *consumer, const struct request *request)
{
    char pattern[MAX_FORMAT];
    dtrace_recdesc_t native[MAX_RECORDS];
    if (request->format_size > sizeof(pattern) || !request->count || request->count > MAX_RECORDS ||
        request->data_size < sizeof(uint32_t) ||
        fread(pattern, 1, request->format_size, stdin) != request->format_size ||
        (request->format_size && memchr(pattern, 0, request->format_size) != pattern + request->format_size - 1) ||
        read_layout(native, request->count, request->data_size) ||
        fread(data, 1, request->data_size, stdin) != request->data_size) {
        fputs("Invalid DTrace format request\n", stderr);
        return 1;
    }
    data[request->data_size] = 0;
    unsigned action = native[0].dtrd_action;
    if (action == DTRACEACT_STACK || action == DTRACEACT_USTACK || action == DTRACEACT_JSTACK ||
        action == DTRACEACT_DIFEXPR) {
        if (request->count != 1 || request->format_size)
            return 1;
    } else if (action != DTRACEACT_PRINTF) {
        uint64_t libaction = native[0].dtrd_arg;
        int printa = action == DTRACEACT_PRINTA;
        unsigned count = libaction == 16 || libaction == 18 ? 2 : 1;
        if (!printa && (action != DTRACEACT_LIBACT || libaction < 15 || libaction > 18 ||
                       request->count != count || request->format_size))
            return 1;
        for (uint32_t i = 0; i < request->count; ++i) {
            if (native[i].dtrd_action != action || native[i].dtrd_uarg != native[0].dtrd_uarg ||
                (!printa && native[i].dtrd_arg != libaction) ||
                (i == 0 || printa ? native[i].dtrd_size != sizeof(dtrace_aggvarid_t) :
                 native[i].dtrd_size != 4 && native[i].dtrd_size != 8))
                return 1;
            if (!printa)
                native[i].dtrd_arg = DIF_SUBR_MAX + 1 + libaction;
        }
    }
    size_t used = 0;
    /* The callback supplies a C string. Keep the complete ordinary text of
       explicit formats, including a NUL written by a %c conversion. */
    int plain = !consumer->buffered || action == DTRACEACT_PRINTF || action == DTRACEACT_PRINTA;
    FILE *output = plain ? fopencookie(&used, "w", (cookie_io_functions_t){ .write = save_text }) : NULL;
    if (plain && !output) {
        perror("fopencookie");
        return 1;
    }
    int consumed = 0;
    if (action == DTRACEACT_PRINTF) {
        void **format = &formats[native[0].dtrd_format];
        if (request->format_size && !*format)
            *format = dtrace_printf_create(dt, pattern);
        const dtrace_probedata_t probe = { .dtpda_handle = dt, .dtpda_data = (char *)data };
        consumed = *format ? dtrace_fprintf(dt, output, *format, &probe, native, request->count,
                                            data, request->data_size) : -1;
    } else if (plain) {
        consumed = consume_action(dt, output, consumer, native, request,
                                  request->format_size ? pattern : NULL);
    }
    if (consumer->buffered && (!plain || (consumed > 0 && (uint32_t)consumed <= request->count))) {
        struct request replay = *request;
        if (action == DTRACEACT_PRINTF)
            replay.count = consumed;
        consumer->buffered_text_size = plain ? NULL : &used;
        int replayed = consume_action(dt, NULL, consumer, native, &replay,
                                      request->format_size ? pattern : NULL);
        consumer->buffered_text_size = NULL;
        if (!plain || replayed < 0)
            consumed = replayed;
    }
    int closed = output ? fclose(output) : 0;
    if (closed != 0) {
        perror("DTrace formatted output");
        return 1;
    }
    if (consumed < 1 || (uint32_t)consumed > request->count) {
        fprintf(stderr, "DTrace formatting failed: %s\n", dtrace_errmsg(dt, dtrace_errno(dt)));
        return 1;
    }
    uint32_t reply[] = { consumed, used };
    return fwrite(reply, sizeof(reply), 1, stdout) != 1 ||
           fwrite(text, 1, used, stdout) != used || fflush(stdout) != 0;
}

int main(int argc, char **argv)
{
    int per_cpu = argc == 2 && strcmp(argv[1], "--aggpercpu") == 0;
    if (argc != 1 && !per_cpu)
        return 2;
    consumer.cpus = per_cpu ? VITA_CPUS : 1;
    int error;
    dtrace_hdl_t *dt = dtrace_vopen(DTRACE_VERSION, DTRACE_O_NOSYS | DTRACE_O_ILP32, &error, &device, &consumer);
    if (!dt) {
        fprintf(stderr, "dtrace_open: %s\n", dtrace_errmsg(NULL, error));
        return 1;
    }
    if ((per_cpu && dtrace_setopt(dt, "aggpercpu", NULL)) ||
        dtrace_setopt(dt, "cpu", "0") || dtrace_setopt(dt, "aggsize", "256k") ||
        dtrace_setopt(dt, "bufsize", "128k") || dtrace_setopt(dt, "aggrate", "0") ||
        dtrace_setopt(dt, "switchrate", "0") || dtrace_go(dt)) {
        fprintf(stderr, "dtrace_go: %s\n", dtrace_errmsg(dt, dtrace_errno(dt)));
        dtrace_close(dt);
        return 1;
    }
    struct request request;
    size_t read;
    int result = 0;
    while ((read = fread(&request, 1, sizeof(request), stdin)) != 0) {
        if (read != sizeof(request) ||
            request.data_size > (request.format_size == AGG_SNAPSHOT ? MAX_AGG_DATA : MAX_DATA))
            result = 1;
        else if (request.format_size == TARGET_SYMBOLS || request.format_size == PROCESS_SYMBOLS)
            result = read_symbols(&consumer, request.count, request.format_size == PROCESS_SYMBOLS);
        else if (request.count > MAX_RECORDS)
            result = 1;
        else if (request.format_size == AGG_SNAPSHOT)
            result = snapshot(dt, &consumer, &request);
        else if (request.format_size == AGG_RESULTS || request.format_size == AGG_SORTED_RESULTS)
            result = request.count || request.data_size ||
                     results(dt, &consumer, request.format_size == AGG_SORTED_RESULTS);
        else if (request.format_size == FORMAT_OPTION)
            result = format_option(dt, &request);
        else if (request.format_size == FORMAT_TYPE)
            result = format_type(dt, &request);
        else if (request.format_size == FORMAT_BUFFERED)
            result = start_buffered(dt, &consumer, &request);
        else if (request.format_size == AGG_PRINT)
            result = request.count || request.data_size || !consumer.buffered ||
                     dtrace_aggregate_print(dt, NULL, NULL) || acknowledge();
        else
            result = render(dt, &consumer, &request);
        if (result != 0) {
            fprintf(stderr, "DTrace formatter input: %s\n", dtrace_errmsg(dt, dtrace_errno(dt)));
            result = 1;
            break;
        }
    }
    dtrace_close(dt);
    while (consumer.layouts) {
        struct agg_layout *row = consumer.layouts;
        consumer.layouts = row->next;
        free(row);
    }
    for (size_t i = 0; i < consumer.symbol_count; ++i) {
        free(consumer.symbols[i].module);
        free(consumer.symbols[i].name);
    }
    free(consumer.symbols);
    return result || ferror(stdin);
}
