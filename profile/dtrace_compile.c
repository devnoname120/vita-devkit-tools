/* Compile D into ILP32 DIF/DOF using a compatible libdtrace. */
#define _LARGEFILE64_SOURCE
#define _DEFAULT_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef __linux__
#include <dlfcn.h>
#endif

#include <dtrace.h>
#include <sys/ctf.h>
#include <strings.h>
#include <unistd.h>
#pragma weak ctf_type_name
#ifndef DTRACE_O_NOSYS
#define DTRACE_O_NOSYS 0
#endif

enum { MAX_SOURCE = 1024 * 1024, DOF_LOAD_LIMIT = 384 * 1024, VITA_MODEL = 1, OFFLINE_LP64_MODEL = 2 };
enum artifact { PROGRAM, PROBE_HEADER, PROBE_OBJECTS, ANON_DIRECTIVES };
enum report { NO_REPORT, VERBOSE_REPORT, STATEMENT_REPORT, PROGRAM_INFO, OPTION_REPORT };
enum { OPTION_REJECTED = -2 };
enum host_option { HOST_CORE = 1, HOST_DROPTAGS = 2, HOST_AGGPERCPU = 4, HOST_LANGUAGE_VERSION = 8 };
static unsigned host_options;
static char host_language_version[sizeof("255.4095.4095")];

static int type_report_index(const char *name)
{
    if (!name)
        return -1;
    return strcmp(name, "ctypes") == 0 ? 0 : strcmp(name, "dtypes") == 0 ? 1 : -1;
}

#ifdef __linux__
enum { VITA_BUFPOLICY_FILL_HW = 3 };
enum { DUPLICATE_TYPE_REPORT = -1 };
static int export_host_options;
static int emulate_fill_hw;
static int opening_native_handle;

struct type_report {
    char *path;
    int fd;
};

static struct type_report type_reports[2];
static dtrace_hdl_t *type_report_error_handle;
static int type_report_error;

const char *dtrace_errmsg(dtrace_hdl_t *dt, int error)
{
    static const char *(*native_errmsg)(dtrace_hdl_t *, int);
    if (type_report_error && dt == type_report_error_handle) {
        /* Both the CLI and the native pragma parser retrieve this error
         * immediately after their setter fails. */
        int saved = type_report_error;
        type_report_error = 0;
        type_report_error_handle = NULL;
        return saved == DUPLICATE_TYPE_REPORT ? "specify one report file" : strerror(saved);
    }
    if (!native_errmsg) {
        native_errmsg = dlsym(RTLD_NEXT, "dtrace_errmsg");
        if (!native_errmsg)
            return "Could not resolve native dtrace_errmsg";
    }
    return native_errmsg(dt, error);
}

static int type_report_owns_path(const struct type_report *report, struct stat *info)
{
    struct stat path_info;
    return fstat(report->fd, info) == 0 && lstat(report->path, &path_info) == 0 &&
           info->st_dev == path_info.st_dev && info->st_ino == path_info.st_ino;
}

static int set_type_report(dtrace_hdl_t *dt, const char *name, const char *value,
                           struct type_report *report,
                           int (*native_setopt)(dtrace_hdl_t *, const char *, const char *))
{
    struct type_report next = {.fd = -1};
    if (!report->path) {
        next.path = strdup(value);
        if (next.path)
            next.fd = open(next.path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0666);
    }
    if (next.fd < 0) {
        type_report_error = report->path ? DUPLICATE_TYPE_REPORT : errno;
        type_report_error_handle = dt;
        free(next.path);
        /* Set a native error without giving the library the rejected path. */
        return native_setopt(dt, name, NULL);
    }
    /* The native setter reopens this descriptor, and later truncates
     * and writes its copy. The descriptor pins the newly created file. */
    char fd_path[sizeof("/proc/self/fd/") + 3 * sizeof(int)];
    snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", next.fd);
    int result = native_setopt(dt, name, fd_path);
    if (result) {
        struct stat info;
        if (type_report_owns_path(&next, &info))
            unlink(next.path);
        close(next.fd);
        free(next.path);
        return result;
    }
    *report = next;
    return 0;
}

ctf_id_t ctf_add_integer(ctf_file_t *container, uint32_t flags, const char *name, const ctf_encoding_t *encoding)
{
    static ctf_id_t (*native_add_integer)(ctf_file_t *, uint32_t, const char *, const ctf_encoding_t *);
    if (!native_add_integer) {
        native_add_integer = dlsym(RTLD_NEXT, "ctf_add_integer");
        if (!native_add_integer) {
            fputs("Could not resolve native ctf_add_integer\n", stderr);
            exit(1);
        }
    }
    if (opening_native_handle && name && encoding && strcmp(name, "char") == 0 &&
        encoding->cte_format == CTF_INT_CHAR && encoding->cte_offset == 0 && encoding->cte_bits == 8) {
        /* Both SDK data models use signed plain char for this intrinsic.
           Restrict the adjustment to the compiler's initial type table. */
        ctf_encoding_t stock = *encoding;
        stock.cte_format |= CTF_INT_SIGNED;
        return native_add_integer(container, flags, name, &stock);
    }
    return native_add_integer(container, flags, name, encoding);
}

static void remember_host_language_version(const char *value)
{
    /* This value already passed libdtrace's parser and version reduction.
       Canonicalize its low-bit components while it is still owned by the caller. */
    uint32_t components[3] = {0};
    unsigned index = 0;
    for (const char *digit = value; *digit; ++digit) {
        if (*digit == '.' && index < 2) {
            ++index;
        } else if (*digit >= '0' && *digit <= '9') {
            components[index] = 10 * components[index] + (*digit - '0');
        } else {
            host_options &= ~HOST_LANGUAGE_VERSION;
            return;
        }
    }
    snprintf(host_language_version, sizeof(host_language_version), "%" PRIu32 ".%" PRIu32 ".%" PRIu32,
             components[0] & 255, components[1] & 4095, components[2] & 4095);
    host_options |= HOST_LANGUAGE_VERSION;
}

int dtrace_setopt(dtrace_hdl_t *dt, const char *name, const char *value)
{
    static int (*native_setopt)(dtrace_hdl_t *, const char *, const char *);
    /* The native D pragma parser calls this public ELF symbol. Register the
     * exit action in the tracing parent when a companion was requested. */
    if (export_host_options && name && strcmp(name, "core") == 0 && !value) {
        host_options |= HOST_CORE;
        return 0;
    }
    if (!native_setopt) {
        native_setopt = dlsym(RTLD_NEXT, "dtrace_setopt");
        if (!native_setopt) {
            fputs("Could not resolve native dtrace_setopt\n", stderr);
            exit(1);
        }
    }
    int report = type_report_index(name);
    if (report >= 0 && value && *value)
        return set_type_report(dt, name, value, &type_reports[report], native_setopt);
    int result = native_setopt(dt, name, value);
    if (export_host_options && !result && name) {
        if (strcmp(name, "droptags") == 0)
            host_options |= HOST_DROPTAGS;
        if (strcmp(name, "aggpercpu") == 0)
            host_options |= HOST_AGGPERCPU;
        if (strcmp(name, "version") == 0 && value)
            remember_host_language_version(value);
    }
    if (name && strcmp(name, "bufpolicy") == 0) {
        if (result && value && strcmp(value, "fill_hw") == 0 && !native_setopt(dt, name, "fill")) {
            /* The policy only affects native buffers. Keep a valid slot in
             * Oracle and restore its Vita value in the saved companion. */
            emulate_fill_hw = 1;
            return 0;
        }
        if (!result)
            emulate_fill_hw = 0;
    }
    return result;
}
#endif

struct compile_input {
    char *text;
    int probe_spec;
};
struct compile_settings {
    unsigned flags;
    enum artifact artifact;
    int vita_header;
    int compile_only;
    int linkmode_set;
    int link_dof;
    int user_definitions_set;
    int model;
    enum report report;
    const char *named_output;
    const char *program_directory;
    const char **query_names;
    unsigned query_count;
#ifndef __linux__
    const char *type_reports[2];
#endif
    struct compile_input *inputs;
    size_t input_count;
};

static int open_output(const char *path)
{
    return open(path, O_CREAT | O_EXCL | O_WRONLY, 0666);
}

static char *read_source(const char *path)
{
    FILE *file = fopen(path, "rb");
    if (!file)
        return NULL;
    char *source = malloc(MAX_SOURCE + 1);
    if (source) {
        size_t size = fread(source, 1, MAX_SOURCE + 1, file);
        if (ferror(file) || size > MAX_SOURCE || memchr(source, 0, size)) {
            free(source);
            source = NULL;
        } else {
            source[size] = 0;
        }
    }
    fclose(file);
    return source;
}

static uint64_t read_dof_size(const unsigned char *field)
{
    uint64_t size = 0;
    for (unsigned i = 0; i < 8; ++i)
        size |= (uint64_t)field[i] << (8 * i);
    return size;
}

static unsigned dof_load_size(const unsigned char *header, int strip, int model)
{
    if (memcmp(header, "\x7f" "DOF", 4) != 0 || header[4] != model ||
        header[5] != 1 || (header[6] != 1 && header[6] != 2)) {
        fputs(model == VITA_MODEL ? "libdtrace did not produce Vita-compatible ILP32 little-endian DOF\n" :
                                   "libdtrace did not produce LP64 little-endian DOF\n", stderr);
        return 0;
    }
    uint64_t load_size = read_dof_size(header + 40);
    uint64_t file_size = read_dof_size(header + 48);
    if (load_size < 64 || load_size > UINT32_MAX || (model == VITA_MODEL && load_size >= DOF_LOAD_LIMIT) ||
        file_size < load_size ||
        (strip && file_size != load_size)) {
        fputs(model == OFFLINE_LP64_MODEL ? "Invalid LP64 DOF extent\n" :
              strip ? "Expected a stripped DOF with a load size below 384 KiB\n" :
                      "Expected a DOF with a load size below 384 KiB\n", stderr);
        return 0;
    }
    return (unsigned)load_size;
}

static int write_dof(const void *dof, const char *path, int strip, int model)
{
    const unsigned char *header = dof;
    if (!dof_load_size(header, strip, model))
        return 1;
    uint64_t file_size = read_dof_size(header + 48);
    if (file_size > UINT32_MAX) {
        fputs("Invalid DOF file extent\n", stderr);
        return 1;
    }
    int fd = open_output(path);
    if (fd < 0) {
        perror(path);
        return 1;
    }
    unsigned size = (unsigned)file_size, offset = 0;
    while (offset < size) {
        unsigned remaining = size - offset;
        int written = write(fd, header + offset, remaining > INT_MAX ? INT_MAX : remaining);
        if (written <= 0)
            break;
        offset += (unsigned)written;
    }
    int closed = close(fd);
    if (offset == size && closed == 0)
        return 0;
    fprintf(stderr, "Could not write the complete DOF to %s\n", path);
    remove(path);
    return 1;
}

#ifdef __linux__
static int restore_fill_hw(void *dof, unsigned size)
{
    const dof_hdr_t *header = dof;
    if (header->dofh_secnum != 1 || header->dofh_secsize != sizeof(dof_sec_t) ||
        header->dofh_secoff % _Alignof(dof_sec_t) || header->dofh_secoff > size ||
        size - header->dofh_secoff < sizeof(dof_sec_t))
        return -1;
    const dof_sec_t *section = (void *)((char *)dof + header->dofh_secoff);
    if (section->dofs_type != DOF_SECT_OPTDESC || !(section->dofs_flags & DOF_SECF_LOAD) ||
        section->dofs_entsize != sizeof(dof_optdesc_t) || section->dofs_size % sizeof(dof_optdesc_t) ||
        section->dofs_offset % _Alignof(dof_optdesc_t) || section->dofs_offset > size ||
        section->dofs_size > size - section->dofs_offset)
        return -1;
    dof_optdesc_t *options = (void *)((char *)dof + section->dofs_offset);
    size_t count = section->dofs_size / sizeof(*options);
    for (size_t i = 0; i < count; ++i) {
        dof_optdesc_t *option = &options[i];
        if (option->dofo_option != DTRACEOPT_BUFPOLICY)
            continue;
        if (option->dofo_strtab != DOF_SECIDX_NONE || option->dofo_value != DTRACEOPT_BUFPOLICY_FILL)
            return -1;
        option->dofo_value = VITA_BUFPOLICY_FILL_HW;
        return 0;
    }
    return -1;
}
#endif

static void *compiler_options_dof(dtrace_hdl_t *dt, int model)
{
    void *dof = dtrace_getopt_dof(dt);
#ifdef __linux__
    if (dof && emulate_fill_hw) {
        unsigned size = dof_load_size(dof, 1, model);
        if (!size || restore_fill_hw(dof, size)) {
            fputs("Unexpected native DOF option slot for bufpolicy=fill_hw\n", stderr);
            dtrace_dof_destroy(dt, dof);
            return NULL;
        }
    }
#else
    (void)model;
#endif
    return dof;
}

static int ignore_trace_error(const dtrace_errdata_t *error, void *arg)
{
    (void)error;
    (void)arg;
    return DTRACE_HANDLE_OK;
}

static int vita_error_types(void *dof, unsigned size)
{
    /* Sony's ERROR enabling records arg1 through arg5 as 32-bit integers.
       Oracle emits the same DIF with 64-bit argument and result types. */
    dof_hdr_t *header = dof;
    if (header->dofh_secsize != sizeof(dof_sec_t) || header->dofh_secoff > size ||
        header->dofh_secnum > (size - header->dofh_secoff) / sizeof(dof_sec_t))
        return 1;
    dof_sec_t *sections = (void *)((char *)dof + header->dofh_secoff);
    unsigned args = 0, results = 0;
    for (unsigned i = 0; i < header->dofh_secnum; ++i) {
        dof_sec_t *section = &sections[i];
        if (section->dofs_type != DOF_SECT_VARTAB && section->dofs_type != DOF_SECT_DIFOHDR)
            continue;
        if (section->dofs_offset > size || section->dofs_size > size - section->dofs_offset)
            return 1;
        void *data = (char *)dof + section->dofs_offset;
        dtrace_diftype_t *type;
        if (section->dofs_type == DOF_SECT_VARTAB) {
            if (section->dofs_size != sizeof(dtrace_difv_t))
                return 1;
            dtrace_difv_t *variable = data;
            if (variable->dtdv_id <= DIF_VAR_ARG0 || variable->dtdv_id > DIF_VAR_ARG0 + 5)
                return 1;
            args |= 1u << (variable->dtdv_id - DIF_VAR_ARG0 - 1);
            type = &variable->dtdv_type;
        } else {
            if (section->dofs_size < sizeof(*type))
                return 1;
            type = data;
            ++results;
        }
        if (type->dtdt_kind != DIF_TYPE_CTF || type->dtdt_ckind != CTF_K_INTEGER ||
            type->dtdt_flags || (type->dtdt_size != 4 && type->dtdt_size != 8))
            return 1;
        type->dtdt_size = 4;
    }
    return args != 0x1f || results != 5;
}

static unsigned error_dof_load_size(void *dof)
{
    unsigned size = dof_load_size(dof, 0, VITA_MODEL);
    if (size && vita_error_types(dof, size)) {
        fputs("Unexpected native ERROR DOF layout\n", stderr);
        return 0;
    }
    return size;
}

static int write_error_dof(dtrace_hdl_t *dt, const char *path)
{
    void *dof = dtrace_handle_err(dt, ignore_trace_error, NULL) ? NULL : dtrace_geterr_dof(dt);
    if (!dof) {
        fprintf(stderr, "libdtrace: %s\n", dtrace_errmsg(dt, dtrace_errno(dt)));
        return 1;
    }
    int result = error_dof_load_size(dof) ? write_dof(dof, path, 0, VITA_MODEL) : 1;
    dtrace_dof_destroy(dt, dof);
    return result;
}

static int write_directives(const char *path, void *const dofs[3], const unsigned sizes[3])
{
    int fd = open_output(path);
    if (fd < 0) {
        perror(path);
        return 1;
    }
    FILE *file = fdopen(fd, "wb");
    if (!file) {
        perror(path);
        close(fd);
        remove(path);
        return 1;
    }
    for (unsigned i = 0; i < 3; ++i) {
        const unsigned char *bytes = dofs[i];
        fprintf(file, "dof-data-%u=0x%x", i, (unsigned)bytes[0]);
        for (unsigned j = 1; j < sizes[i]; ++j)
            fprintf(file, ",0x%x", (unsigned)bytes[j]);
        fputs(";\n", file);
    }
    int failed = ferror(file);
    if (fclose(file) != 0)
        failed = 1;
    if (failed) {
        fprintf(stderr, "Could not write the complete anonymous directives to %s\n", path);
        remove(path);
    }
    return failed;
}

static int write_anonymous(dtrace_hdl_t *dt, dtrace_prog_t *program, const char *path)
{
    if (dtrace_handle_err(dt, ignore_trace_error, NULL)) {
        fprintf(stderr, "libdtrace: %s\n", dtrace_errmsg(dt, dtrace_errno(dt)));
        return 1;
    }
    void *dofs[3] = {0};
    unsigned sizes[3] = {0};
    int result = 1;
    dofs[0] = dtrace_dof_create(dt, program, 0);
    if (dofs[0])
        dofs[1] = dtrace_geterr_dof(dt);
    if (dofs[1])
        dofs[2] = compiler_options_dof(dt, VITA_MODEL);
    if (!dofs[2]) {
        fprintf(stderr, "libdtrace: %s\n", dtrace_errmsg(dt, dtrace_errno(dt)));
    } else {
        sizes[0] = dof_load_size(dofs[0], 0, VITA_MODEL);
        sizes[1] = error_dof_load_size(dofs[1]);
        sizes[2] = dof_load_size(dofs[2], 0, VITA_MODEL);
        if (sizes[0] && sizes[1] && sizes[2])
            result = write_directives(path, dofs, sizes);
    }
    for (unsigned i = 0; i < 3; ++i) {
        if (dofs[i])
            dtrace_dof_destroy(dt, dofs[i]);
    }
    return result;
}

static int anonymous_defaults(dtrace_hdl_t *dt, const struct compile_settings *settings)
{
    /* The stock command tolerates libraries without primary mode. */
    if (!settings->linkmode_set)
        (void)dtrace_setopt(dt, "linkmode", "primary");
    const char *const names[] = {"bufsize", "aggsize", "dynvarsize"};
    for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        dtrace_optval_t value;
        if (dtrace_getopt(dt, names[i], &value) ||
            (value == DTRACEOPT_UNSET && dtrace_setopt(dt, names[i], "128k"))) {
            fprintf(stderr, "libdtrace: %s\n", dtrace_errmsg(dt, dtrace_errno(dt)));
            return 1;
        }
    }
    return 0;
}

static dtrace_prog_t *compile_file(dtrace_hdl_t *dt, unsigned flags, int argc, char **argv)
{
    FILE *source = fopen(argv[0], "r");
    if (!source) {
        fprintf(stderr, "Could not open D source at %s\n", argv[0]);
        return NULL;
    }
    dtrace_prog_t *program = dtrace_program_fcompile(dt, source, flags, argc, argv);
    fclose(source);
    return program;
}

static const char *path_name(const char *path)
{
    const char *name = path;
    for (const char *p = path; *p; ++p) {
        if (*p == '/' || *p == '\\')
            name = p + 1;
    }
    return name;
}

static int vita_probe_header(dtrace_hdl_t *dt, FILE *output, const char *name)
{
    FILE *native = tmpfile();
    if (!native)
        return -1;

    char *line = NULL;
    size_t capacity = 0;
    ssize_t length;
    int skip_gap = 0, provider = 0, skip_enabled = 0;
    int failed = dtrace_program_header(dt, native, name) || fseek(native, 0, SEEK_SET);
    while (!failed && (length = getline(&line, &capacity, native)) >= 0) {
        if (memchr(line, '\0', (size_t)length) != NULL) {
            failed = 1;
            break;
        }
        if (skip_enabled) {
            if (strcmp(line, "#endif\n") == 0)
                skip_enabled = 0;
            else if (strncmp(line, "#if", 3) == 0 || strstr(line, "__dtrace_") != NULL)
                failed = 1;
            continue;
        }
        if (skip_gap && strcmp(line, "\n") == 0) {
            skip_gap = 0;
            continue;
        }
        skip_gap = 0;
        if (strcmp(line, "#include <unistd.h>\n") == 0 ||
            strcmp(line, "#include <inttypes.h>\n") == 0 ||
            strcmp(line, "#define _DTRACE_VERSION 1\n") == 0) {
            skip_gap = 1;
            continue;
        }
        if (!provider && strcmp(line, "#if _DTRACE_VERSION\n") == 0) {
            provider = 1;
            failed = fputs("#ifndef NDTRACE\n", output) == EOF;
            continue;
        }
        if (provider && strcmp(line, "#if !defined(__aarch64__) && !defined(__sparc)\n") == 0) {
            skip_enabled = 1;
            continue;
        }
        if (provider && strncmp(line, "#define\t", 8) == 0 && strstr(line, "_ENABLED() (0)\n"))
            continue;
        if (provider && strcmp(line, "#endif\n") == 0)
            provider = 0;
        /* Reject an unrecognized backend variant before emitting a mixed
           header. Actual probe names ending in _ENABLED are kept. */
        if ((provider && strncmp(line, "#if", 3) == 0) ||
            strncmp(line, "#if _DTRACE_VERSION", 19) == 0 ||
            strncmp(line, "#define _DTRACE_VERSION", 23) == 0 ||
            strncmp(line, "\t__dtraceenabled_", 17) == 0 ||
            strncmp(line, "extern int __dtraceenabled_", 27) == 0) {
            failed = 1;
            break;
        }
        failed = fputs(line, output) == EOF;
    }
    failed = failed || provider || skip_enabled || !feof(native) || ferror(native);
    free(line);
    if (fclose(native) != 0)
        failed = 1;
    return failed ? -1 : 0;
}

static int write_probe_header(dtrace_hdl_t *dt, const char *path, int banner, int vita_header)
{
    int fd = open_output(path);
    if (fd < 0) {
        perror(path);
        return 1;
    }
    static const char prologue[] =
        "/*\n * Generated by dtrace(1M).\n */\n\n";
    if (banner && write(fd, prologue, sizeof(prologue) - 1) != sizeof(prologue) - 1) {
        perror(path);
        close(fd);
        remove(path);
        return 1;
    }
    FILE *stream = fdopen(fd, "w");
    if (!stream)
        close(fd);
    if (!stream) {
        fprintf(stderr, "Could not open a libdtrace output stream for %s\n", path);
        remove(path);
        return 1;
    }
    int generated = vita_header ? vita_probe_header(dt, stream, path_name(path)) :
                                  dtrace_program_header(dt, stream, path_name(path));
    int closed = fclose(stream);
    if (!generated && !closed)
        return 0;
    fprintf(stderr, "Could not write the probe header to %s\n", path);
    remove(path);
    return 1;
}

static void print_attributes(FILE *stream, const char *title, const dtrace_attribute_t *attributes)
{
    fprintf(stream, "\n\t%s\n", title);
    fprintf(stream, "\t\tIdentifier Names: %s\n", dtrace_stability_name(attributes->dtat_name));
    fprintf(stream, "\t\tData Semantics:   %s\n", dtrace_stability_name(attributes->dtat_data));
    fprintf(stream, "\t\tDependency Class: %s\n", dtrace_class_name(attributes->dtat_class));
}

struct program_report {
    FILE *stream;
    const dtrace_ecbdesc_t *last;
    unsigned statement, enabling;
};

static void json_string(FILE *stream, const char *text, size_t width)
{
    fputc('"', stream);
    for (size_t i = 0; i < width && text[i]; ++i) {
        unsigned char byte = (unsigned char)text[i];
        if (byte < 32)
            fprintf(stream, "\\u%04x", (unsigned)byte);
        else {
            if (byte == '"' || byte == '\\')
                fputc('\\', stream);
            fputc(byte, stream);
        }
    }
    fputc('"', stream);
}

static void json_attributes(FILE *stream, const dtrace_attribute_t *attributes)
{
    fprintf(stream, "{\"name\":\"%s\",\"data\":\"%s\",\"dependency\":\"%s\"}",
            dtrace_stability_name(attributes->dtat_name), dtrace_stability_name(attributes->dtat_data),
            dtrace_class_name(attributes->dtat_class));
}

static int list_statement(dtrace_hdl_t *dt, dtrace_prog_t *program, dtrace_stmtdesc_t *statement, void *context)
{
    (void)dt;
    (void)program;
    struct program_report *report = context;
    FILE *stream = report->stream;
    const dtrace_ecbdesc_t *clause = statement->dtsd_ecbdesc;
    if (report->last && clause != report->last)
        ++report->enabling;
    report->last = clause;
    const dtrace_probedesc_t *probe = &clause->dted_probe;
    fprintf(stream, "{\"statement\":%u,\"enabling\":%u,\"probe\":{\"id\":%u,\"provider\":",
            report->statement++, report->enabling, probe->dtpd_id);
    json_string(stream, probe->dtpd_provider, sizeof(probe->dtpd_provider));
    fputs(",\"module\":", stream);
    json_string(stream, probe->dtpd_mod, sizeof(probe->dtpd_mod));
    fputs(",\"function\":", stream);
    json_string(stream, probe->dtpd_func, sizeof(probe->dtpd_func));
    fputs(",\"name\":", stream);
    json_string(stream, probe->dtpd_name, sizeof(probe->dtpd_name));
    fprintf(stream, "},\"predicate\":%s,\"probe_attributes\":", clause->dted_pred.dtpdd_difo ? "true" : "false");
    json_attributes(stream, &statement->dtsd_descattr);
    fputs(",\"statement_attributes\":", stream);
    json_attributes(stream, &statement->dtsd_stmtattr);
    fputs(",\"actions\":[", stream);
    for (const dtrace_actdesc_t *action = statement->dtsd_action; action; action = action->dtad_next) {
        if (action != statement->dtsd_action)
            fputc(',', stream);
        fprintf(stream, "{\"kind\":%u,\"tuple_size\":%u,\"has_dif\":%s}",
                (unsigned)action->dtad_kind, action->dtad_ntuple, action->dtad_difo ? "true" : "false");
        /* The next action after this one belongs to another statement. */
        if (action == statement->dtsd_action_last)
            break;
    }
    fputs("]}\n", stream);
    return ferror(stream) != 0;
}

static int print_statement(dtrace_hdl_t *dt, dtrace_prog_t *program, dtrace_stmtdesc_t *statement, void *context)
{
    struct program_report *report = context;
    FILE *stream = report->stream;
    const dtrace_ecbdesc_t *clause = statement->dtsd_ecbdesc;
    (void)program;
    if (clause == report->last)
        return 0;
    report->last = clause;

    const dtrace_probedesc_t *probe = &clause->dted_probe;
    fprintf(stream, "\n%s:%s:%s:%s\n", probe->dtpd_provider, probe->dtpd_mod, probe->dtpd_func, probe->dtpd_name);
    dtrace_probeinfo_t info;
    if (dtrace_probe_info(dt, probe, &info) == 0) {
        print_attributes(stream, "Probe Description Attributes", &info.dtp_attr);
        print_attributes(stream, "Argument Attributes", &info.dtp_arga);
        fputs("\n\tArgument Types\n", stream);
        for (int i = 0; i < info.dtp_argc; ++i) {
            const dtrace_typeinfo_t *type = &info.dtp_argv[i];
            char name[BUFSIZ];
            if (!ctf_type_name) {
                fprintf(stream, "\t\targs[%d]: (unknown)\n", i);
                continue;
            }
            const char *description = ctf_type_name(type->dtt_ctfp, type->dtt_type, name, sizeof(name));
            fprintf(stream, "\t\targs[%d]: %s\n", i, description ? description : "(unknown)");
        }
        if (!info.dtp_argc)
            fputs("\t\tNone\n", stream);
        fputc('\n', stream);
    }
    return 0;
}

static int report_options(dtrace_hdl_t *dt, FILE *stream, const struct compile_settings *settings)
{
    for (unsigned i = 0; i < settings->query_count; ++i) {
        const char *name = settings->query_names[i];
        dtrace_optval_t value;
        if (dtrace_getopt(dt, name, &value)) {
            fprintf(stderr, "%s: %s\n", name, dtrace_errmsg(dt, dtrace_errno(dt)));
            return 1;
        }
#ifdef __linux__
        if (emulate_fill_hw && value == DTRACEOPT_BUFPOLICY_FILL && strcmp(name, "bufpolicy") == 0)
            value = VITA_BUFPOLICY_FILL_HW;
#endif
        fputs("{\"name\":", stream);
        json_string(stream, name, strlen(name));
        fprintf(stream, ",\"value\":%" PRId64 ",\"set\":%s}\n",
                (int64_t)value, value == DTRACEOPT_UNSET ? "false" : "true");
    }
    return ferror(stream) != 0;
}

static int report_provider_modules(dtrace_hdl_t *dt)
{
    int count = dtrace_provider_modules(dt, NULL, 0);
    const char **names = count > 0 ? calloc((size_t)count, sizeof(*names)) : NULL;
    if (count < 0 || (count > 0 && (!names || dtrace_provider_modules(dt, names, count) != count))) {
        fputs("Could not enumerate libdtrace's local provider modules\n", stderr);
        free(names);
        return 1;
    }
    fputc('[', stdout);
    for (int i = 0; i < count; ++i) {
        if (i)
            fputc(',', stdout);
        json_string(stdout, names[i], strlen(names[i]));
    }
    puts("]");
    free(names);
    return fflush(stdout) != 0;
}

static int report_programs(dtrace_hdl_t *dt, dtrace_prog_t *const *programs,
                           const struct compile_input *inputs, size_t count,
                           const struct compile_settings *settings)
{
    const char *path = settings->named_output;
    FILE *stream = stdout;
    if (path) {
        int fd = open_output(path);
        if (fd < 0) {
            perror(path);
            return 1;
        }
        stream = fdopen(fd, "w");
        if (!stream) {
            perror(path);
            close(fd);
            remove(path);
            return 1;
        }
    }
    int failed = 0;
    if (settings->report == OPTION_REPORT) {
        failed = report_options(dt, stream, settings);
    } else {
        struct program_report report = {.stream = stream};
        for (size_t i = 0; i < count && !failed; ++i) {
            if (settings->report == PROGRAM_INFO) {
                dtrace_proginfo_t info;
                dtrace_program_info(dt, programs[i], &info);
                fputs("{\"probe_attributes\":", stream);
                json_attributes(stream, &info.dpi_descattr);
                fputs(",\"statement_attributes\":", stream);
                json_attributes(stream, &info.dpi_stmtattr);
                fprintf(stream, ",\"aggregations\":%" PRIu32 ",\"record_generators\":%" PRIu32
                        ",\"matched_probes\":%" PRIu32 ",\"speculations\":%" PRIu32 "}\n",
                        (uint32_t)info.dpi_aggregates, (uint32_t)info.dpi_recgens,
                        (uint32_t)info.dpi_matches, (uint32_t)info.dpi_speculations);
                continue;
            }
            if (settings->report == VERBOSE_REPORT) {
                dtrace_proginfo_t info;
                dtrace_program_info(dt, programs[i], &info);
                fprintf(stream, "\nStability attributes for %s %s:\n",
                        inputs[i].probe_spec >= 0 ? "description" : "script", inputs[i].text);
                print_attributes(stream, "Minimum Probe Description Attributes", &info.dpi_descattr);
                print_attributes(stream, "Minimum Statement Attributes", &info.dpi_stmtattr);
            }
            dtrace_stmt_f *callback = settings->report == STATEMENT_REPORT ? list_statement : print_statement;
            failed = dtrace_stmt_iter(dt, programs[i], callback, &report);
        }
    }
    failed = failed || ferror(stream);
    int closed = path ? fclose(stream) : fflush(stream);
    if ((failed || closed) && path)
        remove(path);
    return failed || closed;
}

static dtrace_prog_t *compile_program(dtrace_hdl_t *dt, const struct compile_input *input,
                                      unsigned flags, int argc, char **argv)
{
    dtrace_prog_t *program;
    if (input->probe_spec >= 0) {
        program = dtrace_program_strcompile(dt, input->text, input->probe_spec,
                                             flags | DTRACE_C_PSPEC, argc, argv);
    } else {
        char *source = read_source(input->text);
        if (!source) {
            fprintf(stderr, "Could not read a D source file of at most 1 MiB at %s\n", input->text);
            return NULL;
        }
        program = flags & DTRACE_C_CPP ? compile_file(dt, flags, argc, argv) :
            dtrace_program_strcompile(dt, source, DTRACE_PROBESPEC_NAME, flags, argc, argv);
        free(source);
    }
    if (!program)
        fprintf(stderr, "libdtrace: %s\n", dtrace_errmsg(dt, dtrace_errno(dt)));
    return program;
}

static int compile(dtrace_hdl_t *dt, const struct compile_settings *settings,
                   const struct compile_input *input, int argc, char **argv,
                   const char *output, const char *options_output)
{
    dtrace_prog_t *program = compile_program(dt, input, settings->flags, argc, argv);
    if (!program)
        return 1;
    if (settings->report && settings->artifact == PROGRAM &&
        report_programs(dt, &program, input, 1, settings)) {
        fputs("Could not write the DTrace program report\n", stderr);
        return 1;
    }
    if (settings->artifact == PROBE_HEADER)
        return write_probe_header(dt, output, settings->named_output != NULL, settings->vita_header);
    if (settings->artifact == ANON_DIRECTIVES)
        return write_anonymous(dt, program, output);
    if (!output)
        return 0;

    int raw_link = settings->artifact == PROBE_OBJECTS;
    int result = 1;
    void *dof = dtrace_dof_create(dt, program, raw_link ? DTRACE_D_PROBES : DTRACE_D_STRIP);
    void *options = dof && options_output ? compiler_options_dof(dt, settings->model) : NULL;
    if (!dof || (options_output && !options)) {
        fprintf(stderr, "libdtrace: %s\n", dtrace_errmsg(dt, dtrace_errno(dt)));
    } else if (write_dof(dof, output, !raw_link, settings->model) == 0) {
        if (!options || write_dof(options, options_output, 1, settings->model) == 0)
            result = 0;
        else
            remove(output);
    }
    if (options)
        dtrace_dof_destroy(dt, options);
    if (dof)
        dtrace_dof_destroy(dt, dof);
    return result;
}

static int write_host_options(const char *path, unsigned options)
{
    char data[sizeof("core\ndroptags\naggpercpu\nversion=255.4095.4095\n")] = "";
    if (options & HOST_CORE)
        strcat(data, "core\n");
    if (options & HOST_DROPTAGS)
        strcat(data, "droptags\n");
    if (options & HOST_AGGPERCPU)
        strcat(data, "aggpercpu\n");
    if (options & HOST_LANGUAGE_VERSION) {
        size_t prefix = strlen(data);
        snprintf(data + prefix, sizeof(data) - prefix, "version=%s\n", host_language_version);
    }
    size_t size = strlen(data);
    int fd = open_output(path);
    if (fd < 0) {
        perror(path);
        return 1;
    }
    int failed = write(fd, data, size) != (ssize_t)size;
    if (close(fd) != 0)
        failed = 1;
    if (failed) {
        fprintf(stderr, "Could not write DTrace host options at %s\n", path);
        remove(path);
    }
    return failed;
}

static int write_program_directory(dtrace_hdl_t *dt, dtrace_prog_t *const *programs,
                                   const struct compile_settings *settings)
{
    const char *directory = settings->program_directory;
    size_t prefix = strlen(directory);
    char *path = malloc(prefix + 32);
    if (!path) {
        perror("allocate DTrace output path");
        return 1;
    }
    if (mkdir(directory, 0700) != 0) {
        perror(directory);
        free(path);
        return 1;
    }
    memcpy(path, directory, prefix);
    char *suffix = path + prefix;
    size_t written = 0;
    int result = 1;
    for (; written < settings->input_count; ++written) {
        void *dof = dtrace_dof_create(dt, programs[written], DTRACE_D_STRIP);
        if (!dof) {
            fprintf(stderr, "libdtrace: %s\n", dtrace_errmsg(dt, dtrace_errno(dt)));
            goto done;
        }
        snprintf(suffix, 32, "/%04u.dof", (unsigned)written + 1);
        int failed = write_dof(dof, path, 1, settings->model);
        dtrace_dof_destroy(dt, dof);
        if (failed)
            goto done;
    }
    void *options = compiler_options_dof(dt, settings->model);
    if (!options) {
        fprintf(stderr, "libdtrace: %s\n", dtrace_errmsg(dt, dtrace_errno(dt)));
        goto done;
    }
    strcpy(suffix, "/options.dof");
    result = write_dof(options, path, 1, settings->model);
    dtrace_dof_destroy(dt, options);
    if (!result && host_options) {
        strcpy(suffix, "/host-options");
        result = write_host_options(path, host_options);
        if (result) {
            strcpy(suffix, "/options.dof");
            remove(path);
        }
    }
done:
    if (result) {
        while (written) {
            snprintf(suffix, 32, "/%04u.dof", (unsigned)written);
            remove(path);
            --written;
        }
        rmdir(directory);
    }
    free(path);
    return result;
}

static int compile_inputs(dtrace_hdl_t *dt, const struct compile_settings *settings,
                          char *executable, int argc, char **argv)
{
    dtrace_prog_t **programs = calloc(settings->input_count, sizeof(*programs));
    char **macros = calloc((size_t)argc + 2, sizeof(*macros));
    int result = 1;
    if (!programs || !macros) {
        perror("allocate DTrace compile inputs");
        goto done;
    }
    memcpy(macros + 1, argv, (size_t)argc * sizeof(*macros));
    for (size_t i = 0; i < settings->input_count; ++i) {
        const struct compile_input *input = &settings->inputs[i];
        macros[0] = input->probe_spec >= 0 ? executable : input->text;
        programs[i] = compile_program(dt, input, settings->flags, argc + 1, macros);
        if (!programs[i])
            goto done;
    }
    if (settings->report && report_programs(dt, programs, settings->inputs,
                                           settings->input_count, settings))
        goto done;
    result = settings->program_directory ? write_program_directory(dt, programs, settings) : 0;
done:
    free(macros);
    free(programs);
    return result;
}

static void usage(FILE *stream)
{
    fputs("Usage: dtrace-compile [FLAGS] [-s] SCRIPT.d OUTPUT.dof [OPTIONS.dof] [-- MACRO ...]\n"
          "       dtrace-compile [FLAGS] -P|-m|-f|-n CLAUSE OUTPUT.dof [OPTIONS.dof] [-- MACRO ...]\n"
          "       dtrace-compile [FLAGS] -S|-e|-v -s SCRIPT.d [-- MACRO ...]\n"
          "       dtrace-compile [FLAGS] -S|-e|-v -P|-m|-f|-n CLAUSE [-- MACRO ...]\n"
          "       dtrace-compile --statements [FLAGS] -s SCRIPT.d [-o NEW_FILE] [-- MACRO ...]\n"
          "       dtrace-compile --program-info [FLAGS] -s SCRIPT.d [-o NEW_FILE] [-- MACRO ...]\n"
          "       dtrace-compile --emit-programs NEW_DIR [FLAGS] -s SCRIPT.d [-s SCRIPT.d ...] [-- MACRO ...]\n"
          "       dtrace-compile --getopt NAME ... [FLAGS] [-s SCRIPT.d] [-o NEW_FILE]\n"
          "       dtrace-compile --provider-modules   (local compiler modules)\n"
          "       dtrace-compile --error-dof NEW_FILE\n"
          "       dtrace-compile -A [FLAGS] -s SCRIPT.d -o NEW_FILE [-- MACRO ...]\n"
          "       dtrace-compile -h [FLAGS] PROVIDERS.d OUTPUT.h\n"
          "       dtrace-compile -h [FLAGS] -s PROVIDERS.d -o OUTPUT.h\n"
          "       dtrace-compile -G -x linktype=dof [FLAGS] -s SCRIPT.d -o OUTPUT.dof\n"
          "  -A                 write anonymous program, ERROR, and option DOF directives locally\n"
          "  -32, -64           select ILP32 (Vita default) or LP64 (offline program compilation)\n"
          "  -C                 preprocess the source using the library's C preprocessor\n"
          "  -D NAME[=VALUE]    define a preprocessor macro\n"
          "  -H                 report included headers\n"
          "  -I PATH            add a preprocessor include directory\n"
          "  -L PATH            load D libraries from the library search path\n"
          "  -S                 print compiled DIF instructions\n"
          "  -U NAME            undefine a preprocessor macro\n"
          "  -X MODE            set preprocessor conformance mode (a, c, s, or t)\n"
          "  -b SIZE            set bufsize in the companion options DOF\n"
          "  -e                 compile and exit, with optional DOF output\n"
          "  -F                 set the flowindent option in the options DOF\n"
          "  -q                 set the quiet option in the options DOF\n"
          "  -o FILE            new output for reports, -h, -A, or -G with raw DOF and no objects\n"
          "  -s SCRIPT          read D source from SCRIPT (repeatable for detached compilation and reports)\n"
          "  -v                 report compiled-program stability and available probe arguments\n"
          "  -w                 set the explicit destructive-action option in the options DOF\n"
          "  --vita-header      use Vita SDK probe macros and NDTRACE with -h\n"
          "  -CeFHqSvwZ         group these switches with at most one of -A, -G or -h\n"
          "                     an operand-taking switch ends the group\n"
          "  --statements       report each compiled statement as a JSON line\n"
          "  --program-info     report native program counts and minimum stability as JSON\n"
          "  --emit-programs    write ordered program DOFs, shared options and any host option to a new directory\n"
          "  --getopt NAME      report a native option value as JSON, repeatable\n"
          "  --error-dof FILE   write the library's built-in ERROR helper DOF\n"
          "  -x OPTION[=VALUE]  set a named libdtrace option\n"
          "     argref, defaultargs, empty, errtags, amin=ATTR and version=VERSION\n"
          "     verbose, debug, tree=MASK, ctypes=NEW_FILE and dtypes=NEW_FILE can report without a DOF\n"
          "     cpp, cpppath=FILE, libdir=DIR, syslibdir=DIR and nolibs control source loading\n"
          "  -V, --version      report the libdtrace API version and exit\n", stream);
}

static const char *compiler_option(char flag)
{
    switch (flag) {
        case 'D': return "define";
        case 'H': return "cpphdrs";
        case 'I': return "incdir";
        case 'L': return "libdir";
        case 'U': return "undef";
        case 'X': return "stdc";
        case 'b': return "bufsize";
        default:  return NULL;
    }
}

static int probe_spec(char flag)
{
    switch (flag) {
        case 'P': return DTRACE_PROBESPEC_PROVIDER;
        case 'm': return DTRACE_PROBESPEC_MOD;
        case 'f': return DTRACE_PROBESPEC_FUNC;
        case 'n': return DTRACE_PROBESPEC_NAME;
        default: return -1;
    }
}

struct option_cursor {
    int index;
    char *short_flags;
};

static int short_option_takes_value(char flag)
{
    return flag && flag != 'H' && (compiler_option(flag) || probe_spec(flag) >= 0 || strchr("36xso", flag));
}

static const char *next_option(int argc, char **argv, struct option_cursor *cursor,
                               char name[3], char **value)
{
    *value = NULL;
    if (!cursor->short_flags) {
        if (cursor->index >= argc || argv[cursor->index][0] != '-' || !argv[cursor->index][1])
            return NULL;
        char *argument = argv[cursor->index++];
        /* Long options remain whole arguments. */
        const char *end = argument + 1 + strspn(argument + 1, "ACeFGHhqSvwZ");
        if (*end && !short_option_takes_value(*end))
            return argument;
        cursor->short_flags = argument + 1;
    }

    char flag = *cursor->short_flags++;
    name[1] = flag;
    if (short_option_takes_value(flag)) {
        if (*cursor->short_flags)
            *value = cursor->short_flags;
        /* Stock getopt consumes "--" as a required setter operand. */
        else if (cursor->index < argc && (flag == 'x' || compiler_option(flag) ||
                                         strcmp(argv[cursor->index], "--") != 0))
            *value = argv[cursor->index++];
        cursor->short_flags = NULL;
    } else if (!*cursor->short_flags) {
        cursor->short_flags = NULL;
    }
    return name;
}

static int option_model(const char *argument, const char *value)
{
    /* Stock getopt treats -32 and -64 as short options with exact operands. */
    if (strcmp(argument, "-3") == 0)
        return value && strcmp(value, "2") == 0 ? VITA_MODEL : -1;
    if (strcmp(argument, "-6") == 0)
        return value && strcmp(value, "4") == 0 ? OFFLINE_LP64_MODEL : -1;
    return 0;
}

static int model_from_args(int argc, char **argv)
{
    /* libdtrace selects its data model at open, before the options are applied. */
    int model = VITA_MODEL;
    struct option_cursor cursor = {.index = 1};
    char short_name[] = "- ", *value;
    const char *arg;
    while ((arg = next_option(argc, argv, &cursor, short_name, &value)) && strcmp(arg, "--") != 0) {
        int selected = option_model(arg, value);
        if (selected > 0)
            model = selected;
        else if (strcmp(arg, "--emit-programs") == 0) {
#ifdef __linux__
            export_host_options = 1;
#endif
            if (cursor.index < argc)
                ++cursor.index;
        } else if (strcmp(arg, "--getopt") == 0 && cursor.index < argc)
            ++cursor.index;
    }
    return model;
}

static int set_option(dtrace_hdl_t *dt, struct compile_settings *settings, char flag, const char *name,
                      const char *value)
{
    int type_report = type_report_index(name);
#ifndef __linux__
    if (type_report >= 0 && value && *value) {
        if (settings->type_reports[type_report]) {
            fprintf(stderr, "%s: specify one report file\n", name);
            return OPTION_REJECTED;
        }
        /* libdtrace opens and truncates the report itself during compilation. */
        int fd = open_output(value);
        if (fd < 0) {
            perror(value);
            return OPTION_REJECTED;
        }
        int closed = close(fd);
        if (closed) {
            perror(value);
            remove(value);
            return OPTION_REJECTED;
        }
        settings->type_reports[type_report] = value;
    }
#endif
    if (dtrace_setopt(dt, name, value) != 0) {
        const char *operand = flag == 'x' ? name : value;
        fprintf(stderr, "dtrace-compile: failed to set -%c%s%s: %s\n", flag,
                operand ? " " : "", operand ? operand : "", dtrace_errmsg(dt, dtrace_errno(dt)));
        return OPTION_REJECTED;
    }
    if (strcmp(name, "libdir") == 0 || strcmp(name, "syslibdir") == 0)
        settings->flags &= ~DTRACE_C_NOLIBS;
    if (strcmp(name, "cpp") == 0)
        settings->flags |= DTRACE_C_CPP;
    if (strcmp(name, "verbose") == 0)
        settings->flags |= DTRACE_C_DIFV;
    if (strcmp(name, "linkmode") == 0)
        settings->linkmode_set = 1;
    if (strcmp(name, "linktype") == 0)
        settings->link_dof = strcasecmp(value, "dof") == 0;
    if (strcmp(name, "unodefs") == 0 || strcmp(name, "udefs") == 0)
        settings->user_definitions_set = 1;
    if (type_report >= 0 || strcmp(name, "tree") == 0 || strcmp(name, "debug") == 0)
        settings->compile_only = 1;
    return 0;
}

static int check_type_reports(const struct compile_settings *settings, int result)
{
#ifdef __linux__
    (void)settings;
    for (unsigned i = 0; i < sizeof(type_reports) / sizeof(type_reports[0]); ++i) {
        struct type_report *report = &type_reports[i];
        if (!report->path)
            continue;
        struct stat info;
        int owns_path = type_report_owns_path(report, &info);
        if (!owns_path || !info.st_size) {
            if (owns_path)
                unlink(report->path);
            if (!result) {
                fprintf(stderr, "libdtrace did not write the type report at %s\n", report->path);
                result = 1;
            }
        }
        close(report->fd);
        free(report->path);
    }
#else
    for (unsigned i = 0; i < sizeof(settings->type_reports) / sizeof(settings->type_reports[0]); ++i) {
        const char *path = settings->type_reports[i];
        struct stat info;
        if (path && (stat(path, &info) || !info.st_size)) {
            remove(path);
            if (result == 0) {
                fprintf(stderr, "libdtrace did not write the type report at %s\n", path);
                result = 1;
            }
        }
    }
#endif
    return result;
}

static int flags_from_args(dtrace_hdl_t *dt, int argc, char **argv, struct compile_settings *settings)
{
    struct option_cursor cursor = {.index = 1};
    char short_name[] = "- ", *value;
    const char *argument;
    while ((argument = next_option(argc, argv, &cursor, short_name, &value))) {
        if (strcmp(argument, "--") == 0)
            return settings->input_count ? cursor.index - 1 : cursor.index;
        char flag = argument[1];
        int selected = option_model(argument, value);
        if (selected < 0)
            return -1;
        if (selected || strcmp(argument, "-Z") == 0)
            continue;
        if (strcmp(argument, "-e") == 0) {
            settings->compile_only = 1;
            continue;
        }
        if (strcmp(argument, "--vita-header") == 0) {
            settings->vita_header = 1;
            continue;
        }
        if (strcmp(argument, "--emit-programs") == 0) {
            if (settings->program_directory || cursor.index == argc || !argv[cursor.index][0] ||
                strcmp(argv[cursor.index], "--") == 0)
                return -1;
            settings->program_directory = argv[cursor.index++];
            continue;
        }
        if (!argument[2] && (flag == 'F' || flag == 'q' || flag == 'w')) {
            const char *name = "destructive";
            if (flag == 'F')
                name = "flowindent";
            else if (flag == 'q')
                name = "quiet";
            int applied = set_option(dt, settings, flag, name, NULL);
            if (applied)
                return applied;
            continue;
        }
        enum report mode = NO_REPORT;
        if (strcmp(argument, "-v") == 0)
            mode = VERBOSE_REPORT;
        else if (strcmp(argument, "--statements") == 0)
            mode = STATEMENT_REPORT;
        else if (strcmp(argument, "--program-info") == 0)
            mode = PROGRAM_INFO;
        else if (strcmp(argument, "--getopt") == 0) {
            if (cursor.index == argc || !argv[cursor.index][0] || argv[cursor.index][0] == '-')
                return -1;
            settings->query_names[settings->query_count++] = argv[cursor.index++];
            mode = OPTION_REPORT;
        }
        if (mode != NO_REPORT) {
            if (settings->report && settings->report != mode)
                return -1;
            settings->compile_only = 1;
            settings->report = mode;
            continue;
        }
        if (argument[2] == 0 && (flag == 'h' || flag == 'G' || flag == 'A')) {
            if (settings->artifact != PROGRAM)
                return -1;
            if (flag == 'A')
                settings->artifact = ANON_DIRECTIVES;
            else
                settings->artifact = flag == 'h' ? PROBE_HEADER : PROBE_OBJECTS;
            continue;
        }
        if (argument[2] == 0 && (flag == 'C' || flag == 'S')) {
            settings->flags |= flag == 'C' ? DTRACE_C_CPP : DTRACE_C_DIFV;
            continue;
        }
        const char *option = compiler_option(flag);
        int spec = probe_spec(flag);
        if (flag != 'H' && !value) {
            if (!argument[2] && (option || flag == 'x'))
                fprintf(stderr, "dtrace-compile: option requires an argument -- %c\n", flag);
            return -1;
        }
        if (argument[2])
            return -1;
        if (spec >= 0 || flag == 's') {
            settings->inputs[settings->input_count++] =
                (struct compile_input){.text = value, .probe_spec = spec};
            continue;
        }
        if (flag == 'o') {
            if (settings->named_output)
                return -1;
            settings->named_output = value;
            continue;
        }
        int applied;
        if (flag == 'x') {
            char *separator = strchr(value, '=');
            if (separator)
                *separator = 0;
            applied = set_option(dt, settings, flag, value, separator ? separator + 1 : NULL);
            if (separator)
                *separator = '=';
        } else {
            applied = set_option(dt, settings, flag, option, value);
        }
        if (applied)
            return applied;
    }
    return cursor.index;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        usage(stdout);
        return 0;
    }
    if (argc == 2 && (strcmp(argv[1], "-V") == 0 || strcmp(argv[1], "--version") == 0)) {
        puts(_dtrace_version);
        return 0;
    }
    int error_dof = argc > 1 && strcmp(argv[1], "--error-dof") == 0;
    int provider_modules = argc > 1 && strcmp(argv[1], "--provider-modules") == 0;
    if ((error_dof && (argc != 3 || !argv[2][0])) || (provider_modules && argc != 2)) {
        usage(stderr);
        return 2;
    }
    const char *host_output = NULL;
#ifdef __linux__
    host_output = getenv("PSP2_DTRACE_HOST_OPTIONS_OUT");
    if (host_output && *host_output)
        export_host_options = 1;
    else
        host_output = NULL;
#endif
    int model = error_dof ? VITA_MODEL : model_from_args(argc, argv);
    int model_flag = model == VITA_MODEL ? DTRACE_O_ILP32 : DTRACE_O_LP64;
    int error;
#ifdef __linux__
    opening_native_handle = 1;
#endif
    dtrace_hdl_t *dt = dtrace_open(DTRACE_VERSION,
        DTRACE_O_NODEV | DTRACE_O_NOSYS | model_flag, &error);
#ifdef __linux__
    opening_native_handle = 0;
#endif
    if (!dt) {
        fprintf(stderr, "dtrace_open: %s\n", dtrace_errmsg(NULL, error));
        return 1;
    }
    if (error_dof) {
        int result = write_error_dof(dt, argv[2]);
        dtrace_close(dt);
        return result;
    }
    if (provider_modules) {
        int result = report_provider_modules(dt);
        dtrace_close(dt);
        return result;
    }
    struct compile_settings settings = {.flags = DTRACE_C_ZDEFS | DTRACE_C_NOLIBS, .model = model};
    settings.query_names = calloc((size_t)argc, sizeof(*settings.query_names));
    settings.inputs = calloc((size_t)argc, sizeof(*settings.inputs));
    if (!settings.query_names || !settings.inputs) {
        perror("allocate DTrace arguments");
        free(settings.query_names);
        free(settings.inputs);
        dtrace_close(dt);
        return 1;
    }
    int start = flags_from_args(dt, argc, argv, &settings);
    int result = start == OPTION_REJECTED ? 1 : 2;
    if (start >= 0) {
        int end = start;
        while (end < argc && strcmp(argv[end], "--") != 0)
            ++end;
        int output = start;
        struct compile_input input = {.probe_spec = -1};
        if (settings.input_count)
            input = settings.inputs[0];
        else if (start < end)
            input.text = argv[output++];
        char *source = input.probe_spec >= 0 ? argv[0] : input.text;
        int outputs = end - output;
        int object_link = settings.artifact == PROBE_OBJECTS && !settings.link_dof;
        const char *artifact_path = settings.artifact == PROGRAM ? NULL : settings.named_output;
        if (settings.vita_header && settings.artifact != PROBE_HEADER) {
            fputs("--vita-header requires -h\n", stderr);
        } else if (model == OFFLINE_LP64_MODEL && settings.artifact != PROGRAM) {
            fputs("-64 is available only for offline D program compilation and reports\n", stderr);
        } else if (settings.report >= STATEMENT_REPORT &&
            (settings.artifact != PROGRAM || settings.flags & DTRACE_C_DIFV)) {
            fputs("A JSON report cannot be combined with DIF listings or artifact modes\n", stderr);
        } else if (settings.named_output && (object_link || (settings.artifact == PROGRAM && !settings.report))) {
            fputs("-o requires a report, -h, -A, or -G with -x linktype=dof\n", stderr);
        } else if (artifact_path && outputs) {
            fputs("Specify one artifact output path\n", stderr);
        } else if (settings.program_directory && !settings.input_count) {
            fputs("--emit-programs requires an explicit -s file or probe selector\n", stderr);
        } else if (settings.input_count > 1 || settings.program_directory) {
            int preprocess_clause = 0;
            if (settings.flags & DTRACE_C_CPP) {
                for (size_t i = 0; i < settings.input_count; ++i)
                    preprocess_clause |= settings.inputs[i].probe_spec >= 0;
            }
            if (settings.artifact != PROGRAM ||
                (!settings.program_directory && !settings.compile_only && !(settings.flags & DTRACE_C_DIFV))) {
                fputs("Multiple D inputs require detached compilation or reporting\n", stderr);
            } else if (preprocess_clause) {
                fputs("Preprocessing requires D source files\n", stderr);
            } else {
                int macros = start + (start < argc && strcmp(argv[start], "--") == 0);
                result = compile_inputs(dt, &settings, argv[0], argc - macros, argv + macros);
            }
        } else if (input.probe_spec >= 0 && ((settings.artifact != PROGRAM && settings.artifact != ANON_DIRECTIVES)
                                           || settings.flags & DTRACE_C_CPP)) {
            fputs("Preprocessing and USDT generation require a D source file\n", stderr);
        } else if (!source && end == argc && settings.report == OPTION_REPORT) {
            result = report_programs(dt, NULL, NULL, 0, &settings);
        } else if (object_link) {
            fputs("Use profile/dtrace_link.py -G for native ARM USDT linking\n", stderr);
            result = 1;
        } else if (source) {
            int report_only = settings.compile_only || (settings.flags & DTRACE_C_DIFV);
            if (artifact_path || outputs == 1 || (settings.artifact == PROGRAM &&
                                 (outputs == 2 || (report_only && outputs == 0)))) {
                char *default_macros[] = {source, NULL};
                char **macros = default_macros;
                int count = 1;
                if (end < argc) {
                    /* $0 names the script or adapter, followed by user macro arguments. */
                    macros = argv + end;
                    macros[0] = default_macros[0];
                    count = argc - end;
                }
                const char *path = artifact_path ? artifact_path : outputs ? argv[output] : NULL;
                if (settings.artifact == ANON_DIRECTIVES && anonymous_defaults(dt, &settings))
                    result = 1;
                else if (settings.artifact == PROBE_OBJECTS &&
                         ((!settings.linkmode_set && dtrace_setopt(dt, "linkmode", "dynamic")) ||
                          (!settings.user_definitions_set && dtrace_setopt(dt, "unodefs", NULL)))) {
                    fprintf(stderr, "USDT DOF defaults: %s\n", dtrace_errmsg(dt, dtrace_errno(dt)));
                    result = 1;
                } else {
                    result = compile(dt, &settings, &input, count, macros, path,
                                     outputs == 2 ? argv[output + 1] : NULL);
                }
            }
        }
    }
    if (result == 2)
        usage(stderr);
    free(settings.query_names);
    free(settings.inputs);
    dtrace_close(dt);
    unsigned exported = result ? host_options & HOST_CORE : host_options;
    if (host_output && exported && write_host_options(host_output, exported))
        result = 1;
    return check_type_reports(&settings, result);
}
