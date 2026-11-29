/* Compile D into ILP32 DIF/DOF using a compatible libdtrace. */
#ifndef _WIN32
#define _LARGEFILE64_SOURCE
#define _DEFAULT_SOURCE
#endif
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

#ifdef _WIN32
#include <direct.h>
#include <io.h>
#include <windows.h>
/* libdtrace10.dll uses the Vita SDK's libdtrace ABI. */
typedef struct dtrace_hdl dtrace_hdl_t;
typedef struct dtrace_prog dtrace_prog_t;
typedef struct dtrace_errdata dtrace_errdata_t;
typedef int64_t dtrace_optval_t;
typedef uint8_t dtrace_stability_t;
typedef uint8_t dtrace_class_t;
typedef struct ctf_file ctf_file_t;
typedef long ctf_id_t;

typedef struct {
    dtrace_stability_t dtat_name, dtat_data;
    dtrace_class_t dtat_class;
} dtrace_attribute_t;

typedef struct {
    dtrace_attribute_t dpi_descattr, dpi_stmtattr;
    uint32_t dpi_aggregates, dpi_recgens, dpi_matches, dpi_speculations;
} dtrace_proginfo_t;

typedef struct {
    uint32_t dtpd_id;
    char dtpd_provider[64], dtpd_mod[64], dtpd_func[128], dtpd_name[64];
} dtrace_probedesc_t;

/* The SDK's public descriptor prefixes used by dtrace_stmt_iter. */
typedef struct dtrace_actdesc {
    void *dtad_difo;
    struct dtrace_actdesc *dtad_next;
    uint16_t dtad_kind;
    uint32_t dtad_ntuple;
} dtrace_actdesc_t;

typedef struct {
    dtrace_actdesc_t *dted_action;
    struct {
        void *dtpdd_difo, *predicate;
    } dted_pred;
    dtrace_probedesc_t dted_probe;
} dtrace_ecbdesc_t;

typedef struct {
    dtrace_ecbdesc_t *dtsd_ecbdesc;
    dtrace_actdesc_t *dtsd_action, *dtsd_action_last;
    void *dtsd_aggdata, *dtsd_fmtdata;
    void (*dtsd_callback)(void);
    void *dtsd_data;
    dtrace_attribute_t dtsd_descattr, dtsd_stmtattr;
} dtrace_stmtdesc_t;

typedef struct {
    const char *object;
    ctf_file_t *dtt_ctfp;
    ctf_id_t dtt_type;
} dtrace_typeinfo_t;

typedef struct {
    dtrace_attribute_t dtp_attr, dtp_arga;
    const dtrace_typeinfo_t *dtp_argv;
    int dtp_argc;
} dtrace_probeinfo_t;

typedef int dtrace_stmt_f(dtrace_hdl_t *, dtrace_prog_t *, dtrace_stmtdesc_t *, void *);

__declspec(dllimport) dtrace_hdl_t *dtrace_open(int version, int flags, int *error);
__declspec(dllimport) int dtrace_errno(dtrace_hdl_t *dt);
__declspec(dllimport) const char *dtrace_errmsg(dtrace_hdl_t *dt, int error);
__declspec(dllimport) const char *dtrace_version(void);
__declspec(dllimport) int dtrace_setopt(dtrace_hdl_t *dt, const char *option, const char *value);
__declspec(dllimport) int dtrace_getopt(dtrace_hdl_t *dt, const char *option, dtrace_optval_t *value);
__declspec(dllimport) dtrace_prog_t *dtrace_program_strcompile(
    dtrace_hdl_t *dt, const char *source, int spec, unsigned flags, int argc, char *const argv[]);
__declspec(dllimport) dtrace_prog_t *dtrace_program_fcompile(
    dtrace_hdl_t *dt, FILE *source, unsigned flags, int argc, char *const argv[]);
__declspec(dllimport) void dtrace_program_info(dtrace_hdl_t *dt, dtrace_prog_t *program, dtrace_proginfo_t *info);
__declspec(dllimport) int dtrace_stmt_iter(dtrace_hdl_t *dt, dtrace_prog_t *program, dtrace_stmt_f *, void *);
__declspec(dllimport) int dtrace_probe_info(dtrace_hdl_t *dt, const dtrace_probedesc_t *, dtrace_probeinfo_t *);
__declspec(dllimport) const char *dtrace_stability_name(dtrace_stability_t);
__declspec(dllimport) const char *dtrace_class_name(dtrace_class_t);
__declspec(dllimport) char *ctf_type_name(ctf_file_t *, ctf_id_t, char *, size_t);
__declspec(dllimport) int dtrace_program_header(dtrace_hdl_t *dt, FILE *stream, const char *name);
__declspec(dllimport) int dtrace_check_environment(dtrace_hdl_t *dt);
__declspec(dllimport) int dtrace_provider_modules(dtrace_hdl_t *dt, const char **names, int capacity);
__declspec(dllimport) int dtrace_program_link(dtrace_hdl_t *dt, dtrace_prog_t *program, unsigned flags,
                                            const char *output, int count, char *const objects[]);
__declspec(dllimport) void *dtrace_dof_create(dtrace_hdl_t *dt, dtrace_prog_t *program, unsigned flags);
__declspec(dllimport) void *dtrace_getopt_dof(dtrace_hdl_t *dt);
__declspec(dllimport) void *dtrace_geterr_dof(dtrace_hdl_t *dt);
__declspec(dllimport) int dtrace_handle_err(dtrace_hdl_t *dt,
                                          int (*handler)(const dtrace_errdata_t *, void *), void *arg);
__declspec(dllimport) void dtrace_dof_destroy(dtrace_hdl_t *dt, void *dof);
__declspec(dllimport) void dtrace_close(dtrace_hdl_t *dt);

enum {
    DTRACE_VERSION = 3,
    DTRACE_O_NODEV = 1, DTRACE_O_NOSYS = 2, DTRACE_O_LP64 = 4, DTRACE_O_ILP32 = 8,
    DTRACE_PROBESPEC_PROVIDER = 0, DTRACE_PROBESPEC_MOD = 1, DTRACE_PROBESPEC_FUNC = 2,
    DTRACE_PROBESPEC_NAME = 3, DTRACE_C_DIFV = 1, DTRACE_C_ZDEFS = 4,
    DTRACE_C_CPP = 0x10, DTRACE_C_PSPEC = 0x80, DTRACE_C_NOLIBS = 0x1000,
    DTRACE_D_STRIP = 1, DTRACE_D_PROBES = 2, DTRACE_HANDLE_OK = 0
};
#define OPEN_OUTPUT(path) _open((path), _O_BINARY | _O_CREAT | _O_EXCL | _O_WRONLY, _S_IREAD | _S_IWRITE)
#define FDOPEN_OUTPUT _fdopen
#define CASE_COMPARE _stricmp
#define WRITE_OUTPUT _write
#define CLOSE_OUTPUT _close
#define MAKE_OUTPUT_DIRECTORY(path) _mkdir(path)
#define REMOVE_OUTPUT_DIRECTORY _rmdir
#define VERSION_STRING dtrace_version()
#define DTRACEOPT_UNSET (-2)

static FARPROC sdk_stdio(const char *name)
{
    HMODULE crt = GetModuleHandleA("MSVCR100.dll");
    return crt ? GetProcAddress(crt, name) : NULL;
}
#else
#include <dtrace.h>
#include <strings.h>
#include <unistd.h>
#pragma weak ctf_type_name
#ifndef DTRACE_O_NOSYS
#define DTRACE_O_NOSYS 0
#endif
#define OPEN_OUTPUT(path) open((path), O_CREAT | O_EXCL | O_WRONLY, 0666)
#define FDOPEN_OUTPUT fdopen
#define CASE_COMPARE strcasecmp
#define WRITE_OUTPUT write
#define CLOSE_OUTPUT close
#define MAKE_OUTPUT_DIRECTORY(path) mkdir((path), 0700)
#define REMOVE_OUTPUT_DIRECTORY rmdir
#define VERSION_STRING _dtrace_version
#endif

enum { MAX_SOURCE = 1024 * 1024, DOF_LOAD_LIMIT = 384 * 1024, VITA_MODEL = 1, OFFLINE_LP64_MODEL = 2 };
enum artifact { PROGRAM, PROBE_HEADER, PROBE_OBJECTS, ANON_DIRECTIVES };
enum report { NO_REPORT, VERBOSE_REPORT, STATEMENT_REPORT, PROGRAM_INFO, OPTION_REPORT };
static int host_core_requested;

#ifdef __linux__
static int defer_host_core;

int dtrace_setopt(dtrace_hdl_t *dt, const char *name, const char *value)
{
    static int (*native_setopt)(dtrace_hdl_t *, const char *, const char *);
    /* The native D pragma parser calls this public ELF symbol. Only the
     * accepted, valueless host option belongs to the tracing process. */
    if (defer_host_core && name && strcmp(name, "core") == 0 && !value) {
        host_core_requested = 1;
        return 0;
    }
    if (!native_setopt) {
        native_setopt = dlsym(RTLD_NEXT, "dtrace_setopt");
        if (!native_setopt) {
            fputs("Could not resolve native dtrace_setopt\n", stderr);
            exit(1);
        }
    }
    return native_setopt(dt, name, value);
}
#endif

struct compile_input {
    char *text;
    int probe_spec;
};
struct compile_settings {
    unsigned flags;
    enum artifact artifact;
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
    const char *type_reports[2];
    struct compile_input *inputs;
    size_t input_count;
};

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
    int fd = OPEN_OUTPUT(path);
    if (fd < 0) {
        perror(path);
        return 1;
    }
    unsigned size = (unsigned)file_size, offset = 0;
    while (offset < size) {
        unsigned remaining = size - offset;
        int written = WRITE_OUTPUT(fd, header + offset, remaining > INT_MAX ? INT_MAX : remaining);
        if (written <= 0)
            break;
        offset += (unsigned)written;
    }
    int closed = CLOSE_OUTPUT(fd);
    if (offset == size && closed == 0)
        return 0;
    fprintf(stderr, "Could not write the complete DOF to %s\n", path);
    remove(path);
    return 1;
}

static int ignore_trace_error(const dtrace_errdata_t *error, void *arg)
{
    (void)error;
    (void)arg;
    return DTRACE_HANDLE_OK;
}

#ifndef _WIN32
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
#endif

static unsigned error_dof_load_size(void *dof)
{
    unsigned size = dof_load_size(dof, 0, VITA_MODEL);
#ifndef _WIN32
    if (size && vita_error_types(dof, size)) {
        fputs("Unexpected native ERROR DOF layout\n", stderr);
        return 0;
    }
#endif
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
    int fd = OPEN_OUTPUT(path);
    if (fd < 0) {
        perror(path);
        return 1;
    }
    FILE *file = FDOPEN_OUTPUT(fd, "wb");
    if (!file) {
        perror(path);
        CLOSE_OUTPUT(fd);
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
        dofs[2] = dtrace_getopt_dof(dt);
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
#ifdef _WIN32
    /* A FILE belongs to its CRT. The SDK reads streams through MSVCR100. */
    typedef FILE *(__cdecl *file_open)(const char *, const char *);
    typedef int (__cdecl *file_close)(FILE *);
    file_open open_source = (file_open)(void (*)(void))sdk_stdio("fopen");
    file_close close_source = (file_close)(void (*)(void))sdk_stdio("fclose");
    if (!open_source || !close_source) {
        fputs("Could not locate the SDK compiler's MSVCR100 stream functions\n", stderr);
        return NULL;
    }
    /* The stock preprocessor launcher uses this pathname as a format string. */
    if (strchr(argv[0], '%')) {
        fputs("The SDK preprocessor cannot use a source path containing '%'\n", stderr);
        return NULL;
    }
    FILE *source = open_source(argv[0], "r");
#else
    FILE *source = fopen(argv[0], "r");
#endif
    if (!source) {
        fprintf(stderr, "Could not open D source at %s\n", argv[0]);
        return NULL;
    }
    dtrace_prog_t *program = dtrace_program_fcompile(dt, source, flags, argc, argv);
#ifdef _WIN32
    close_source(source);
#else
    fclose(source);
#endif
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

static int write_probe_header(dtrace_hdl_t *dt, const char *path, int banner)
{
    int fd = OPEN_OUTPUT(path);
    if (fd < 0) {
        perror(path);
        return 1;
    }
    static const char prologue[] =
#ifdef _WIN32
        "/*\r\n * Generated by dtrace(1M).\r\n */\r\n\r\n";
#else
        "/*\n * Generated by dtrace(1M).\n */\n\n";
#endif
    if (banner && WRITE_OUTPUT(fd, prologue, sizeof(prologue) - 1) != sizeof(prologue) - 1) {
        perror(path);
        CLOSE_OUTPUT(fd);
        remove(path);
        return 1;
    }
#ifdef _WIN32
    typedef int (__cdecl *open_handle)(intptr_t, int);
    typedef FILE *(__cdecl *fd_open)(int, const char *);
    typedef int (__cdecl *fd_close)(int);
    typedef int (__cdecl *file_close)(FILE *);
    open_handle wrap = (open_handle)(void (*)(void))sdk_stdio("_open_osfhandle");
    fd_open open_stream = (fd_open)(void (*)(void))sdk_stdio("_fdopen");
    fd_close close_fd = (fd_close)(void (*)(void))sdk_stdio("_close");
    file_close close_stream = (file_close)(void (*)(void))sdk_stdio("fclose");
    FILE *stream = NULL;
    HANDLE copy;
    HANDLE process = GetCurrentProcess();
    if (wrap && open_stream && close_fd && close_stream &&
        DuplicateHandle(process, (HANDLE)_get_osfhandle(fd), process, &copy, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
        int sdk_fd = wrap((intptr_t)copy, (banner ? _O_TEXT : _O_BINARY) | _O_WRONLY);
        if (sdk_fd < 0)
            CloseHandle(copy);
        else if (!(stream = open_stream(sdk_fd, banner ? "w" : "wb")))
            close_fd(sdk_fd);
    }
    CLOSE_OUTPUT(fd);
#else
    FILE *stream = fdopen(fd, "w");
    int (*close_stream)(FILE *) = fclose;
    if (!stream)
        CLOSE_OUTPUT(fd);
#endif
    if (!stream) {
        fprintf(stderr, "Could not open a libdtrace output stream for %s\n", path);
        remove(path);
        return 1;
    }
    int generated = dtrace_program_header(dt, stream, path_name(path));
    int closed = close_stream(stream);
    if (!generated && !closed)
        return 0;
    fprintf(stderr, "Could not write the probe header to %s\n", path);
    remove(path);
    return 1;
}

#ifdef _WIN32
static int check_sdk_environment(dtrace_hdl_t *dt)
{
    if (dtrace_check_environment(dt) == 0)
        return 0;
    fputs("The SDK compiler or linker environment is unavailable\n", stderr);
    return 1;
}

static int link_probe_objects(dtrace_hdl_t *dt, dtrace_prog_t *program, const char *destination,
                              int count, char *const inputs[])
{
    char work[MAX_PATH], parent[MAX_PATH], target[MAX_PATH], dof[MAX_PATH];
    char *basename;
    DWORD length = GetFullPathNameA(destination, sizeof target, target, &basename);
    if (!length || length >= sizeof target || !basename || !*basename) {
        fprintf(stderr, "Invalid USDT output directory %s\n", destination);
        return 1;
    }
    size_t prefix = (size_t)(basename - target);
    memcpy(parent, target, prefix);
    parent[prefix] = 0;
    if (GetFileAttributesA(target) != INVALID_FILE_ATTRIBUTES) {
        fprintf(stderr, "USDT output directory already exists at %s\n", destination);
        return 1;
    }
    if (check_sdk_environment(dt))
        return 1;
    if (!GetTempFileNameA(parent, "dtr", 0, work) || !DeleteFileA(work) || !CreateDirectoryA(work, NULL)) {
        fprintf(stderr, "Could not stage USDT output in %s (Windows error %lu)\n", parent, GetLastError());
        return 1;
    }
    int result = 1, copied = 0;
    char **objects = calloc(count, sizeof *objects);
    if (!objects) {
        fputs("Could not allocate USDT object paths\n", stderr);
        RemoveDirectoryA(work);
        return 1;
    }
    for (; copied < count; ++copied) {
        const char *name = path_name(inputs[copied]);
        char path[MAX_PATH];
        int size = snprintf(path, sizeof path, "%s\\%s", work, name);
        if (size < 0 || size >= (int)sizeof path || !*name || _stricmp(name, "probes.o") == 0) {
            fprintf(stderr, "Invalid USDT input object name %s\n", inputs[copied]);
            break;
        }
        objects[copied] = _strdup(path);
        if (!objects[copied] || !CopyFileA(inputs[copied], path, TRUE)) {
            fprintf(stderr, "Could not stage USDT input %s\n", inputs[copied]);
            free(objects[copied]);
            break;
        }
        SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL);
    }
    int size = snprintf(dof, sizeof dof, "%s\\probes.o", work);
    if (copied == count && size > 0 && size < (int)sizeof dof) {
        if (dtrace_program_link(dt, program, DTRACE_D_PROBES, dof, count, objects) != 0) {
            fprintf(stderr, "SDK probe link: %s\n", dtrace_errmsg(dt, dtrace_errno(dt)));
        } else if (GetFileAttributesA(dof) == INVALID_FILE_ATTRIBUTES) {
            fputs("The SDK linker did not produce the registration object\n", stderr);
        } else if (!MoveFileA(work, target)) {
            fprintf(stderr, "Could not publish USDT objects at %s (Windows error %lu)\n",
                    target, GetLastError());
        } else {
            result = 0;
        }
        if (result)
            DeleteFileA(dof);
    }
    for (int i = 0; i < copied; ++i) {
        if (result)
            DeleteFileA(objects[i]);
        free(objects[i]);
    }
    free(objects);
    if (result)
        RemoveDirectoryA(work);
    return result;
}
#endif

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
#ifndef _WIN32
            if (!ctf_type_name) {
                fprintf(stream, "\t\targs[%d]: (unknown)\n", i);
                continue;
            }
#endif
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
        int fd = OPEN_OUTPUT(path);
        if (fd < 0) {
            perror(path);
            return 1;
        }
#ifdef _WIN32
        if (_setmode(fd, _O_TEXT) < 0) {
            perror(path);
            CLOSE_OUTPUT(fd);
            remove(path);
            return 1;
        }
#endif
        stream = FDOPEN_OUTPUT(fd, "w");
        if (!stream) {
            perror(path);
            CLOSE_OUTPUT(fd);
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
                   const char *output, const char *options_output, int object_count, char **objects)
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
        return write_probe_header(dt, output, settings->named_output != NULL);
    if (settings->artifact == ANON_DIRECTIVES)
        return write_anonymous(dt, program, output);
#ifdef _WIN32
    if (settings->artifact == PROBE_OBJECTS && !settings->link_dof)
        return link_probe_objects(dt, program, output, object_count, objects);
#else
    (void)object_count;
    (void)objects;
#endif
    if (!output)
        return 0;

    int raw_link = settings->artifact == PROBE_OBJECTS;
    int result = 1;
    void *dof = dtrace_dof_create(dt, program, raw_link ? DTRACE_D_PROBES : DTRACE_D_STRIP);
    void *options = dof && options_output ? dtrace_getopt_dof(dt) : NULL;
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

static int write_host_options(const char *path)
{
    static const char data[] = "core\n";
    int fd = OPEN_OUTPUT(path);
    if (fd < 0) {
        perror(path);
        return 1;
    }
    int failed = WRITE_OUTPUT(fd, data, sizeof(data) - 1) != sizeof(data) - 1;
    if (CLOSE_OUTPUT(fd) != 0)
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
    if (MAKE_OUTPUT_DIRECTORY(directory) != 0) {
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
    void *options = dtrace_getopt_dof(dt);
    if (!options) {
        fprintf(stderr, "libdtrace: %s\n", dtrace_errmsg(dt, dtrace_errno(dt)));
        goto done;
    }
    strcpy(suffix, "/options.dof");
    result = write_dof(options, path, 1, settings->model);
    dtrace_dof_destroy(dt, options);
    if (!result && host_core_requested) {
        strcpy(suffix, "/host-options");
        result = write_host_options(path);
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
        REMOVE_OUTPUT_DIRECTORY(directory);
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
          "       dtrace-compile --check-environment  (Vita SDK-linked adapter)\n"
          "       dtrace-compile --provider-modules   (local compiler modules)\n"
          "       dtrace-compile --error-dof NEW_FILE\n"
          "       dtrace-compile -A [FLAGS] -s SCRIPT.d -o NEW_FILE [-- MACRO ...]\n"
          "       dtrace-compile -h [FLAGS] PROVIDERS.d OUTPUT.h\n"
          "       dtrace-compile -h [FLAGS] -s PROVIDERS.d -o OUTPUT.h\n"
          "       dtrace-compile -G -x linktype=dof [FLAGS] -s SCRIPT.d -o OUTPUT.dof\n"
          "       dtrace-compile -G [FLAGS] PROVIDERS.d NEW_DIRECTORY OBJECT.o ...  (Vita SDK)\n"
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
          "  -o FILE            new output for reports, -h, -A, or -G with raw DOF and no objects\n"
          "  -s SCRIPT          read D source from SCRIPT (repeatable for detached compilation and reports)\n"
          "  -v                 report compiled-program stability and available probe arguments\n"
          "  -w                 set the explicit destructive-action option in the options DOF\n"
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

static int model_from_args(int argc, char **argv)
{
    /* libdtrace selects its data model at open, before the options are applied. */
    int model = VITA_MODEL;
    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (arg[0] != '-' || !arg[1] || strcmp(arg, "--") == 0)
            break;
        if (strcmp(arg, "-32") == 0)
            model = VITA_MODEL;
        else if (strcmp(arg, "-64") == 0)
            model = OFFLINE_LP64_MODEL;
        else if (strcmp(arg, "--emit-programs") == 0) {
#ifdef __linux__
            defer_host_core = 1;
#endif
            ++i;
        } else if (strcmp(arg, "--getopt") == 0 ||
                 (!arg[2] && arg[1] != 'H' && (compiler_option(arg[1]) ||
                  probe_spec(arg[1]) >= 0 || strchr("xso", arg[1]))))
            ++i;
    }
    return model;
}

static int set_option(dtrace_hdl_t *dt, struct compile_settings *settings, const char *name,
                      const char *value)
{
    int type_report = strcmp(name, "ctypes") == 0 ? 0 : strcmp(name, "dtypes") == 0 ? 1 : -1;
    if (type_report >= 0 && value && *value) {
        if (settings->type_reports[type_report]) {
            fprintf(stderr, "%s: specify one report file\n", name);
            return -1;
        }
        /* libdtrace opens and truncates the report itself during compilation. */
        int fd = OPEN_OUTPUT(value);
        if (fd < 0) {
            perror(value);
            return -1;
        }
        int closed = CLOSE_OUTPUT(fd);
        if (closed) {
            perror(value);
            remove(value);
            return -1;
        }
        settings->type_reports[type_report] = value;
    }
    if (dtrace_setopt(dt, name, value) != 0) {
        fprintf(stderr, "%s: %s\n", name, dtrace_errmsg(dt, dtrace_errno(dt)));
        return -1;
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
        settings->link_dof = CASE_COMPARE(value, "dof") == 0;
    if (strcmp(name, "unodefs") == 0 || strcmp(name, "udefs") == 0)
        settings->user_definitions_set = 1;
    if (type_report >= 0 || strcmp(name, "tree") == 0 || strcmp(name, "debug") == 0)
        settings->compile_only = 1;
    return 0;
}

static int check_type_reports(const struct compile_settings *settings, int result)
{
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
    return result;
}

static int flags_from_args(dtrace_hdl_t *dt, int argc, char **argv, struct compile_settings *settings)
{
    int index = 1;
    while (index < argc && argv[index][0] == '-' && argv[index][1] != 0) {
        char *argument = argv[index++];
        if (strcmp(argument, "--") == 0)
            return settings->input_count ? index - 1 : index;
        char flag = argument[1];
        if (strcmp(argument, "-32") == 0 || strcmp(argument, "-64") == 0 || strcmp(argument, "-Z") == 0)
            continue;
        if (strcmp(argument, "-e") == 0) {
            settings->compile_only = 1;
            continue;
        }
        if (strcmp(argument, "--emit-programs") == 0) {
            if (settings->program_directory || index == argc || !argv[index][0] ||
                strcmp(argv[index], "--") == 0)
                return -1;
            settings->program_directory = argv[index++];
            continue;
        }
        if (strcmp(argument, "-w") == 0) {
            if (set_option(dt, settings, "destructive", NULL))
                return -1;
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
            if (index == argc || !argv[index][0] || argv[index][0] == '-')
                return -1;
            settings->query_names[settings->query_count++] = argv[index++];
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
        char *value = NULL;
        if ((!option && spec < 0 && flag != 'x' && flag != 's' && flag != 'o') ||
            (flag == 'H' && argument[2]))
            return -1;
        if (flag != 'H') {
            if (argument[2])
                value = argument + 2;
            else if (index < argc && strcmp(argv[index], "--") != 0)
                value = argv[index++];
            else
                return -1;
        }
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
        if (flag == 'x') {
            char *separator = strchr(value, '=');
            if (separator)
                *separator = 0;
            int applied = *value ? set_option(dt, settings, value, separator ? separator + 1 : NULL) : -1;
            if (separator)
                *separator = '=';
            if (applied)
                return -1;
        } else if (set_option(dt, settings, option, value)) {
            return -1;
        }
    }
    return index;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        usage(stdout);
        return 0;
    }
    if (argc == 2 && (strcmp(argv[1], "-V") == 0 || strcmp(argv[1], "--version") == 0)) {
        puts(VERSION_STRING);
        return 0;
    }
    int error_dof = argc > 1 && strcmp(argv[1], "--error-dof") == 0;
    int environment_check = argc > 1 && strcmp(argv[1], "--check-environment") == 0;
    int provider_modules = argc > 1 && strcmp(argv[1], "--provider-modules") == 0;
    if ((error_dof && (argc != 3 || !argv[2][0])) || ((environment_check || provider_modules) && argc != 2)) {
        usage(stderr);
        return 2;
    }
    const char *host_output = NULL;
#ifdef __linux__
    host_output = getenv("PSP2_DTRACE_HOST_OPTIONS_OUT");
    if (host_output && *host_output)
        defer_host_core = 1;
    else
        host_output = NULL;
#endif
    int model = error_dof ? VITA_MODEL : model_from_args(argc, argv);
    int model_flag = model == VITA_MODEL ? DTRACE_O_ILP32 : DTRACE_O_LP64;
    int error;
    dtrace_hdl_t *dt = dtrace_open(DTRACE_VERSION,
        DTRACE_O_NODEV | DTRACE_O_NOSYS | model_flag, &error);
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
    if (environment_check) {
#ifdef _WIN32
        int result = check_sdk_environment(dt);
#else
        fputs("--check-environment requires an adapter linked against the Vita SDK's libdtrace10.dll\n", stderr);
        int result = 1;
#endif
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
    int result = 2;
    int start = flags_from_args(dt, argc, argv, &settings);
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
        int sdk_link = settings.artifact == PROBE_OBJECTS && !settings.link_dof;
        const char *artifact_path = settings.artifact == PROGRAM ? NULL : settings.named_output;
        if (model == OFFLINE_LP64_MODEL && settings.artifact != PROGRAM) {
            fputs("-64 is available only for offline D program compilation and reports\n", stderr);
        } else if (settings.report >= STATEMENT_REPORT &&
            (settings.artifact != PROGRAM || settings.flags & DTRACE_C_DIFV)) {
            fputs("A JSON report cannot be combined with DIF listings or artifact modes\n", stderr);
        } else if (settings.named_output && (sdk_link || (settings.artifact == PROGRAM && !settings.report))) {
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
        } else if (sdk_link && source && end == argc && outputs >= 2) {
#ifdef _WIN32
            if ((!settings.linkmode_set && dtrace_setopt(dt, "linkmode", "dynamic")) ||
                (!settings.user_definitions_set && dtrace_setopt(dt, "unodefs", NULL))
                || dtrace_setopt(dt, "linktype", "elf")) {
                fprintf(stderr, "SDK probe link: %s\n", dtrace_errmsg(dt, dtrace_errno(dt)));
                result = 1;
            } else {
                char *macros[] = {source, NULL};
                result = compile(dt, &settings, &input, 1, macros, argv[output], NULL,
                                 outputs - 1, argv + output + 1);
            }
#else
            fputs("Use profile/dtrace_link.py -G for native ARM USDT linking of provider-only scripts\n", stderr);
            result = 1;
#endif
        } else if (!sdk_link && source) {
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
                                     outputs == 2 ? argv[output + 1] : NULL, 0, NULL);
                }
            }
        }
    }
    if (result == 2)
        usage(stderr);
    free(settings.query_names);
    free(settings.inputs);
    dtrace_close(dt);
    if (host_output && host_core_requested && write_host_options(host_output))
        return 1;
    return check_type_reports(&settings, result);
}
