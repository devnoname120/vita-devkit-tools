#include <psp2/io/dirent.h>
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <psp2/kernel/clib.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/promoterutil.h>
#include <psp2/sysmodule.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define SCE_ERR_ENOENT ((int)0x80010002u)
#define SCE_ERR_EEXIST ((int)0x80010011u)

static SceUID g_log_fd = -1;
static char g_copy_buffer[32768];

static void log_printf(const char *format, ...)
{
    char line[1024];
    va_list args;
    va_start(args, format);
    int length = vsnprintf(line, sizeof(line), format, args);
    va_end(args);
    if (length <= 0)
        return;
    if (length >= (int)sizeof(line))
        length = (int)sizeof(line) - 1;
    sceClibPrintf("%s", line);
    if (g_log_fd >= 0)
        sceIoWrite(g_log_fd, line, (SceSize)length);
}

static void close_log(void)
{
    if (g_log_fd >= 0) {
        sceIoClose(g_log_fd);
        g_log_fd = -1;
    }
}

/* VitaOS LOADP puts the executable path first in argp, while VitaSDK's crt0
 * hardcodes argv[0] = "" and places argp strings into argv[1..]. Skip that
 * runtime executable slot (and any -titleid pair) before reading user args. */
static int first_user_arg(int argc, char *argv[])
{
    int first = argc > 0 ? 1 : 0;
    if (argc > first && (!argv[0] || argv[0][0] == '\0'))
        ++first;
    if (argc - first >= 2 && argv[first] && strcmp(argv[first], "-titleid") == 0)
        first += 2;
    return first;
}

static int remove_tree(const char *path)
{
    SceUID directory = sceIoDopen(path);
    if (directory < 0)
        return sceIoRemove(path);
    SceIoDirent entry;
    memset(&entry, 0, sizeof(entry));
    while (sceIoDread(directory, &entry) > 0) {
        if (strcmp(entry.d_name, ".") && strcmp(entry.d_name, "..")) {
            char child[1024];
            int length = snprintf(child, sizeof(child), "%s/%s", path, entry.d_name);
            if (length > 0 && length < (int)sizeof(child))
                remove_tree(child);
        }
        memset(&entry, 0, sizeof(entry));
    }
    sceIoDclose(directory);
    return sceIoRmdir(path);
}

static int copy_file(const char *source, const char *destination)
{
    SceUID input = sceIoOpen(source, SCE_O_RDONLY, 0);
    if (input < 0)
        return input;
    SceUID output = sceIoOpen(destination, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0777);
    if (output < 0) {
        sceIoClose(input);
        return output;
    }
    int result;
    while ((result = sceIoRead(input, g_copy_buffer, sizeof(g_copy_buffer))) > 0) {
        int written = 0;
        while (written < result) {
            int count = sceIoWrite(output, g_copy_buffer + written, result - written);
            if (count <= 0) {
                sceIoClose(input);
                sceIoClose(output);
                return count < 0 ? count : -1;
            }
            written += count;
        }
    }
    sceIoClose(input);
    int close_result = sceIoClose(output);
    return result < 0 ? result : close_result;
}

static int copy_directory(const char *source, const char *destination, unsigned *copied_files)
{
    SceUID directory = sceIoDopen(source);
    if (directory < 0)
        return directory;
    int mkdir_result = sceIoMkdir(destination, 0777);
    if (mkdir_result < 0 && mkdir_result != SCE_ERR_EEXIST) {
        sceIoDclose(directory);
        return mkdir_result;
    }
    SceIoDirent entry;
    int result;
    memset(&entry, 0, sizeof(entry));
    while ((result = sceIoDread(directory, &entry)) > 0) {
        if (strcmp(entry.d_name, ".") && strcmp(entry.d_name, "..")) {
            char source_path[1024], destination_path[1024];
            int source_length = snprintf(source_path, sizeof(source_path), "%s/%s", source, entry.d_name);
            int destination_length = snprintf(destination_path, sizeof(destination_path), "%s/%s", destination, entry.d_name);
            if (source_length < 0 || source_length >= (int)sizeof(source_path) ||
                destination_length < 0 || destination_length >= (int)sizeof(destination_path)) {
                result = -1;
                break;
            }
            int is_dir = SCE_S_ISDIR(entry.d_stat.st_mode);
            if (!is_dir && entry.d_stat.st_mode == 0) {
                SceUID probe = sceIoDopen(source_path);
                if (probe >= 0) {
                    sceIoDclose(probe);
                    is_dir = 1;
                }
            }
            if (is_dir) {
                result = copy_directory(source_path, destination_path, copied_files);
            } else {
                result = copy_file(source_path, destination_path);
                if (result >= 0 && copied_files)
                    (*copied_files)++;
            }
            if (result < 0)
                break;
        }
        memset(&entry, 0, sizeof(entry));
    }
    sceIoDclose(directory);
    return result;
}

int main(int argc, char *argv[])
{
    g_log_fd = sceIoOpen("host0:/promoter.log", SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0777);

    int first = first_user_arg(argc, argv);
    const char *source = (argc > first && argv[first] && argv[first][0] != '\0')
                             ? argv[first]
                             : "host0:/package";
    const char *default_package = "ux0:data/vpk-promoter-package";
    const char *package = default_package;
    int result = 0;
    int exit_status = 1;

    if (strncmp(source, "ux0:", 4) == 0) {
        /* Caller uploaded the staged package tree directly onto ux0: (e.g. via RDRFP). */
        package = source;
        log_printf("[vpk-promoter] using package: %s\n", package);
    } else {
        log_printf("[vpk-promoter] copying package: %s -> %s\n", source, package);
        sceIoMkdir("ux0:data", 0777); /* a freshly formatted card has none */
        remove_tree(package);
        unsigned copied_files = 0;
        result = copy_directory(source, package, &copied_files);
        if (result == 0 && copied_files == 0)
            result = SCE_ERR_ENOENT;
        log_printf("[vpk-promoter] copy: 0x%08X (%u files)\n", (unsigned)result, copied_files);
        if (result < 0) {
            remove_tree(package);
            goto done;
        }
    }

    uint32_t arguments[] = {0x180000, UINT32_MAX, UINT32_MAX, 1, UINT32_MAX, UINT32_MAX};
    int module_result = -1;
    SceSysmoduleOpt options = {16, &module_result, {-1, -1}};
    result = sceSysmoduleLoadModuleInternalWithArg(SCE_SYSMODULE_INTERNAL_PAF,
                                                  sizeof(arguments), arguments, &options);
    log_printf("[vpk-promoter] PAF: 0x%08X module: 0x%08X\n", (unsigned)result, (unsigned)module_result);
    if (result < 0 || module_result < 0)
        goto done;

    result = sceSysmoduleLoadModuleInternal(SCE_SYSMODULE_INTERNAL_PROMOTER_UTIL);
    log_printf("[vpk-promoter] module: 0x%08X\n", (unsigned)result);
    if (result < 0) {
        SceSysmoduleOpt unload_options = {0};
        sceSysmoduleUnloadModuleInternalWithArg(SCE_SYSMODULE_INTERNAL_PAF, 0, NULL, &unload_options);
        goto done;
    }

    result = scePromoterUtilityInit();
    log_printf("[vpk-promoter] init: 0x%08X\n", (unsigned)result);
    if (result < 0) {
        sceSysmoduleUnloadModuleInternal(SCE_SYSMODULE_INTERNAL_PROMOTER_UTIL);
        SceSysmoduleOpt unload_options = {0};
        sceSysmoduleUnloadModuleInternalWithArg(SCE_SYSMODULE_INTERNAL_PAF, 0, NULL, &unload_options);
        goto done;
    }

    result = scePromoterUtilityPromotePkgWithRif(package, 1);
    log_printf("[vpk-promoter] promote: 0x%08X\n", (unsigned)result);
    int operation = -1;
    int query = scePromoterUtilityGetResult(&operation);
    log_printf("[vpk-promoter] result query: 0x%08X operation: 0x%08X\n", (unsigned)query, (unsigned)operation);
    int cleanup = scePromoterUtilityExit();
    log_printf("[vpk-promoter] exit: 0x%08X\n", (unsigned)cleanup);
    sceSysmoduleUnloadModuleInternal(SCE_SYSMODULE_INTERNAL_PROMOTER_UTIL);
    SceSysmoduleOpt unload_options = {0};
    sceSysmoduleUnloadModuleInternalWithArg(SCE_SYSMODULE_INTERNAL_PAF, 0, NULL, &unload_options);

    exit_status = (result < 0 || query < 0 || operation < 0) ? 1 : 0;
    if (exit_status != 0 && strcmp(package, default_package) == 0)
        remove_tree(package);

done:
    log_printf("[vpk-promoter] finished\n");
    close_log();
    sceKernelExitProcess(exit_status);
    return exit_status;
}
