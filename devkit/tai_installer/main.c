#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <psp2/kernel/clib.h>
#include <psp2/kernel/processmgr.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define SCE_ERR_ENOENT ((int)0x80010002u)
#define SCE_ERR_EEXIST ((int)0x80010011u)

static int copy_file_raw(const char *source, const char *destination)
{
    SceUID input = sceIoOpen(source, SCE_O_RDONLY, 0);
    if (input < 0)
        return input;
    SceUID output = sceIoOpen(destination, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0777);
    if (output < 0) {
        sceIoClose(input);
        return output;
    }

    char buffer[8192];
    int read_res = 0;
    int write_err = 0;
    while ((read_res = sceIoRead(input, buffer, sizeof(buffer))) > 0) {
        int written = 0;
        while (written < read_res) {
            int count = sceIoWrite(output, buffer + written, read_res - written);
            if (count <= 0) {
                write_err = count < 0 ? count : -1;
                break;
            }
            written += count;
        }
        if (write_err < 0)
            break;
    }

    int in_close = sceIoClose(input);
    int out_close = sceIoClose(output);
    if (write_err < 0)
        return write_err;
    if (read_res < 0)
        return read_res;
    if (out_close < 0)
        return out_close;
    return in_close < 0 ? in_close : 0;
}

static int copy_file_atomic(const char *source, const char *destination)
{
    char tmp[1024];
    int len = snprintf(tmp, sizeof(tmp), "%s.tmp", destination);
    if (len < 0 || len >= (int)sizeof(tmp))
        return -1;

    sceIoRemove(tmp);
    int result = copy_file_raw(source, tmp);
    if (result < 0) {
        sceIoRemove(tmp);
        return result;
    }

    int rename_res = sceIoRename(tmp, destination);
    if (rename_res < 0) {
        /* VitaOS sceIoRename fails when destination already exists. */
        sceIoRemove(destination);
        rename_res = sceIoRename(tmp, destination);
    }
    if (rename_res < 0) {
        sceIoRemove(tmp);
        return rename_res;
    }
    return 0;
}

static int read_manifest_line(SceUID fd, char *out, int capacity)
{
    int pos = 0;
    char ch = 0;
    int got_any = 0;
    while (1) {
        int n = sceIoRead(fd, &ch, 1);
        if (n < 0)
            return n;
        if (n == 0)
            break;
        got_any = 1;
        if (ch == '\n')
            break;
        if (ch == '\r')
            continue;
        if (pos + 1 < capacity)
            out[pos++] = ch;
    }
    out[pos] = '\0';
    return got_any ? 1 : 0;
}

static int apply_manifest(const char *manifest_path)
{
    SceUID fd = sceIoOpen(manifest_path, SCE_O_RDONLY, 0);
    if (fd < 0) {
        sceClibPrintf("[tai-installer] open manifest %s: 0x%08X\n", manifest_path, (unsigned)fd);
        return fd;
    }

    char line[2048];
    int status = 0;
    int line_rc;
    while ((line_rc = read_manifest_line(fd, line, (int)sizeof(line))) > 0) {
        if (line[0] == '\0' || line[0] == '#')
            continue;

        char *tab1 = strchr(line, '\t');
        if (!tab1) {
            sceClibPrintf("[tai-installer] invalid line: %s\n", line);
            status = -1;
            break;
        }
        *tab1 = '\0';
        const char *op = line;
        char *arg1 = tab1 + 1;

        if (strcmp(op, "MKDIR") == 0) {
            int rc = sceIoMkdir(arg1, 0777);
            if (rc == SCE_ERR_EEXIST)
                rc = 0;
            sceClibPrintf("[tai-installer] mkdir %s: 0x%08X\n", arg1, (unsigned)rc);
            if (rc < 0) {
                status = rc;
                break;
            }
        } else if (strcmp(op, "COPY") == 0) {
            char *tab2 = strchr(arg1, '\t');
            if (!tab2) {
                sceClibPrintf("[tai-installer] copy missing dst: %s\n", arg1);
                status = -1;
                break;
            }
            *tab2 = '\0';
            const char *dst = tab2 + 1;
            int rc = copy_file_atomic(arg1, dst);
            sceClibPrintf("[tai-installer] copy %s -> %s: 0x%08X\n", arg1, dst, (unsigned)rc);
            if (rc < 0) {
                status = rc;
                break;
            }
        } else if (strcmp(op, "DELETE") == 0) {
            int rc = sceIoRemove(arg1);
            if (rc == SCE_ERR_ENOENT)
                rc = 0;
            sceClibPrintf("[tai-installer] delete %s: 0x%08X\n", arg1, (unsigned)rc);
            if (rc < 0) {
                status = rc;
                break;
            }
        } else {
            sceClibPrintf("[tai-installer] unknown op: %s\n", op);
            status = -1;
            break;
        }
    }

    sceIoClose(fd);
    if (line_rc < 0)
        return line_rc;
    return status;
}

int main(int argc, char *argv[])
{
    int result = -1;
    if (argc >= 4 && strcmp(argv[1], "read") == 0) {
        result = copy_file_raw(argv[2], argv[3]);
        sceClibPrintf("[tai-installer] read %s -> %s: 0x%08X\n", argv[2], argv[3], (unsigned)result);
    } else if (argc >= 3 && strcmp(argv[1], "apply") == 0) {
        result = apply_manifest(argv[2]);
    } else {
        sceClibPrintf("[tai-installer] usage: read SRC DST | apply MANIFEST\n");
        result = -1;
    }

    sceClibPrintf("[tai-installer] done: 0x%08X\n", (unsigned)result);
    sceKernelExitProcess(result < 0 ? 1 : 0);
    return result < 0 ? 1 : 0;
}
