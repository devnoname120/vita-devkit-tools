#ifndef MOCK_FCNTL_H
#define MOCK_FCNTL_H
#include <psp2kern/types.h>
#define SCE_O_WRONLY 0x0002
#define SCE_O_CREAT  0x0200
#define SCE_O_TRUNC  0x0400
SceUID ksceIoOpen(const char *file, int flags, SceMode mode);
int ksceIoWrite(SceUID fd, const void *data, SceSize size);
int ksceIoClose(SceUID fd);
#endif
