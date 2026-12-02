#ifndef MOCK_STAT_H
#define MOCK_STAT_H
#include <psp2kern/types.h>
#define SCE_CST_MODE 0x0001
typedef struct {
	SceMode st_mode;
	SceUInt32 st_attr;
	SceOff st_size;
} SceIoStat;
int ksceIoGetstat(const char *file, SceIoStat *stat);
int ksceIoGetstatByFd(SceUID fd, SceIoStat *stat);
#endif
