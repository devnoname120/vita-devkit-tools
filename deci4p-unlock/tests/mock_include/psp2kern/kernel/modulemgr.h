#ifndef MOCK_MODULEMGR_H
#define MOCK_MODULEMGR_H
#include <psp2kern/types.h>
typedef struct {
	SceSize size;
	SceUInt32 perms;
	void *vaddr;
	SceSize memsz;
	SceSize filesz;
	SceUInt32 res;
} SceKernelSegmentInfo;
typedef struct {
	SceSize size;
	SceUID modid;
	SceKernelSegmentInfo segments[4];
} SceKernelModuleInfo;
int ksceKernelGetModuleInfo(SceUID pid, SceUID modid, SceKernelModuleInfo *info);
#endif
