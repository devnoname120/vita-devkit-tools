#ifndef MOCK_THREADMGR_H
#define MOCK_THREADMGR_H
#include <psp2kern/types.h>
typedef int (*SceKernelThreadEntry)(SceSize args, void *argp);
SceUID ksceKernelCreateThread(const char *name, SceKernelThreadEntry entry,
			      int initPriority, int stackSize,
			      SceUInt32 attr, int cpuAffinityMask, const void *option);
int ksceKernelStartThread(SceUID thid, SceSize arglen, void *argp);
int ksceKernelWaitThreadEnd(SceUID thid, int *stat, SceUInt32 *timeout);
int ksceKernelDeleteThread(SceUID thid);
int ksceKernelDelayThread(SceUInt32 delay);
#endif
