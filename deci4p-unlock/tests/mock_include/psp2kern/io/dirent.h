#ifndef MOCK_DIRENT_H
#define MOCK_DIRENT_H
#include <psp2kern/types.h>
#include <psp2kern/io/stat.h>
typedef struct {
	SceIoStat d_stat;
	char d_name[256];
	void *d_private;
	int dummy;
} SceIoDirent;
SceUID ksceIoDopen(const char *dirname);
int ksceIoDread(SceUID fd, SceIoDirent *dir);
int ksceIoDclose(SceUID fd);
#endif
