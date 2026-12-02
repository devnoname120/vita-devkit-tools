#ifndef MOCK_DEVCTL_H
#define MOCK_DEVCTL_H
#include <psp2kern/types.h>
int ksceIoDevctl(const char *dev, unsigned int cmd, void *indata, int inlen,
		 void *outdata, int outlen);
#endif
