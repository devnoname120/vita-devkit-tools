#ifndef MOCK_PSP2KERN_TYPES_H
#define MOCK_PSP2KERN_TYPES_H
#include <stdint.h>
#include <stddef.h>
typedef int32_t  SceUID;
typedef uint32_t SceSize;
typedef uint32_t SceUInt32;
typedef int32_t  SceInt32;
typedef int64_t  SceOff;
typedef uint32_t SceMode;
#define KERNEL_PID 0x10005
#define SCE_KERNEL_START_SUCCESS 0
#define SCE_KERNEL_START_FAILED  2
#define SCE_KERNEL_STOP_SUCCESS  0
#define SCE_KERNEL_STOP_FAIL     1
#endif
