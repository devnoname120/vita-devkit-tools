#ifndef MOCK_TAIHEN_H
#define MOCK_TAIHEN_H
#include <psp2kern/types.h>
typedef uintptr_t tai_hook_ref_t;
typedef struct {
	SceSize size;
	SceUID modid;
	uint32_t module_nid;
	char name[27];
} tai_module_info_t;

int taiGetModuleInfoForKernel(SceUID pid, const char *module, tai_module_info_t *info);
SceUID taiHookFunctionOffsetForKernel(SceUID pid, tai_hook_ref_t *p_hook, SceUID modid,
				      int segidx, uint32_t offset, int thumb, const void *hook_func);
SceUID taiHookFunctionImportForKernel(SceUID pid, tai_hook_ref_t *p_hook, const char *module,
				      uint32_t library_nid, uint32_t func_nid, const void *hook_func);
int taiHookReleaseForKernel(SceUID hook_uid, tai_hook_ref_t hook);

/* Mock TAI_CONTINUE calls a registered mock original function stored in ref */
#ifdef __clang__
#define TAI_CONTINUE(type, hook, ...) ({ \
	_Pragma("clang diagnostic push") \
	_Pragma("clang diagnostic ignored \"-Wdeprecated-non-prototype\"") \
	type _r = (((type (*)())(hook))(__VA_ARGS__)); \
	_Pragma("clang diagnostic pop") \
	_r; \
})
#else
#define TAI_CONTINUE(type, hook, ...) \
	(((type (*)())(hook))(__VA_ARGS__))
#endif
#endif
