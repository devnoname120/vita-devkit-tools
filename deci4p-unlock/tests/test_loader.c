/*
 * Offline host loader & lifecycle test for deci4p-unlock v2.0.
 *
 * Compiles src/main.c directly against mock VitaSDK/taiHEN kernel stubs:
 *   cc -I tests/mock_include -I src -Wall -Wextra -Werror \
 *      -fsanitize=address,undefined tests/test_loader.c -o /tmp/deci4p_unlock_test_loader \
 *      && /tmp/deci4p_unlock_test_loader
 */

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/main.c"

static int g_fail;
#define CHECK(cond) do { \
	if (!(cond)) { printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); g_fail++; } \
} while (0)

/* ============================ mock kernel state ============================ */

struct mock_mod {
	const char *name;
	SceUID      modid;
	uint32_t    nid;
	int         present;
	uint8_t    *seg0;
	SceSize     seg0_sz;
	uint8_t    *seg1;
	SceSize     seg1_sz;
};

static uint8_t m_rdrfp_seg0[0x8000];
static RdrfpRoot m_rdrfp_seg1[4];
static uint8_t m_dtp_seg0[0x24000];
static uint8_t m_dtp_seg1[0x100];

static struct mock_mod m_mods[MOD_COUNT] = {
	{ RDRFP_MODULE_NAME,   0x100, 0xE09101DFu, 0, m_rdrfp_seg0, sizeof(m_rdrfp_seg0), (uint8_t *)m_rdrfp_seg1, sizeof(m_rdrfp_seg1) },
	{ LOADP_MODULE_NAME,   0x101, 0x19E5CFFAu, 0, NULL, 0, NULL, 0 },
	{ DBGP_MODULE_NAME,    0x102, 0x09530FBBu, 0, NULL, 0, NULL, 0 },
	{ DTRACEP_MODULE_NAME, 0x103, 0x126EC38Au, 0, m_dtp_seg0, sizeof(m_dtp_seg0), m_dtp_seg1, sizeof(m_dtp_seg1) },
	{ SDBGP_MODULE_NAME,   0x104, 0x161F8F42u, 0, NULL, 0, NULL, 0 },
	{ SDRFP_MODULE_NAME,   0x105, 0x058CDB43u, 0, NULL, 0, NULL, 0 },
	{ SCTTYP_MODULE_NAME,  0x106, 0x0AD24C79u, 0, NULL, 0, NULL, 0 },
	{ SDECI2P_MODULE_NAME, 0x107, 0x1682790Du, 0, NULL, 0, NULL, 0 },
};

static int m_next_hook_id = 1;
static int m_active_hooks = 0;
static int m_fail_release_once = 0;
static char m_receipt_buf[1024];
static size_t m_receipt_len = 0;
static int m_last_open_mode = 0;
static int m_last_chstat_mode = 0;
static SceMode m_mock_cur_stat_mode = 0x0006; /* system-only rw */
static int m_ur0_app_exists = 0;

/* Mock original functions for TAI_CONTINUE */
static int orig_strncmp(const char *a, const char *b, size_t n) { return strncmp(a, b, n); }
static int orig_io_getstat(const char *f, SceIoStat *st)
{
	(void)f;
	st->st_mode = 0x0006u; /* system-only rw */
	return 0;
}
static SceUID orig_io_open(const char *f, int fl, SceMode mode)
{
	(void)f; (void)fl;
	m_last_open_mode = (int)mode;
	return 42;
}
static int orig_io_chstat(const char *f, SceIoStat *st, int bits)
{
	(void)f; (void)bits;
	m_last_chstat_mode = (int)st->st_mode;
	return 0;
}
static int orig_appmgr_mount(int type, const char *path, void *pass, RdrfpMountPoint *mp)
{
	(void)type; (void)path; (void)pass; (void)mp;
	return -1; /* force fallback to ur0:app/ */
}
static int orig_appmgr_umount(RdrfpMountPoint *mp)
{
	(void)mp;
	return -99; /* should not be called for @ur0:/ur0: */
}

/* Mock VitaSDK / taiHEN functions */
int ksceKernelPrintf(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	va_end(ap);
	(void)fmt;
	return 0;
}

int taiGetModuleInfoForKernel(SceUID pid, const char *module, tai_module_info_t *info)
{
	(void)pid;
	for (int i = 0; i < MOD_COUNT; i++) {
		if (m_mods[i].present && strcmp(m_mods[i].name, module) == 0) {
			info->modid = m_mods[i].modid;
			info->module_nid = m_mods[i].nid;
			return 0;
		}
	}
	return -1;
}

int ksceKernelGetModuleInfo(SceUID pid, SceUID modid, SceKernelModuleInfo *info)
{
	(void)pid;
	for (int i = 0; i < MOD_COUNT; i++) {
		if (m_mods[i].modid == modid) {
			memset(info->segments, 0, sizeof(info->segments));
			info->segments[0].vaddr = m_mods[i].seg0;
			info->segments[0].memsz = m_mods[i].seg0_sz;
			info->segments[1].vaddr = m_mods[i].seg1;
			info->segments[1].memsz = m_mods[i].seg1_sz;
			return 0;
		}
	}
	return -1;
}

int module_get_export_func(SceUID pid, const char *modname, uint32_t libnid, uint32_t funcnid, uintptr_t *func)
{
	(void)pid;
	if (modname && strcmp(modname, "SceKernelModulemgr") == 0 &&
	    ((libnid == 0x92C9FFC2u && funcnid == 0xDAA90093u) ||
	     (libnid == 0xC445FA63u && funcnid == 0xD269F915u))) {
		*func = (uintptr_t)ksceKernelGetModuleInfo;
		return 0;
	}
	return -1;
}

int module_get_offset(SceUID pid, SceUID modid, int segidx, size_t offset, uintptr_t *address)
{
	(void)pid;
	for (int i = 0; i < MOD_COUNT; i++) {
		if (m_mods[i].modid == modid) {
			if (segidx == 0 && m_mods[i].seg0 && offset < m_mods[i].seg0_sz) {
				*address = (uintptr_t)(m_mods[i].seg0 + offset);
				return 0;
			}
			if (segidx == 1 && m_mods[i].seg1 && offset < m_mods[i].seg1_sz) {
				*address = (uintptr_t)(m_mods[i].seg1 + offset);
				return 0;
			}
		}
	}
	return -1;
}

SceUID taiHookFunctionOffsetForKernel(SceUID pid, tai_hook_ref_t *p_hook, SceUID modid,
				      int segidx, uint32_t offset, int thumb, const void *hook_func)
{
	(void)pid; (void)modid; (void)segidx; (void)offset; (void)thumb; (void)hook_func;
	*p_hook = 0;
	m_active_hooks++;
	return m_next_hook_id++;
}

SceUID taiHookFunctionImportForKernel(SceUID pid, tai_hook_ref_t *p_hook, const char *module,
				      uint32_t library_nid, uint32_t func_nid, const void *hook_func)
{
	(void)pid; (void)module; (void)library_nid; (void)hook_func;
	*p_hook = 0;
	if (func_nid == NID_SYSCLIB_STRNCMP)      *p_hook = (tai_hook_ref_t)orig_strncmp;
	else if (func_nid == NID_IO_GETSTAT)      *p_hook = (tai_hook_ref_t)orig_io_getstat;
	else if (func_nid == NID_IO_OPEN)         *p_hook = (tai_hook_ref_t)orig_io_open;
	else if (func_nid == NID_IO_CHSTAT)       *p_hook = (tai_hook_ref_t)orig_io_chstat;
	else if (func_nid == NID_APPMGR_RDRFP_MOUNT)  *p_hook = (tai_hook_ref_t)orig_appmgr_mount;
	else if (func_nid == NID_APPMGR_RDRFP_UMOUNT) *p_hook = (tai_hook_ref_t)orig_appmgr_umount;
	m_active_hooks++;
	return m_next_hook_id++;
}

int taiHookReleaseForKernel(SceUID hook_uid, tai_hook_ref_t hook)
{
	(void)hook_uid; (void)hook;
	if (m_fail_release_once) {
		m_fail_release_once = 0;
		return -1;
	}
	m_active_hooks--;
	return 0;
}

SceUID ksceKernelCreateThread(const char *name, SceKernelThreadEntry entry,
			      int initPriority, int stackSize,
			      SceUInt32 attr, int cpuAffinityMask, const void *option)
{
	(void)name; (void)entry; (void)initPriority; (void)stackSize;
	(void)attr; (void)cpuAffinityMask; (void)option;
	return 100;
}
int ksceKernelStartThread(SceUID thid, SceSize arglen, void *argp) { (void)thid; (void)arglen; (void)argp; return 0; }
int ksceKernelWaitThreadEnd(SceUID thid, int *stat, SceUInt32 *timeout) { (void)thid; (void)stat; (void)timeout; return 0; }
int ksceKernelDeleteThread(SceUID thid) { (void)thid; return 0; }
int ksceKernelDelayThread(SceUInt32 delay) { (void)delay; return 0; }

SceUID ksceIoOpen(const char *file, int flags, SceMode mode)
{
	(void)flags; (void)mode;
	if (strcmp(file, STATUS_RECEIPT_PATH) == 0) {
		m_receipt_len = 0;
		m_receipt_buf[0] = '\0';
		return 77;
	}
	return -1;
}
int ksceIoWrite(SceUID fd, const void *data, SceSize size)
{
	if (fd == 77) {
		size_t n = size < sizeof(m_receipt_buf) - 1 ? size : sizeof(m_receipt_buf) - 1;
		memcpy(m_receipt_buf, data, n);
		m_receipt_buf[n] = '\0';
		m_receipt_len = n;
		return (int)n;
	}
	return -1;
}
int ksceIoClose(SceUID fd) { (void)fd; return 0; }
int ksceIoGetstat(const char *file, SceIoStat *stat)
{
	if (m_ur0_app_exists && strncmp(file, "ur0:app/", 8) == 0) {
		stat->st_mode = 0x1186;
		return 0;
	}
	stat->st_mode = m_mock_cur_stat_mode;
	return 0;
}
int ksceIoGetstatByFd(SceUID fd, SceIoStat *stat) { (void)fd; stat->st_mode = m_mock_cur_stat_mode; return 0; }
SceUID ksceIoDopen(const char *dirname) { (void)dirname; return -1; }
int ksceIoDread(SceUID fd, SceIoDirent *dir) { (void)fd; (void)dir; return 0; }
int ksceIoDclose(SceUID fd) { (void)fd; return 0; }
int ksceIoDevctl(const char *dev, unsigned int cmd, void *indata, int inlen,
		 void *outdata, int outlen)
{
	(void)dev; (void)cmd; (void)indata; (void)inlen; (void)outdata; (void)outlen;
	return -1;
}

/* Populate synthetic RDRFP seg0 bytes matching a layout profile */
static void stamp_rdrfp_layout(const struct rdrfp_layout *L)
{
	memset(m_rdrfp_seg0, 0, sizeof(m_rdrfp_seg0));
	memcpy(m_rdrfp_seg0 + L->validate,     SIG_VALIDATE,     sizeof(SIG_VALIDATE));
	memcpy(m_rdrfp_seg0 + L->root_dir,     SIG_ROOT_DIR,     sizeof(SIG_ROOT_DIR));
	memcpy(m_rdrfp_seg0 + L->scesys_dir,   SIG_SCESYSDIR,    sizeof(SIG_SCESYSDIR));
	memcpy(m_rdrfp_seg0 + L->devlist,      SIG_DEVLIST,      sizeof(SIG_DEVLIST));
	memcpy(m_rdrfp_seg0 + L->set_type,     SIG_SET_TYPE,     sizeof(SIG_SET_TYPE));
	memcpy(m_rdrfp_seg0 + L->set_size,     SIG_SET_SIZE,     sizeof(SIG_SET_SIZE));
	memcpy(m_rdrfp_seg0 + L->send,         SIG_SEND,         sizeof(SIG_SEND));
	memcpy(m_rdrfp_seg0 + L->prep,         SIG_PREP,         sizeof(SIG_PREP));
	memcpy(m_rdrfp_seg0 + L->resbuf,       L->sig_resbuf,    sizeof(L->sig_resbuf));
	memcpy(m_rdrfp_seg0 + L->bufaddr,      L->sig_bufaddr,   sizeof(L->sig_bufaddr));
	memcpy(m_rdrfp_seg0 + L->alloc,        SIG_ALLOC,        sizeof(SIG_ALLOC));
	memcpy(m_rdrfp_seg0 + L->find_vde,     SIG_FIND_VDE,     sizeof(SIG_FIND_VDE));
	memcpy(m_rdrfp_seg0 + L->add_vde,      SIG_ADD_VDE,      sizeof(SIG_ADD_VDE));
	memcpy(m_rdrfp_seg0 + L->upd_vde_app,  SIG_UPD_VDE_APP,  sizeof(SIG_UPD_VDE_APP));
	memcpy(m_rdrfp_seg0 + L->vde_set_mp,   SIG_VDE_SET_MP,   sizeof(SIG_VDE_SET_MP));
	memcpy(m_rdrfp_seg0 + L->vde_clear_mp, SIG_VDE_CLEAR_MP, sizeof(SIG_VDE_CLEAR_MP));
	memcpy(m_rdrfp_seg0 + L->vde_is_mnt,   SIG_VDE_IS_MNT,   sizeof(SIG_VDE_IS_MNT));
	memcpy(m_rdrfp_seg0 + L->upd_tree_app, SIG_UPD_TREE_APP, sizeof(SIG_UPD_TREE_APP));
	memcpy(m_rdrfp_seg0 + L->mnt_app,      SIG_MNT_APP,      sizeof(SIG_MNT_APP));
	memcpy(m_rdrfp_seg0 + L->umnt_app,     SIG_UMNT_APP,     sizeof(SIG_UMNT_APP));
}

static void test_all_8_modules_and_receipt(void)
{
	stamp_rdrfp_layout(&RDRFP_LAYOUTS[0]);
	for (int i = 0; i < MOD_COUNT; i++)
		m_mods[i].present = 1;
	m_active_hooks = 0;

	CHECK(module_start(0, NULL) == SCE_KERNEL_START_SUCCESS);
	for (int i = 0; i < MOD_COUNT; i++)
		CHECK(g_status[i].state == RL_STATE_ACTIVE);
	/* 18 RDRFP + 5 LOADP + 2 DBGP + 1 DTRACEP + 4 SYS_QAF = 30 hooks */
	CHECK(m_active_hooks == 30);
	CHECK(g_notify_ready == 1);
	CHECK(g_vdtree_ready == 1);
	CHECK(strstr(m_receipt_buf, "deci4p_unlock 2.0\n") != NULL);
	CHECK(strstr(m_receipt_buf, "SceDeci4pRDrfp state=active") != NULL);
	CHECK(strstr(m_receipt_buf, "SceDeci4pLoadp state=active") != NULL);
	CHECK(strstr(m_receipt_buf, "SceDeci4pSDeci2p state=active") != NULL);

	/* Exercise LOADP strncmp hook */
	CHECK(hook_loadp_strncmp("NPXS19999", "NPXS19999", 10) == 1);
	CHECK(hook_loadp_strncmp("PCSA00001", "PCSA00001", 10) == 0);

	/* Exercise RDRFP IO mode hooks */
	SceIoStat st;
	memset(&st, 0, sizeof(st));
	CHECK(hook_io_getstat("ur0:test", &st) == 0);
	CHECK(st.st_mode == 0x0186u);

	m_last_open_mode = 0;
	CHECK(hook_io_open("ur0:new", SCE_O_WRONLY | SCE_O_CREAT, 0x0180) == 42);
	CHECK(m_last_open_mode == 0x0186);

	m_mock_cur_stat_mode = 0x0006;
	st.st_mode = 0x0100;
	CHECK(hook_io_chstat("ur0:sysfile", &st, SCE_CST_MODE) == 0);
	CHECK(m_last_chstat_mode == 0x0004);

	/* Exercise AppMgr ur0:app fallback mount & umount */
	m_ur0_app_exists = 1;
	RdrfpMountPoint mp;
	memset(&mp, 0, sizeof(mp));
	CHECK(hook_appmgr_rdrfp_mount(RDRFP_MOUNT_APP, "ux0:app/NPXS10000", NULL, &mp) == 0);
	CHECK(strcmp(mp.path, "@ur0:") == 0);
	CHECK(hook_appmgr_rdrfp_umount(&mp) == 0);
	m_ur0_app_exists = 0;

	/* Verify DTRACEP cache reset on release */
	volatile int fake_cache = 2;
	g_dtracep_qaf_cache = &fake_cache;

	/* Test module_stop failure preservation & retry */
	m_fail_release_once = 1;
	CHECK(module_stop(0, NULL) == SCE_KERNEL_STOP_FAIL);
	CHECK(m_active_hooks == 1);
	CHECK(fake_cache == 0); /* cache reset ran during release_dtracep */
	/* Retry releases the preserved hook cleanly */
	CHECK(module_stop(0, NULL) == SCE_KERNEL_STOP_SUCCESS);
	CHECK(m_active_hooks == 0);
}

static void test_layouts_1_and_2_and_unknown_nid(void)
{
	for (int i = 0; i < MOD_COUNT; i++)
		m_mods[i].present = 0;
	m_mods[MOD_RDRFP].present = 1;

	/* Layout 1 (3.500.011) */
	m_mods[MOD_RDRFP].nid = 0x535A1D0Eu;
	stamp_rdrfp_layout(&RDRFP_LAYOUTS[1]);
	CHECK(module_start(0, NULL) == SCE_KERNEL_START_SUCCESS);
	CHECK(g_status[MOD_RDRFP].state == RL_STATE_ACTIVE);
	CHECK(g_status[MOD_RDRFP].detail == 2);
	CHECK(module_stop(0, NULL) == SCE_KERNEL_STOP_SUCCESS);
	CHECK(m_active_hooks == 0);

	/* Layout 2 (4.00 INAI os0_inactive) */
	m_mods[MOD_RDRFP].nid = 0x5C1AB2D0u;
	stamp_rdrfp_layout(&RDRFP_LAYOUTS[2]);
	CHECK(module_start(0, NULL) == SCE_KERNEL_START_SUCCESS);
	CHECK(g_status[MOD_RDRFP].state == RL_STATE_ACTIVE);
	CHECK(g_status[MOD_RDRFP].detail == 3);
	CHECK(module_stop(0, NULL) == SCE_KERNEL_STOP_SUCCESS);
	CHECK(m_active_hooks == 0);

	/* Unknown NID must never be hooked */
	m_mods[MOD_RDRFP].nid = 0xDEADBEEFu;
	CHECK(module_start(0, NULL) == SCE_KERNEL_START_SUCCESS);
	CHECK(g_status[MOD_RDRFP].state == RL_STATE_UNKNOWN_NID);
	CHECK(m_active_hooks == 0);
	CHECK(module_stop(0, NULL) == SCE_KERNEL_STOP_SUCCESS);
}

int main(void)
{
	test_all_8_modules_and_receipt();
	test_layouts_1_and_2_and_unknown_nid();
	if (g_fail) {
		printf("\n%d CHECK(s) FAILED\n", g_fail);
		return 1;
	}
	printf("all offline loader fixtures passed\n");
	return 0;
}
