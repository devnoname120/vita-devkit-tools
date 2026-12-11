/*
 * deci4p-unlock v2.0 (formerly rdrfp-unlock): remove the host-facing policy
 * restrictions of the PS Vita DECI4p kernel services (RDRFP, LOADP, DBGP,
 * DTRACEP, and the system DECI4p modules SDBGP, SDRFP, SCTTYP, SDECI2P) using
 * the plugin's existing kernel privilege, while preserving native filesystem,
 * directory, and rename semantics.
 *
 * Every module NID, import (library, function) NID pair, and segment-0/1
 * offset is verified against decrypted 3.500-4.00 firmware images by
 * tools/check_firmware_compat.py.  Unrecognised builds are never patched.
 */

#include <stdint.h>
#include <stddef.h>

#include <psp2kern/types.h>
#include <psp2kern/kernel/modulemgr.h>
#include <psp2kern/kernel/threadmgr.h>
#include <psp2kern/kernel/debug.h>
#include <psp2kern/io/fcntl.h>
#include <psp2kern/io/stat.h>
#include <psp2kern/io/dirent.h>
#include <psp2kern/io/devctl.h>
#include <taihen.h>

#include "deci4p_unlock_logic.h"

#define PLUGIN_VERSION      "2.0"
#define STATUS_RECEIPT_PATH "ur0:tai/deci4p_unlock.status"

/* ---- target module names (exact sce_module_info names) ---- */
#define RDRFP_MODULE_NAME   "SceDeci4pRDrfp"
#define LOADP_MODULE_NAME   "SceDeci4pLoadp"
#define DBGP_MODULE_NAME    "SceDeci4pDbgp"
#define DTRACEP_MODULE_NAME "SceDeci4pDtracep"
#define SDBGP_MODULE_NAME   "SceDeci4pSDbgp"
#define SDRFP_MODULE_NAME   "SceDeci4pSDrfp"
#define SCTTYP_MODULE_NAME  "SceDeci4pSCTtyp"
#define SDECI2P_MODULE_NAME "SceDeci4pSDeci2p"

/* ---- import library & function NIDs ---- */
#define LIB_SCE_THREADMGR_FOR_DRIVER 0xE2C40624u
#define NID_SET_THREAD_ACCESS_LEVEL  0x02EEDF17u /* sceKernelSetThreadAccessLevel */
#define NID_SET_PROCESS_ID_TO_TLS    0x0486F239u /* ksceKernelSetProcessIdToTLS   */

#define LIB_SCE_IOFILEMGR_FOR_DRIVER 0x40FD29C7u
#define NID_IO_GETSTAT               0x75C96D25u /* ksceIoGetstat                 */
#define NID_IO_GETSTAT_BY_FD         0x462F059Bu /* ksceIoGetstatByFd             */
#define NID_IO_DREAD                 0x20CF5FC7u /* ksceIoDread                   */
#define NID_IO_OPEN                  0x75192972u /* ksceIoOpen                    */
#define NID_IO_MKDIR                 0x7F710B25u /* ksceIoMkdir                   */
#define NID_IO_CHSTAT                0x7D42B8DCu /* ksceIoChstat                  */
#define NID_IO_CHSTAT_BY_FD          0xDF57A75Fu /* ksceIoChstatByFd              */

#define LIB_SCE_APPMGR_FOR_DRIVER    0xDCE180F8u
#define NID_APPMGR_RDRFP_MOUNT       0x1574E1A4u /* sceAppMgrRdrfpMount           */
#define NID_APPMGR_RDRFP_UMOUNT      0xE8DB7942u /* sceAppMgrRdrfpUmount          */

#define LIB_SCE_SBL_ACMGR_FOR_DRIVER 0x9AD8E213u
#define NID_ACMGR_IS_DEBUGGABLE      0x4CBD6156u /* SceSblACMgrForDriver_4CBD6156 */
#define NID_ACMGR_IS_TEST_CTRL       0xAD717E7Au /* SceSblACMgrForDriver_AD717E7A */

#define LIB_SCE_QAFMGR_FOR_DRIVER    0x4E29D3B6u
#define NID_QAF_IS_INTERNAL          0x382C71E8u /* SceQafMgrForDriver_382C71E8   */
#define NID_QAF_IS_DEV_MODE          0x082A4FC2u /* SceQafMgrForDriver_082A4FC2   */

#define LIB_SCE_SYSCLIB_FOR_DRIVER   0x7EE45391u
#define NID_SYSCLIB_STRNCMP          0x12CEE649u /* strncmp                       */

/* ---- protocol & AppMgr constants ---- */
#define RDRFP_CMD_GET_DEVICE_LIST    0x22u
#define RDRFP_APP_DATA_ALL_SAVEDATA  2
#define RDRFP_MOUNT_APP              0x384
#define RDRFP_BUF_RECV               0

/* ---- watcher cadence ---- */
#define WATCH_FAST_INTERVAL_US       (500 * 1000)   /* 0.5 s during boot     */
#define WATCH_SLOW_INTERVAL_US       (2000 * 1000)  /* 2.0 s steady-state    */
#define WATCH_FAST_TICKS             240            /* ~120 s fast window    */

#ifndef SCE_KERNEL_STOP_FAIL
#define SCE_KERNEL_STOP_FAIL         1
#endif

extern int module_get_offset(SceUID pid, SceUID modid, int segidx, size_t offset,
			     uintptr_t *address);
extern int module_get_export_func(SceUID pid, const char *modname,
				  uint32_t libnid, uint32_t funcnid,
				  uintptr_t *func);

typedef int (*get_mod_info_fn)(SceUID, SceUID, SceKernelModuleInfo *);
static get_mod_info_fn g_get_mod_info;

static int query_kernel_module_info(SceUID pid, SceUID modid, SceKernelModuleInfo *info)
{
	if (!g_get_mod_info) {
		uintptr_t fn = 0;
		/* 3.63+ (3.65/3.68/4.00) SceModulemgrForKernel NIDs, then 3.50-3.60 fallback. */
		if (module_get_export_func(KERNEL_PID, "SceKernelModulemgr",
					   0x92C9FFC2u, 0xDAA90093u, &fn) == 0 && fn) {
			g_get_mod_info = (get_mod_info_fn)fn;
		} else if (module_get_export_func(KERNEL_PID, "SceKernelModulemgr",
						  0xC445FA63u, 0xD269F915u, &fn) == 0 && fn) {
			g_get_mod_info = (get_mod_info_fn)fn;
		} else {
			return -1;
		}
	}
	return g_get_mod_info(pid, modid, info);
}

#define ARRAY_LEN(a) ((int)(sizeof(a) / sizeof((a)[0])))

/* devctl 0x3001 reply (rdrfp_fs.c RdrfpDevctlInfo) */
typedef struct {
	SceOff    total;
	SceOff    free;
	SceSize   clusterSize;
	SceUInt32 reserved;
} DevctlInfo;

/* SceAppMgrRdrfpMountPoint (16 bytes) */
typedef struct {
	char path[0x10];
} RdrfpMountPoint;

/* RdrfpRoot entry at seg1+0x0000 (12 bytes each: [0]=Memory Card, [1]=Vita Card) */
typedef struct {
	const char *name;
	void       *root;
	void       *titles;
} RdrfpRoot;

/* RdrfpVDEntry field offsets (verified across all 3 RDRFP layouts) */
#define VDE_OFF_MOUNTPOINT 0x20u /* char *mountPoint */
#define VDE_OFF_VISITED    0x24u /* int   visited    */

/* ---- RDRFP layout profiles ---- */
struct rdrfp_layout {
	int      id;
	uint32_t validate;
	uint32_t devlist;
	uint32_t root_dir;
	uint32_t scesys_dir;
	uint32_t set_size;
	uint32_t set_type;
	uint32_t send;
	uint32_t is_enabled;
	uint32_t prep;
	uint32_t resbuf;
	uint32_t bufaddr;
	uint32_t alloc;
	uint32_t find_vde;
	uint32_t add_vde;
	uint32_t upd_vde_app;
	uint32_t vde_set_mp;
	uint32_t vde_clear_mp;
	uint32_t vde_is_mnt;
	uint32_t upd_tree_app;
	uint32_t mnt_app;
	uint32_t umnt_app;
	uint8_t  sig_resbuf[4];
	uint8_t  sig_bufaddr[4];
};

static const struct rdrfp_layout RDRFP_LAYOUTS[3] = {
	/* Layout 0: DevKit/internal 3.510-4.00 active */
	{
		.id           = 1,
		.validate     = 0x1024, .devlist      = 0x1958,
		.root_dir     = 0x5524, .scesys_dir   = 0x5534,
		.set_size     = 0x0144, .set_type     = 0x014C, .send         = 0x0154,
		.is_enabled   = 0x00B0, .prep         = 0x00D8,
		.resbuf       = 0x0AEC, .bufaddr      = 0x0BD0,
		.alloc        = 0x02F4, .find_vde     = 0x36C4, .add_vde      = 0x366C,
		.upd_vde_app  = 0x37B4, .vde_set_mp   = 0x3968, .vde_clear_mp = 0x3998,
		.vde_is_mnt   = 0x39A8, .upd_tree_app = 0x39B4,
		.mnt_app      = 0x5160, .umnt_app     = 0x5368,
		.sig_resbuf   = { 0x2d, 0xe9, 0xf0, 0x4f },
		.sig_bufaddr  = { 0x00, 0xeb, 0x80, 0x00 },
	},
	/* Layout 1: DevKit 3.500.011 (0x535A1D0E) */
	{
		.id           = 2,
		.validate     = 0x1024, .devlist      = 0x1950,
		.root_dir     = 0x551C, .scesys_dir   = 0x552C,
		.set_size     = 0x0144, .set_type     = 0x014C, .send         = 0x0154,
		.is_enabled   = 0x00B0, .prep         = 0x00D8,
		.resbuf       = 0x0AEC, .bufaddr      = 0x0BD0,
		.alloc        = 0x02F4, .find_vde     = 0x36BC, .add_vde      = 0x3664,
		.upd_vde_app  = 0x37AC, .vde_set_mp   = 0x3960, .vde_clear_mp = 0x3990,
		.vde_is_mnt   = 0x39A0, .upd_tree_app = 0x39AC,
		.mnt_app      = 0x5158, .umnt_app     = 0x5360,
		.sig_resbuf   = { 0x2d, 0xe9, 0xf0, 0x4f },
		.sig_bufaddr  = { 0x00, 0xeb, 0x80, 0x00 },
	},
	/* Layout 2: 4.00 INAI os0_inactive (0x5C1AB2D0, FW_DEBUG) */
	{
		.id           = 3,
		.validate     = 0x1504, .devlist      = 0x1EE8,
		.root_dir     = 0x60A8, .scesys_dir   = 0x60B8,
		.set_size     = 0x017C, .set_type     = 0x0184, .send         = 0x018C,
		.is_enabled   = 0x00C8, .prep         = 0x00F0,
		.resbuf       = 0x0D70, .bufaddr      = 0x0EB8,
		.alloc        = 0x038C, .find_vde     = 0x4000, .add_vde      = 0x3FA8,
		.upd_vde_app  = 0x40F0, .vde_set_mp   = 0x4340, .vde_clear_mp = 0x4370,
		.vde_is_mnt   = 0x4380, .upd_tree_app = 0x4630,
		.mnt_app      = 0x5C38, .umnt_app     = 0x5EA4,
		.sig_resbuf   = { 0x83, 0x00, 0x2d, 0xe9 },
		.sig_bufaddr  = { 0x02, 0x28, 0x47, 0xf6 },
	},
};

/* ---- Verified build-identity allowlists (3.500-4.00) ---- */
static const uint32_t RDRFP_LAYOUT0_NIDS[] = {
	0x0016701Du, 0x0B3B9472u, 0x1746776Cu, 0x2379C195u,
	0x66116A4Du, 0x7C474BA6u, 0x8B9CCA04u, 0x95FF844Bu,
	0x9DEE0A66u, 0xADC0C2C4u, 0xBC0A4F09u, 0xC87E4CE2u,
	0xDC393034u, 0xE09101DFu, 0xF905D9ECu, 0xF993A3D9u,
};
static const uint32_t RDRFP_LAYOUT1_NIDS[] = {
	0x535A1D0Eu,
};
static const uint32_t RDRFP_LAYOUT2_NIDS[] = {
	0x5C1AB2D0u,
};

static const uint32_t LOADP_KNOWN_NIDS[] = {
	0x19E5CFFAu, 0x286FDD52u, 0x41ABC1A2u, 0x44FA9191u,
	0x569E4076u, 0x5EF819DAu, 0x805027A4u, 0x82C82CC3u,
	0x9D2DD140u, 0x9E9BB363u, 0xA0AD526Du, 0xAB4F642Du,
	0xADE8DB27u, 0xC326CF2Du, 0xDAF8B3DDu, 0xE631E942u,
	0xEB0D45B9u, 0xF74A95E5u,
};

static const uint32_t DBGP_KNOWN_NIDS[] = {
	0x09530FBBu, 0x144E172Du, 0x293A4292u, 0x32062B97u,
	0x4198559Bu, 0x6AAC2D51u, 0x78110ABFu, 0x8A6F132Au,
	0x8F5F904Bu, 0x9DEE1F0Bu, 0xB94500CAu, 0xBB970E96u,
	0xC242A649u, 0xCBCFA935u, 0xD246040Fu, 0xD9DE8F2Eu,
	0xDBDBD73Fu, 0xEAC889C4u,
};

static const uint32_t DTRACEP_KNOWN_NIDS[] = {
	0x126EC38Au, 0x423BB0CAu, 0x45110066u, 0x45E32D5Au,
	0x5561BDD0u, 0x927E4D21u, 0x941FDD7Au, 0x9629099Bu,
	0xA1C2EE35u, 0xB10EB286u, 0xB39A5251u, 0xC497B83Fu,
	0xCF661212u, 0xDC239DE0u, 0xE78D6E8Du, 0xEF057F27u,
	0xF8B26705u, 0xFB386C73u,
};

static const uint32_t SDBGP_KNOWN_NIDS[] = {
	0x161F8F42u, 0x1EABE45Fu, 0x2A3D02E8u, 0x6484E9EEu,
	0x86FE0ACEu, 0x91F3D4C9u, 0x9C1A1848u, 0xA10D1862u,
	0xA5D9EA10u, 0xC6AE33CAu, 0xC8DBAB43u, 0xCE9D4E8Cu,
	0xD19A8CBEu, 0xE4117948u, 0xE5B149B4u, 0xE65C6D79u,
	0xEB0EB9A6u, 0xED6B0BFFu, 0xEF249658u, 0xF6C20A0Fu,
};

static const uint32_t SDRFP_KNOWN_NIDS[] = {
	0x058CDB43u, 0x125851AAu, 0x250F0E5Au, 0x254A5FA9u,
	0x27C92244u, 0x29A0CF9Du, 0x3DF24C83u, 0x3FC673F2u,
	0x40BB0C14u, 0x666D1E57u, 0x8E60051Fu, 0x92EF577Eu,
	0x95FC5B32u, 0x9A6F4672u, 0xADDDF0E7u, 0xB53B1218u,
	0xBD23D88Eu, 0xF01460A5u,
};

static const uint32_t SCTTYP_KNOWN_NIDS[] = {
	0x0AD24C79u, 0x1B4CACE6u, 0x27DAB55Au, 0x2A781685u,
	0x2B18211Du, 0x453E2B90u, 0x4764FC50u, 0x5B1A5D28u,
	0x60B853A8u, 0x7219E22Au, 0x74EBBA4Bu, 0x806A7A22u,
	0x9221171Fu, 0x98295865u, 0xBA8510BBu, 0xEC2B4CC2u,
	0xF7C944CFu, 0xFED31E31u,
};

static const uint32_t SDECI2P_KNOWN_NIDS[] = {
	0x1682790Du, 0x2E019CC6u, 0x34299BABu, 0x4168ED4Au,
	0x56941731u, 0x5E0E975Au, 0x7A4E76F7u, 0x8AE42FCDu,
	0xA61E4FC8u, 0xA84F42FCu, 0xA8AC8C59u, 0xAE7936B6u,
	0xAF9A8ED4u, 0xD99C80FBu, 0xE5FAC0D3u, 0xECA73DC0u,
	0xF5F3DEE1u, 0xFF0DCACAu,
};

/* ---- common prologue signatures (relocation-free) ---- */
static const uint8_t SIG_VALIDATE[8]     = { 0x20, 0x29, 0x28, 0xbf, 0x20, 0x21, 0x58, 0xb5 };
static const uint8_t SIG_ROOT_DIR[8]     = { 0x80, 0x69, 0x00, 0xf0, 0x01, 0x00, 0x70, 0x47 };
static const uint8_t SIG_SCESYSDIR[8]    = { 0x80, 0x69, 0x00, 0xf0, 0x08, 0x00, 0x70, 0x47 };
static const uint8_t SIG_DEVLIST[4]      = { 0x2d, 0xe9, 0xd0, 0x4f };
static const uint8_t SIG_SET_TYPE[4]     = { 0x01, 0x61, 0x70, 0x47 };
static const uint8_t SIG_SEND[4]         = { 0x38, 0xb5, 0x05, 0x46 };
static const uint8_t SIG_SET_SIZE[2]     = { 0x08, 0xb5 };
static const uint8_t SIG_PREP[6]         = { 0xf8, 0xb5, 0x77, 0x46, 0x06, 0x46 };
static const uint8_t SIG_ALLOC[2]        = { 0x08, 0xb5 };
static const uint8_t SIG_FIND_VDE[6]     = { 0x08, 0xb5, 0x00, 0xf1, 0x10, 0x03 };
static const uint8_t SIG_ADD_VDE[6]      = { 0x70, 0xb5, 0x06, 0x46, 0x28, 0x20 };
static const uint8_t SIG_UPD_VDE_APP[2]  = { 0x70, 0xb5 };
static const uint8_t SIG_VDE_SET_MP[6]   = { 0x70, 0xb5, 0x0d, 0x46, 0x06, 0x46 };
static const uint8_t SIG_VDE_CLEAR_MP[6] = { 0x10, 0xb5, 0x04, 0x46, 0x00, 0x6a };
static const uint8_t SIG_VDE_IS_MNT[8]   = { 0x00, 0x6a, 0x00, 0x30, 0x18, 0xbf, 0x01, 0x20 };
static const uint8_t SIG_UPD_TREE_APP[4] = { 0x2d, 0xe9, 0xf0, 0x41 };
static const uint8_t SIG_MNT_APP[4]      = { 0x2d, 0xe9, 0xf0, 0x4f };
static const uint8_t SIG_UMNT_APP[2]     = { 0xf0, 0xb5 };
static const uint8_t MASK_FF[8]          = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

/* DTRACEP QAF cache helper signature:
 *   10 b5 [MOVW r4] [MOVT r4] 20 68 20 b1 01 38 18 bf 6f f0 00 00 10 bd
 */
#define DTRACEP_QAF_FN_OFF_STD   0x1E31Cu
#define DTRACEP_QAF_FN_OFF_DEBUG 0x21D84u
#define DTRACEP_NID_INAI_DEBUG   0xCF661212u
static const uint8_t SIG_DTRACEP_QAF_TAIL[12] = {
	0x20, 0x68, 0x20, 0xb1, 0x01, 0x38, 0x18, 0xbf, 0x6f, 0xf0, 0x00, 0x00
};

/* ============================ hook slots ============================ */

struct hook_slot {
	SceUID         id;
	tai_hook_ref_t ref;
};

static inline void slot_init(struct hook_slot *s)
{
	s->id = -1;
	s->ref = 0;
}

static int slot_install_offset(struct hook_slot *s, SceUID modid, size_t off,
			       const void *fn)
{
	tai_hook_ref_t ref = 0;
	SceUID h = taiHookFunctionOffsetForKernel(KERNEL_PID, &ref, modid, 0,
						  off, 1 /*thumb*/, fn);
	if (h < 0)
		return h;
	s->id = h;
	s->ref = ref;
	return 0;
}

static int slot_install_import(struct hook_slot *s, const char *module,
			       uint32_t lib, uint32_t nid, const void *fn)
{
	tai_hook_ref_t ref = 0;
	SceUID h = taiHookFunctionImportForKernel(KERNEL_PID, &ref, module,
						  lib, nid, fn);
	if (h < 0)
		return h;
	s->id = h;
	s->ref = ref;
	return 0;
}

/* Returns 0 on success (or already empty); preserves slot on failure so retry works. */
static int slot_release(struct hook_slot *s)
{
	int ret;
	if (s->id < 0)
		return 0;
	ret = taiHookReleaseForKernel(s->id, s->ref);
	if (ret < 0)
		return ret;
	s->id = -1;
	s->ref = 0;
	return 0;
}

static int slots_release_array(struct hook_slot *arr, int n)
{
	int fail = 0;
	for (int i = n - 1; i >= 0; i--) {
		if (slot_release(&arr[i]) < 0)
			fail++;
	}
	return fail;
}

/* ============================ global state ============================ */

/* RDRFP hook indices */
enum {
	RDRFP_OFF_VALIDATE = 0,
	RDRFP_OFF_ROOT_DIR,
	RDRFP_OFF_SCESYS_DIR,
	RDRFP_OFF_DEVLIST,
	RDRFP_OFF_UPD_TREE_APP,
	RDRFP_OFF_MNT_APP,
	RDRFP_OFF_UMNT_APP,
	RDRFP_OFF_COUNT
};

enum {
	RDRFP_IMP_SET_LEVEL = 0,
	RDRFP_IMP_SET_PID,
	RDRFP_IMP_GETSTAT,
	RDRFP_IMP_GETSTAT_FD,
	RDRFP_IMP_DREAD,
	RDRFP_IMP_OPEN,
	RDRFP_IMP_MKDIR,
	RDRFP_IMP_CHSTAT,
	RDRFP_IMP_CHSTAT_FD,
	RDRFP_IMP_APPMGR_MOUNT,
	RDRFP_IMP_APPMGR_UMOUNT,
	RDRFP_IMP_COUNT
};

enum {
	LOADP_IMP_DEBUGGABLE = 0,
	LOADP_IMP_TEST_CTRL,
	LOADP_IMP_QAF_INTERNAL,
	LOADP_IMP_QAF_DEV_MODE,
	LOADP_IMP_STRNCMP,
	LOADP_IMP_COUNT
};

enum {
	DBGP_IMP_DEBUGGABLE = 0,
	DBGP_IMP_TEST_CTRL,
	DBGP_IMP_COUNT
};

enum {
	MOD_RDRFP = 0,
	MOD_LOADP,
	MOD_DBGP,
	MOD_DTRACEP,
	MOD_SDBGP,
	MOD_SDRFP,
	MOD_SCTTYP,
	MOD_SDECI2P,
	MOD_COUNT
};

static struct hook_slot g_rdrfp_off[RDRFP_OFF_COUNT];
static struct hook_slot g_rdrfp_imp[RDRFP_IMP_COUNT];
static struct hook_slot g_loadp_imp[LOADP_IMP_COUNT];
static struct hook_slot g_dbgp_imp[DBGP_IMP_COUNT];
static struct hook_slot g_dtracep_imp;
static struct hook_slot g_sys_qaf_imp[4]; /* SDBGP, SDRFP, SCTTYP, SDECI2P */

/* Resolved RDRFP internal function pointers */
typedef int   (*set_u32_fn)(void *packet, SceUInt32 v);
typedef int   (*send_fn)(void *req);
typedef int   (*is_enabled_fn)(void);
typedef void *(*prep_req_fn)(SceUInt32 id, int buf_type, int buf_index, void *packet);
typedef int   (*resbuf_fn)(int buf_type, int wait);
typedef void *(*bufaddr_fn)(int buf_type, int buf_index);
typedef void *(*alloc_fn)(SceSize size);
typedef void *(*find_vde_fn)(void *parent, const char *name);
typedef void *(*add_vde_fn)(void *parent, const char *name);
typedef int   (*upd_vde_app_fn)(void *title);
typedef int   (*vde_set_mp_fn)(void *entry, const char *mp);
typedef void  (*vde_clear_mp_fn)(void *entry);
typedef int   (*vde_is_mnt_fn)(void *entry);

static set_u32_fn      f_set_packet_type;
static set_u32_fn      f_set_packet_size;
static send_fn         f_send_packet;
static is_enabled_fn   f_is_enabled;
static prep_req_fn     f_prepare_request;
static resbuf_fn       f_reserve_buffer;
static bufaddr_fn      f_buffer_addr;
static alloc_fn        f_alloc;
static find_vde_fn     f_find_vde;
static add_vde_fn      f_add_vde;
static upd_vde_app_fn  f_upd_vde_app;
static vde_set_mp_fn   f_vde_set_mp;
static vde_clear_mp_fn f_vde_clear_mp;
static vde_is_mnt_fn   f_vde_is_mnt;
static RdrfpRoot      *g_rdrfp_roots;
static int             g_notify_ready;
static int             g_vdtree_ready;

/* DTRACEP cached QAF static pointer (in seg1) */
static volatile int   *g_dtracep_qaf_cache;

/* Per-module status table */
static struct rdrfp_mod_status g_status[MOD_COUNT];
static int             g_status_dirty;

/* Watcher state */
static SceUID          g_watch_thread = -1;
static volatile int    g_stop;

/* Hot-plug state for removable volumes not natively watched by RDRFP */
static const struct { const char *path; const char *name; } g_hotplug_vols[] = {
	{ "gro0:", "gro0:" },
	{ "uma0:", "uma0:" },
	{ "xmc0:", "xmc0:" },
};
static int g_hotplug_state[ARRAY_LEN(g_hotplug_vols)]; /* -1 = uninit, 0 = absent, 1 = mounted */

/* ============================ helpers ============================ */

static int sig_ok(uintptr_t addr, const uint8_t *exp, const uint8_t *mask, SceSize len)
{
	const uint8_t *p = (const uint8_t *)addr;
	for (SceSize i = 0; i < len; i++)
		if ((p[i] & mask[i]) != (exp[i] & mask[i]))
			return 0;
	return 1;
}

static int nid_known(const uint32_t *list, int n, uint32_t nid)
{
	for (int i = 0; i < n; i++)
		if (list[i] == nid)
			return 1;
	return 0;
}

/* Resolve, bounds-check against seg0 size, and signature-check a module offset. */
static int resolve_sig(SceUID modid, SceSize seg0_size, size_t off,
		       const uint8_t *exp, const uint8_t *mask, SceSize len,
		       uintptr_t *out)
{
	uintptr_t a = 0;
	if (off > seg0_size || len > seg0_size - off)
		return -1;
	if (module_get_offset(KERNEL_PID, modid, 0, off, &a) < 0 || !a)
		return -1;
	if (!sig_ok(a, exp, mask, len))
		return -1;
	*out = a;
	return 0;
}

static void set_mod_status(int idx, uint32_t nid, int state,
			   uint32_t ok, uint32_t total, int detail)
{
	struct rdrfp_mod_status *s = &g_status[idx];
	if (s->module_nid == nid && s->state == state &&
	    s->hooks_ok == ok && s->hooks_total == total && s->detail == detail)
		return;
	s->module_nid  = nid;
	s->state       = state;
	s->hooks_ok    = ok;
	s->hooks_total = total;
	s->detail      = detail;
	g_status_dirty = 1;
	ksceKernelPrintf("[deci4p-unlock] %s: %s (nid=0x%08X hooks=%u/%u detail=0x%X)\n",
			 s->name, rl_state_name(state), nid, ok, total, (unsigned)detail);
}

static void flush_status_receipt(void)
{
	static char buf[1024];
	size_t n;
	SceUID fd;

	if (!g_status_dirty)
		return;
	g_status_dirty = 0;

	n = rl_format_status_receipt(buf, sizeof(buf), PLUGIN_VERSION,
				     g_status, MOD_COUNT);
	fd = ksceIoOpen(STATUS_RECEIPT_PATH,
			SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0x0186);
	if (fd < 0)
		return;
	ksceIoWrite(fd, buf, n);
	ksceIoClose(fd);
}

static size_t build_prefixed_path(char *dst, size_t cap, const char *prefix,
				  const char *title_id, int trailing_slash)
{
	size_t pos = 0;
	pos = rl_buf_append_str(dst, cap, pos, prefix);
	pos = rl_buf_append_str(dst, cap, pos, title_id);
	if (trailing_slash)
		pos = rl_buf_append_str(dst, cap, pos, "/");
	if (cap > 0)
		dst[pos] = '\0';
	return pos;
}

/* ============================ RDRFP hooks ============================ */

static int hook_validate_volume_prefix(const char *path, unsigned int path_bytes)
{
	(void)path;
	(void)path_bytes;
	return 0;
}

static int hook_set_thread_access_level(int permission)
{
	return TAI_CONTINUE(int, g_rdrfp_imp[RDRFP_IMP_SET_LEVEL].ref,
			    rdrfp_remap_access_level(permission));
}

static SceUID hook_set_process_id_to_tls(SceUID pid)
{
	return TAI_CONTINUE(SceUID, g_rdrfp_imp[RDRFP_IMP_SET_PID].ref,
			    rdrfp_remap_pid(pid));
}

/* IO stat/readdir/create/chstat mode hooks on SceDeci4pRDrfp */
static int hook_io_getstat(const char *file, SceIoStat *stat)
{
	int ret = TAI_CONTINUE(int, g_rdrfp_imp[RDRFP_IMP_GETSTAT].ref, file, stat);
	if (ret >= 0 && stat)
		stat->st_mode = (SceMode)rdrfp_fix_stat_mode((uint32_t)stat->st_mode);
	return ret;
}

static int hook_io_getstat_by_fd(SceUID fd, SceIoStat *stat)
{
	int ret = TAI_CONTINUE(int, g_rdrfp_imp[RDRFP_IMP_GETSTAT_FD].ref, fd, stat);
	if (ret >= 0 && stat)
		stat->st_mode = (SceMode)rdrfp_fix_stat_mode((uint32_t)stat->st_mode);
	return ret;
}

static int hook_io_dread(SceUID fd, SceIoDirent *dir)
{
	int ret = TAI_CONTINUE(int, g_rdrfp_imp[RDRFP_IMP_DREAD].ref, fd, dir);
	if (ret > 0 && dir)
		dir->d_stat.st_mode = (SceMode)rdrfp_fix_stat_mode((uint32_t)dir->d_stat.st_mode);
	return ret;
}

static SceUID hook_io_open(const char *file, int flags, SceMode mode)
{
	if (flags & SCE_O_CREAT)
		mode = (SceMode)rdrfp_normalize_create_mode((uint32_t)mode);
	return TAI_CONTINUE(SceUID, g_rdrfp_imp[RDRFP_IMP_OPEN].ref, file, flags, mode);
}

static int hook_io_mkdir(const char *dir, SceMode mode)
{
	mode = (SceMode)rdrfp_normalize_create_mode((uint32_t)mode);
	return TAI_CONTINUE(int, g_rdrfp_imp[RDRFP_IMP_MKDIR].ref, dir, mode);
}

static int hook_io_chstat(const char *file, SceIoStat *stat, int bits)
{
	if (stat && (bits & SCE_CST_MODE)) {
		SceIoStat copy = *stat;
		SceIoStat cur;
		int has_cur = 0;
		rl_memset(&cur, 0, sizeof(cur));
		if (file && ksceIoGetstat(file, &cur) >= 0)
			has_cur = 1;
		copy.st_mode = (SceMode)rdrfp_normalize_chstat_mode(
			(uint32_t)copy.st_mode, (uint32_t)cur.st_mode, has_cur);
		return TAI_CONTINUE(int, g_rdrfp_imp[RDRFP_IMP_CHSTAT].ref,
				    file, &copy, bits);
	}
	return TAI_CONTINUE(int, g_rdrfp_imp[RDRFP_IMP_CHSTAT].ref, file, stat, bits);
}

static int hook_io_chstat_by_fd(SceUID fd, SceIoStat *stat, int bits)
{
	if (stat && (bits & SCE_CST_MODE)) {
		SceIoStat copy = *stat;
		SceIoStat cur;
		int has_cur = 0;
		rl_memset(&cur, 0, sizeof(cur));
		if (ksceIoGetstatByFd(fd, &cur) >= 0)
			has_cur = 1;
		copy.st_mode = (SceMode)rdrfp_normalize_chstat_mode(
			(uint32_t)copy.st_mode, (uint32_t)cur.st_mode, has_cur);
		return TAI_CONTINUE(int, g_rdrfp_imp[RDRFP_IMP_CHSTAT_FD].ref,
				    fd, &copy, bits);
	}
	return TAI_CONTINUE(int, g_rdrfp_imp[RDRFP_IMP_CHSTAT_FD].ref, fd, stat, bits);
}

static int hook_fd_is_root_dir(void *f)    { (void)f; return 0; }
static int hook_fd_is_sce_sys_dir(void *f) { (void)f; return 0; }

/* Expanded volume list (native 3 + internal/removable/system partitions) */
static const struct { const char *path; const char *name; } g_volumes[] = {
	{ "ux0:",  "ux0:"         },  /* native                         */
	{ "ux0:",  "Memory Card:" },  /* native alias (preserved)       */
	{ "grw0:", "Vita Card:"   },  /* native alias (preserved)       */
	{ "ur0:",  "ur0:"         },  /* internal storage               */
	{ "gro0:", "gro0:"        },  /* game card read-only partition  */
	{ "uma0:", "uma0:"        },  /* USB mass storage, if mounted   */
	{ "imc0:", "imc0:"        },  /* internal memory card           */
	{ "xmc0:", "xmc0:"        },  /* external memory card           */
	{ "ud0:",  "ud0:"         },  /* update partition               */
	{ "pd0:",  "pd0:"         },  /* welcome park / preinstalled    */
	{ "vd0:",  "vd0:"         },  /* registry / system data         */
	{ "sa0:",  "sa0:"         },  /* system fonts / assets          */
	{ "sd0:",  "sd0:"         },  /* kernel/system partition        */
	{ "vs0:",  "vs0:"         },  /* VSH system partition           */
	{ "os0:",  "os0:"         },  /* OS/kernel partition            */
	{ "tm0:",  "tm0:"         },  /* DevKit trophy/token partition  */
};

static int hook_get_device_list(void *req, void *packet, void *args)
{
	uint8_t *p = (uint8_t *)packet;
	SceSize size = RDRFP_DEVLIST_RECORDS_OFFSET;
	int count = 0;

	f_set_packet_type(packet, RDRFP_CMD_GET_DEVICE_LIST + 1);

	for (int i = 0; i < ARRAY_LEN(g_volumes); i++) {
		DevctlInfo info;
		rl_memset(&info, 0, sizeof(info));
		if (ksceIoDevctl(g_volumes[i].path, 0x3001, NULL, 0,
				 &info, sizeof(info)) < 0)
			continue;
		if (!rdrfp_can_append_device_record(size, RDRFP_PACKET_MAX,
						    g_volumes[i].name))
			break;
		count++;
		size += rdrfp_build_device_record(p + size, g_volumes[i].name,
						  (uint64_t)info.total,
						  (uint64_t)info.free,
						  RDRFP_DEV_TYPE);
	}

	((int *)args)[0] = 0;
	((int *)args)[1] = count;
	f_set_packet_size(packet, size);
	return f_send_packet(req);
}

/* Hot-plug notification for removable volumes (called from watch_thread) */
static void poll_hotplug_volumes(void)
{
	if (!g_notify_ready || !f_is_enabled || !f_reserve_buffer ||
	    !f_buffer_addr || !f_prepare_request || !f_set_packet_size ||
	    !f_set_packet_type || !f_send_packet)
		return;

	for (int i = 0; i < ARRAY_LEN(g_hotplug_vols); i++) {
		DevctlInfo info;
		int mounted;
		rl_memset(&info, 0, sizeof(info));
		mounted = (ksceIoDevctl(g_hotplug_vols[i].path, 0x3001, NULL, 0,
					&info, sizeof(info)) >= 0) ? 1 : 0;
		if (g_hotplug_state[i] < 0) {
			g_hotplug_state[i] = mounted;
			continue;
		}
		if (mounted == g_hotplug_state[i])
			continue;
		g_hotplug_state[i] = mounted;

		if (!f_is_enabled())
			continue;
		int index = f_reserve_buffer(RDRFP_BUF_RECV, 0 /* non-blocking */);
		if (index < 0)
			continue;
		uint8_t *notify = (uint8_t *)f_buffer_addr(RDRFP_BUF_RECV, index);
		if (!notify)
			continue;
		rl_memset(notify, 0, 0x40);
		void *req = f_prepare_request(0, RDRFP_BUF_RECV, index, notify);
		if (!req)
			continue;
		uint32_t rec_sz = rdrfp_build_device_record(
			notify + RDRFP_DEVNOTIFY_INFO_OFFSET,
			g_hotplug_vols[i].name,
			mounted ? (uint64_t)info.total : 0ULL,
			mounted ? (uint64_t)info.free : 0ULL,
			RDRFP_DEV_TYPE);
		*(uint32_t *)(notify + RDRFP_HEADER_SIZE) = (uint32_t)mounted;
		f_set_packet_size(notify, rec_sz + RDRFP_DEVNOTIFY_INFO_OFFSET);
		f_set_packet_type(notify, RDRFP_TYPE_DEVICE_NOTIFY);
		f_send_packet(req);
	}
}

/* ---- VDTree ur0:app + gro0:app coverage ---- */

static void scan_app_dir_into_root(const char *dir_path, void *titles_vde)
{
	/* Static to keep ~352-byte SceIoDirent off the kernel thread stack.
	 * rdrfpUpdateVDTreeOfApp runs serialized on SceDeci4pRDrfpFS. */
	static SceIoDirent dirent;
	SceUID fd;

	if (!titles_vde || !f_find_vde || !f_add_vde || !f_upd_vde_app)
		return;
	fd = ksceIoDopen(dir_path);
	if (fd < 0)
		return;
	rl_memset(&dirent, 0, sizeof(dirent));
	while (ksceIoDread(fd, &dirent) > 0) {
		if (dirent.d_name[0] == '.' &&
		    (dirent.d_name[1] == '\0' ||
		     (dirent.d_name[1] == '.' && dirent.d_name[2] == '\0')))
			continue;
		void *title = f_find_vde(titles_vde, dirent.d_name);
		if (!title)
			title = f_add_vde(titles_vde, dirent.d_name);
		if (!title)
			break;
		f_upd_vde_app(title);
		*(int *)((uint8_t *)title + VDE_OFF_VISITED) = 1;
	}
	ksceIoDclose(fd);
}

static int hook_update_vdtree_app(void)
{
	int ret = TAI_CONTINUE(int, g_rdrfp_off[RDRFP_OFF_UPD_TREE_APP].ref);
	if (g_vdtree_ready && g_rdrfp_roots) {
		if (g_rdrfp_roots[0].titles)
			scan_app_dir_into_root("ur0:app", g_rdrfp_roots[0].titles);
		if (g_rdrfp_roots[1].titles)
			scan_app_dir_into_root("gro0:app", g_rdrfp_roots[1].titles);
		/* If ux0:app failed (e.g. no Memory Card) but ur0:/gro0: succeeded,
		 * do not fail the whole VDTree update. */
		if (ret < 0)
			ret = 0;
	}
	return ret;
}

static int hook_appmgr_rdrfp_mount(int type, const char *path, void *passcode,
				   RdrfpMountPoint *mp)
{
	int ret = TAI_CONTINUE(int, g_rdrfp_imp[RDRFP_IMP_APPMGR_MOUNT].ref,
			       type, path, passcode, mp);
	if (ret < 0 && type == RDRFP_MOUNT_APP && path && mp &&
	    rl_strncmp(path, "ux0:app/", 8) == 0) {
		char ur_path[0x40];
		SceIoStat st;
		build_prefixed_path(ur_path, sizeof(ur_path), "ur0:app/", path + 8, 0);
		rl_memset(&st, 0, sizeof(st));
		if (ksceIoGetstat(ur_path, &st) >= 0) {
			rl_memset(mp, 0, sizeof(*mp));
			rl_memcpy(mp->path, "@ur0:", 6);
			return 0;
		}
	}
	return ret;
}

static int hook_appmgr_rdrfp_umount(RdrfpMountPoint *mp)
{
	if (mp && (rl_strncmp(mp->path, "@ur0:", 5) == 0 ||
		   rl_strncmp(mp->path, "ur0:", 4) == 0))
		return 0;
	return TAI_CONTINUE(int, g_rdrfp_imp[RDRFP_IMP_APPMGR_UMOUNT].ref, mp);
}

static int hook_mount_app_data(int type, const char *title_id, void *arg)
{
	int ret = TAI_CONTINUE(int, g_rdrfp_off[RDRFP_OFF_MNT_APP].ref,
			       type, title_id, arg);
	if (!g_vdtree_ready || !g_rdrfp_roots || !title_id ||
	    type == RDRFP_APP_DATA_ALL_SAVEDATA)
		return ret;

	/* Fix up "@ur0:" sentinel on roots[0] into "ur0:app/<titleId>/" */
	if (ret >= 0 && g_rdrfp_roots[0].titles) {
		void *title = f_find_vde(g_rdrfp_roots[0].titles, title_id);
		if (title) {
			void *app = f_find_vde(title, "app0");
			if (app) {
				char *cur_mp = *(char **)((uint8_t *)app + VDE_OFF_MOUNTPOINT);
				if (cur_mp && rl_strncmp(cur_mp, "@ur0:", 5) == 0) {
					size_t need = 8 + rl_strnlen(title_id, 0x20) + 2;
					if (need < 0x20)
						need = 0x20;
					char *new_mp = (char *)f_alloc((SceSize)need);
					if (new_mp) {
						rl_memset(new_mp, 0, need);
						build_prefixed_path(new_mp, need,
								    "ur0:app/", title_id, 1);
						f_vde_clear_mp(app);
						*(char **)((uint8_t *)app + VDE_OFF_MOUNTPOINT) = new_mp;
					}
				}
			}
			return ret;
		}
	}

	/* Mount gro0:/app/<titleId> for Vita Card titles in roots[1] */
	if (g_rdrfp_roots[1].titles && g_rdrfp_imp[RDRFP_IMP_APPMGR_MOUNT].id >= 0) {
		void *title = f_find_vde(g_rdrfp_roots[1].titles, title_id);
		if (title) {
			void *app = f_find_vde(title, "app0");
			if (app && !f_vde_is_mnt(app)) {
				char gro_path[0x40];
				RdrfpMountPoint mp;
				rl_memset(&mp, 0, sizeof(mp));
				build_prefixed_path(gro_path, sizeof(gro_path),
						    "gro0:/app/", title_id, 0);
				int mret = TAI_CONTINUE(int,
							g_rdrfp_imp[RDRFP_IMP_APPMGR_MOUNT].ref,
							RDRFP_MOUNT_APP, gro_path, arg, &mp);
				if (mret >= 0) {
					f_vde_set_mp(app, mp.path);
					if (ret < 0)
						ret = 0;
				}
			}
		}
	}
	return ret;
}

static int hook_umount_app_data(int type, const char *title_id)
{
	/* Unmount gro0 app0 on roots[1] before native umount handles savedata0 */
	if (g_vdtree_ready && g_rdrfp_roots && title_id &&
	    type != RDRFP_APP_DATA_ALL_SAVEDATA &&
	    g_rdrfp_roots[1].titles &&
	    (!g_rdrfp_roots[0].titles || !f_find_vde(g_rdrfp_roots[0].titles, title_id))) {
		void *title = f_find_vde(g_rdrfp_roots[1].titles, title_id);
		if (title) {
			void *app = f_find_vde(title, "app0");
			if (app && f_vde_is_mnt(app) &&
			    g_rdrfp_imp[RDRFP_IMP_APPMGR_UMOUNT].id >= 0) {
				char *cur_mp = *(char **)((uint8_t *)app + VDE_OFF_MOUNTPOINT);
				RdrfpMountPoint mp;
				rl_memset(&mp, 0, sizeof(mp));
				rl_memcpy(mp.path, cur_mp, sizeof(mp.path));
				if (TAI_CONTINUE(int,
						 g_rdrfp_imp[RDRFP_IMP_APPMGR_UMOUNT].ref,
						 &mp) >= 0)
					f_vde_clear_mp(app);
			}
		}
	}
	return TAI_CONTINUE(int, g_rdrfp_off[RDRFP_OFF_UMNT_APP].ref, type, title_id);
}

/* ============================ other DECI4p hooks ============================ */

static int hook_return_one_pid(SceUID pid) { (void)pid; return 1; }
static int hook_return_one_void(void)      { return 1; }

static int hook_loadp_strncmp(const char *s1, const char *s2, size_t n)
{
	if (rl_is_protected_title_cmp(s1, s2, n))
		return 1;
	return TAI_CONTINUE(int, g_loadp_imp[LOADP_IMP_STRNCMP].ref, s1, s2, n);
}

/* ======================= install / release ======================= */

static const struct rdrfp_layout *find_rdrfp_layout(uint32_t module_nid)
{
	if (nid_known(RDRFP_LAYOUT0_NIDS, ARRAY_LEN(RDRFP_LAYOUT0_NIDS), module_nid))
		return &RDRFP_LAYOUTS[0];
	if (nid_known(RDRFP_LAYOUT1_NIDS, ARRAY_LEN(RDRFP_LAYOUT1_NIDS), module_nid))
		return &RDRFP_LAYOUTS[1];
	if (nid_known(RDRFP_LAYOUT2_NIDS, ARRAY_LEN(RDRFP_LAYOUT2_NIDS), module_nid))
		return &RDRFP_LAYOUTS[2];
	return NULL;
}

static int release_rdrfp(void)
{
	int fail = 0;
	g_notify_ready = 0;
	g_vdtree_ready = 0;
	fail += slots_release_array(g_rdrfp_imp, RDRFP_IMP_COUNT);
	fail += slots_release_array(g_rdrfp_off, RDRFP_OFF_COUNT);
	if (fail == 0) {
		f_set_packet_type = NULL;
		f_set_packet_size = NULL;
		f_send_packet     = NULL;
		f_is_enabled      = NULL;
		f_prepare_request = NULL;
		f_reserve_buffer  = NULL;
		f_buffer_addr     = NULL;
		f_alloc           = NULL;
		f_find_vde        = NULL;
		f_add_vde         = NULL;
		f_upd_vde_app     = NULL;
		f_vde_set_mp      = NULL;
		f_vde_clear_mp    = NULL;
		f_vde_is_mnt      = NULL;
		g_rdrfp_roots     = NULL;
		g_status[MOD_RDRFP].state = RL_STATE_ABSENT;
	}
	return fail;
}

static int release_loadp(void)
{
	int fail = slots_release_array(g_loadp_imp, LOADP_IMP_COUNT);
	if (fail == 0)
		g_status[MOD_LOADP].state = RL_STATE_ABSENT;
	return fail;
}

static int release_dbgp(void)
{
	int fail = slots_release_array(g_dbgp_imp, DBGP_IMP_COUNT);
	if (fail == 0)
		g_status[MOD_DBGP].state = RL_STATE_ABSENT;
	return fail;
}

static int release_dtracep(void)
{
	int fail;
	if (g_dtracep_qaf_cache)
		*g_dtracep_qaf_cache = 0;
	fail = (slot_release(&g_dtracep_imp) < 0) ? 1 : 0;
	if (fail == 0) {
		g_dtracep_qaf_cache = NULL;
		g_status[MOD_DTRACEP].state = RL_STATE_ABSENT;
	}
	return fail;
}

static int release_sys_qaf(void)
{
	int fail = 0;
	for (int i = 0; i < 4; i++) {
		if (slot_release(&g_sys_qaf_imp[i]) < 0)
			fail++;
		else
			g_status[MOD_SDBGP + i].state = RL_STATE_ABSENT;
	}
	return fail;
}

static int release_all(void)
{
	int fail = 0;
	fail += release_rdrfp();
	fail += release_loadp();
	fail += release_dbgp();
	fail += release_dtracep();
	fail += release_sys_qaf();
	return fail;
}

static int try_install_rdrfp(void)
{
	tai_module_info_t info = { .size = sizeof(info) };
	const struct rdrfp_layout *L;
	SceSize seg0_sz;
	uintptr_t a_val, a_type, a_size, a_send;
	uint32_t ok = 0;
	const uint32_t total = RDRFP_OFF_COUNT + RDRFP_IMP_COUNT;

	if (g_status[MOD_RDRFP].state == RL_STATE_ACTIVE ||
	    g_status[MOD_RDRFP].state == RL_STATE_PARTIAL)
		return 0;
	if (taiGetModuleInfoForKernel(KERNEL_PID, RDRFP_MODULE_NAME, &info) < 0)
		return -1;

	L = find_rdrfp_layout(info.module_nid);
	if (!L) {
		set_mod_status(MOD_RDRFP, info.module_nid, RL_STATE_UNKNOWN_NID,
			       0, total, 0);
		return -1;
	}
	seg0_sz = info.size; /* fallback if needed; real seg size is queried below */
	{
		SceKernelModuleInfo kinfo;
		rl_memset(&kinfo, 0, sizeof(kinfo));
		kinfo.size = sizeof(kinfo);
		if (query_kernel_module_info(KERNEL_PID, info.modid, &kinfo) >= 0 &&
		    kinfo.segments[0].memsz > 0)
			seg0_sz = kinfo.segments[0].memsz;
		else
			seg0_sz = 0x10000;
	}

	/* Required: volume-name gate + privilege hooks */
	if (resolve_sig(info.modid, seg0_sz, L->validate, SIG_VALIDATE,
			MASK_FF, sizeof(SIG_VALIDATE), &a_val) < 0) {
		set_mod_status(MOD_RDRFP, info.module_nid, RL_STATE_FAILED,
			       0, total, -1);
		return -1;
	}
	if (slot_install_offset(&g_rdrfp_off[RDRFP_OFF_VALIDATE], info.modid,
				L->validate, hook_validate_volume_prefix) < 0)
		goto fail;
	ok++;
	if (slot_install_import(&g_rdrfp_imp[RDRFP_IMP_SET_LEVEL], RDRFP_MODULE_NAME,
				LIB_SCE_THREADMGR_FOR_DRIVER, NID_SET_THREAD_ACCESS_LEVEL,
				hook_set_thread_access_level) < 0)
		goto fail;
	ok++;
	if (slot_install_import(&g_rdrfp_imp[RDRFP_IMP_SET_PID], RDRFP_MODULE_NAME,
				LIB_SCE_THREADMGR_FOR_DRIVER, NID_SET_PROCESS_ID_TO_TLS,
				hook_set_process_id_to_tls) < 0)
		goto fail;
	ok++;

	/* Best-effort: IO mode stat/readdir + level-0x80 create/mkdir/chstat */
	if (slot_install_import(&g_rdrfp_imp[RDRFP_IMP_GETSTAT], RDRFP_MODULE_NAME,
				LIB_SCE_IOFILEMGR_FOR_DRIVER, NID_IO_GETSTAT,
				hook_io_getstat) == 0)
		ok++;
	if (slot_install_import(&g_rdrfp_imp[RDRFP_IMP_GETSTAT_FD], RDRFP_MODULE_NAME,
				LIB_SCE_IOFILEMGR_FOR_DRIVER, NID_IO_GETSTAT_BY_FD,
				hook_io_getstat_by_fd) == 0)
		ok++;
	if (slot_install_import(&g_rdrfp_imp[RDRFP_IMP_DREAD], RDRFP_MODULE_NAME,
				LIB_SCE_IOFILEMGR_FOR_DRIVER, NID_IO_DREAD,
				hook_io_dread) == 0)
		ok++;
	if (slot_install_import(&g_rdrfp_imp[RDRFP_IMP_OPEN], RDRFP_MODULE_NAME,
				LIB_SCE_IOFILEMGR_FOR_DRIVER, NID_IO_OPEN,
				hook_io_open) == 0)
		ok++;
	if (slot_install_import(&g_rdrfp_imp[RDRFP_IMP_MKDIR], RDRFP_MODULE_NAME,
				LIB_SCE_IOFILEMGR_FOR_DRIVER, NID_IO_MKDIR,
				hook_io_mkdir) == 0)
		ok++;
	if (slot_install_import(&g_rdrfp_imp[RDRFP_IMP_CHSTAT], RDRFP_MODULE_NAME,
				LIB_SCE_IOFILEMGR_FOR_DRIVER, NID_IO_CHSTAT,
				hook_io_chstat) == 0)
		ok++;
	if (slot_install_import(&g_rdrfp_imp[RDRFP_IMP_CHSTAT_FD], RDRFP_MODULE_NAME,
				LIB_SCE_IOFILEMGR_FOR_DRIVER, NID_IO_CHSTAT_BY_FD,
				hook_io_chstat_by_fd) == 0)
		ok++;

	/* Best-effort: complete directory enumeration */
	{
		uintptr_t a_root, a_scs;
		if (resolve_sig(info.modid, seg0_sz, L->root_dir, SIG_ROOT_DIR,
				MASK_FF, sizeof(SIG_ROOT_DIR), &a_root) == 0 &&
		    resolve_sig(info.modid, seg0_sz, L->scesys_dir, SIG_SCESYSDIR,
				MASK_FF, sizeof(SIG_SCESYSDIR), &a_scs) == 0) {
			if (slot_install_offset(&g_rdrfp_off[RDRFP_OFF_ROOT_DIR], info.modid,
						L->root_dir, hook_fd_is_root_dir) == 0)
				ok++;
			if (slot_install_offset(&g_rdrfp_off[RDRFP_OFF_SCESYS_DIR], info.modid,
						L->scesys_dir, hook_fd_is_sce_sys_dir) == 0)
				ok++;
		}
	}

	/* Best-effort: expanded volume discovery (GET_DEVICE_LIST) */
	if (resolve_sig(info.modid, seg0_sz, L->devlist, SIG_DEVLIST, MASK_FF,
			sizeof(SIG_DEVLIST), &a_val) == 0 &&
	    resolve_sig(info.modid, seg0_sz, L->set_type, SIG_SET_TYPE, MASK_FF,
			sizeof(SIG_SET_TYPE), &a_type) == 0 &&
	    resolve_sig(info.modid, seg0_sz, L->set_size, SIG_SET_SIZE, MASK_FF,
			sizeof(SIG_SET_SIZE), &a_size) == 0 &&
	    resolve_sig(info.modid, seg0_sz, L->send, SIG_SEND, MASK_FF,
			sizeof(SIG_SEND), &a_send) == 0) {
		f_set_packet_type = (set_u32_fn)(a_type | 1);
		f_set_packet_size = (set_u32_fn)(a_size | 1);
		f_send_packet     = (send_fn)(a_send | 1);
		if (slot_install_offset(&g_rdrfp_off[RDRFP_OFF_DEVLIST], info.modid,
					L->devlist, hook_get_device_list) == 0)
			ok++;

		/* Best-effort: hot-plug RDRFP_TYPE_DEVICE_NOTIFY helpers */
		uintptr_t a_en, a_pr, a_rb, a_ba;
		if (module_get_offset(KERNEL_PID, info.modid, 0, L->is_enabled, &a_en) == 0 && a_en &&
		    resolve_sig(info.modid, seg0_sz, L->prep, SIG_PREP, MASK_FF,
				sizeof(SIG_PREP), &a_pr) == 0 &&
		    resolve_sig(info.modid, seg0_sz, L->resbuf, L->sig_resbuf, MASK_FF,
				sizeof(L->sig_resbuf), &a_rb) == 0 &&
		    resolve_sig(info.modid, seg0_sz, L->bufaddr, L->sig_bufaddr, MASK_FF,
				sizeof(L->sig_bufaddr), &a_ba) == 0) {
			f_is_enabled      = (is_enabled_fn)(a_en | 1);
			f_prepare_request = (prep_req_fn)(a_pr | 1);
			f_reserve_buffer  = (resbuf_fn)(a_rb | 1);
			f_buffer_addr     = (bufaddr_fn)(a_ba | 1);
			g_notify_ready    = 1;
		}
	}

	/* Best-effort: VDTree ur0:app + gro0:app & mount/umount */
	{
		uintptr_t a_al, a_fv, a_av, a_uv, a_sm, a_cm, a_im, a_ut, a_ma, a_ua, a_seg1;
		if (module_get_offset(KERNEL_PID, info.modid, 1, 0, &a_seg1) == 0 && a_seg1 &&
		    resolve_sig(info.modid, seg0_sz, L->alloc, SIG_ALLOC, MASK_FF,
				sizeof(SIG_ALLOC), &a_al) == 0 &&
		    resolve_sig(info.modid, seg0_sz, L->find_vde, SIG_FIND_VDE, MASK_FF,
				sizeof(SIG_FIND_VDE), &a_fv) == 0 &&
		    resolve_sig(info.modid, seg0_sz, L->add_vde, SIG_ADD_VDE, MASK_FF,
				sizeof(SIG_ADD_VDE), &a_av) == 0 &&
		    resolve_sig(info.modid, seg0_sz, L->upd_vde_app, SIG_UPD_VDE_APP, MASK_FF,
				sizeof(SIG_UPD_VDE_APP), &a_uv) == 0 &&
		    resolve_sig(info.modid, seg0_sz, L->vde_set_mp, SIG_VDE_SET_MP, MASK_FF,
				sizeof(SIG_VDE_SET_MP), &a_sm) == 0 &&
		    resolve_sig(info.modid, seg0_sz, L->vde_clear_mp, SIG_VDE_CLEAR_MP, MASK_FF,
				sizeof(SIG_VDE_CLEAR_MP), &a_cm) == 0 &&
		    resolve_sig(info.modid, seg0_sz, L->vde_is_mnt, SIG_VDE_IS_MNT, MASK_FF,
				sizeof(SIG_VDE_IS_MNT), &a_im) == 0 &&
		    resolve_sig(info.modid, seg0_sz, L->upd_tree_app, SIG_UPD_TREE_APP, MASK_FF,
				sizeof(SIG_UPD_TREE_APP), &a_ut) == 0 &&
		    resolve_sig(info.modid, seg0_sz, L->mnt_app, SIG_MNT_APP, MASK_FF,
				sizeof(SIG_MNT_APP), &a_ma) == 0 &&
		    resolve_sig(info.modid, seg0_sz, L->umnt_app, SIG_UMNT_APP, MASK_FF,
				sizeof(SIG_UMNT_APP), &a_ua) == 0) {
			g_rdrfp_roots  = (RdrfpRoot *)a_seg1;
			f_alloc        = (alloc_fn)(a_al | 1);
			f_find_vde     = (find_vde_fn)(a_fv | 1);
			f_add_vde      = (add_vde_fn)(a_av | 1);
			f_upd_vde_app  = (upd_vde_app_fn)(a_uv | 1);
			f_vde_set_mp   = (vde_set_mp_fn)(a_sm | 1);
			f_vde_clear_mp = (vde_clear_mp_fn)(a_cm | 1);
			f_vde_is_mnt   = (vde_is_mnt_fn)(a_im | 1);

			if (slot_install_import(&g_rdrfp_imp[RDRFP_IMP_APPMGR_MOUNT],
						RDRFP_MODULE_NAME,
						LIB_SCE_APPMGR_FOR_DRIVER,
						NID_APPMGR_RDRFP_MOUNT,
						hook_appmgr_rdrfp_mount) == 0)
				ok++;
			if (slot_install_import(&g_rdrfp_imp[RDRFP_IMP_APPMGR_UMOUNT],
						RDRFP_MODULE_NAME,
						LIB_SCE_APPMGR_FOR_DRIVER,
						NID_APPMGR_RDRFP_UMOUNT,
						hook_appmgr_rdrfp_umount) == 0)
				ok++;
			if (slot_install_offset(&g_rdrfp_off[RDRFP_OFF_UPD_TREE_APP],
						info.modid, L->upd_tree_app,
						hook_update_vdtree_app) == 0)
				ok++;
			if (slot_install_offset(&g_rdrfp_off[RDRFP_OFF_MNT_APP],
						info.modid, L->mnt_app,
						hook_mount_app_data) == 0)
				ok++;
			if (slot_install_offset(&g_rdrfp_off[RDRFP_OFF_UMNT_APP],
						info.modid, L->umnt_app,
						hook_umount_app_data) == 0)
				ok++;
			g_vdtree_ready = 1;
		}
	}

	set_mod_status(MOD_RDRFP, info.module_nid,
		       (ok == total) ? RL_STATE_ACTIVE : RL_STATE_PARTIAL,
		       ok, total, L->id);
	return 0;

fail:
	release_rdrfp();
	set_mod_status(MOD_RDRFP, info.module_nid, RL_STATE_FAILED, 0, total, -2);
	return -1;
}

static int try_install_loadp(void)
{
	tai_module_info_t info = { .size = sizeof(info) };
	uint32_t ok = 0;

	if (g_status[MOD_LOADP].state == RL_STATE_ACTIVE ||
	    g_status[MOD_LOADP].state == RL_STATE_PARTIAL)
		return 0;
	if (taiGetModuleInfoForKernel(KERNEL_PID, LOADP_MODULE_NAME, &info) < 0)
		return -1;
	if (!nid_known(LOADP_KNOWN_NIDS, ARRAY_LEN(LOADP_KNOWN_NIDS), info.module_nid)) {
		set_mod_status(MOD_LOADP, info.module_nid, RL_STATE_UNKNOWN_NID,
			       0, LOADP_IMP_COUNT, 0);
		return -1;
	}

	if (slot_install_import(&g_loadp_imp[LOADP_IMP_DEBUGGABLE], LOADP_MODULE_NAME,
				LIB_SCE_SBL_ACMGR_FOR_DRIVER, NID_ACMGR_IS_DEBUGGABLE,
				hook_return_one_pid) == 0)
		ok++;
	if (slot_install_import(&g_loadp_imp[LOADP_IMP_TEST_CTRL], LOADP_MODULE_NAME,
				LIB_SCE_SBL_ACMGR_FOR_DRIVER, NID_ACMGR_IS_TEST_CTRL,
				hook_return_one_void) == 0)
		ok++;
	if (slot_install_import(&g_loadp_imp[LOADP_IMP_QAF_INTERNAL], LOADP_MODULE_NAME,
				LIB_SCE_QAFMGR_FOR_DRIVER, NID_QAF_IS_INTERNAL,
				hook_return_one_void) == 0)
		ok++;
	if (slot_install_import(&g_loadp_imp[LOADP_IMP_QAF_DEV_MODE], LOADP_MODULE_NAME,
				LIB_SCE_QAFMGR_FOR_DRIVER, NID_QAF_IS_DEV_MODE,
				hook_return_one_void) == 0)
		ok++;
	if (slot_install_import(&g_loadp_imp[LOADP_IMP_STRNCMP], LOADP_MODULE_NAME,
				LIB_SCE_SYSCLIB_FOR_DRIVER, NID_SYSCLIB_STRNCMP,
				hook_loadp_strncmp) == 0)
		ok++;

	if (ok == 0) {
		set_mod_status(MOD_LOADP, info.module_nid, RL_STATE_FAILED,
			       0, LOADP_IMP_COUNT, -1);
		return -1;
	}
	set_mod_status(MOD_LOADP, info.module_nid,
		       (ok == LOADP_IMP_COUNT) ? RL_STATE_ACTIVE : RL_STATE_PARTIAL,
		       ok, LOADP_IMP_COUNT, 0);
	return 0;
}

static int try_install_dbgp(void)
{
	tai_module_info_t info = { .size = sizeof(info) };
	uint32_t ok = 0;

	if (g_status[MOD_DBGP].state == RL_STATE_ACTIVE ||
	    g_status[MOD_DBGP].state == RL_STATE_PARTIAL)
		return 0;
	if (taiGetModuleInfoForKernel(KERNEL_PID, DBGP_MODULE_NAME, &info) < 0)
		return -1;
	if (!nid_known(DBGP_KNOWN_NIDS, ARRAY_LEN(DBGP_KNOWN_NIDS), info.module_nid)) {
		set_mod_status(MOD_DBGP, info.module_nid, RL_STATE_UNKNOWN_NID,
			       0, DBGP_IMP_COUNT, 0);
		return -1;
	}

	if (slot_install_import(&g_dbgp_imp[DBGP_IMP_DEBUGGABLE], DBGP_MODULE_NAME,
				LIB_SCE_SBL_ACMGR_FOR_DRIVER, NID_ACMGR_IS_DEBUGGABLE,
				hook_return_one_pid) == 0)
		ok++;
	if (slot_install_import(&g_dbgp_imp[DBGP_IMP_TEST_CTRL], DBGP_MODULE_NAME,
				LIB_SCE_SBL_ACMGR_FOR_DRIVER, NID_ACMGR_IS_TEST_CTRL,
				hook_return_one_void) == 0)
		ok++;

	if (ok == 0) {
		set_mod_status(MOD_DBGP, info.module_nid, RL_STATE_FAILED,
			       0, DBGP_IMP_COUNT, -1);
		return -1;
	}
	set_mod_status(MOD_DBGP, info.module_nid,
		       (ok == DBGP_IMP_COUNT) ? RL_STATE_ACTIVE : RL_STATE_PARTIAL,
		       ok, DBGP_IMP_COUNT, 0);
	return 0;
}

static void reset_dtracep_qaf_cache(SceUID modid, uint32_t module_nid)
{
	SceKernelModuleInfo kinfo;
	uintptr_t fn_addr = 0;
	uintptr_t seg1_addr = 0;
	uint32_t cache_addr = 0;
	size_t fn_off = (module_nid == DTRACEP_NID_INAI_DEBUG)
		? DTRACEP_QAF_FN_OFF_DEBUG : DTRACEP_QAF_FN_OFF_STD;

	rl_memset(&kinfo, 0, sizeof(kinfo));
	kinfo.size = sizeof(kinfo);
	if (query_kernel_module_info(KERNEL_PID, modid, &kinfo) < 0)
		return;
	if (kinfo.segments[0].memsz < fn_off + 24 || kinfo.segments[1].memsz < 4)
		return;
	if (module_get_offset(KERNEL_PID, modid, 0, fn_off, &fn_addr) < 0 || !fn_addr)
		return;
	if (module_get_offset(KERNEL_PID, modid, 1, 0, &seg1_addr) < 0 || !seg1_addr)
		return;

	const uint8_t *p = (const uint8_t *)fn_addr;
	if (p[0] != 0x10 || p[1] != 0xb5)
		return;
	if (!rl_decode_thumb_movw_movt(p + 2, 4 /*r4*/, &cache_addr))
		return;
	if (!sig_ok(fn_addr + 10, SIG_DTRACEP_QAF_TAIL, MASK_FF, 8) ||
	    !sig_ok(fn_addr + 18, SIG_DTRACEP_QAF_TAIL + 8, MASK_FF, 4))
		return;
	if ((uintptr_t)cache_addr < seg1_addr ||
	    (uintptr_t)cache_addr + 4 > seg1_addr + kinfo.segments[1].memsz)
		return;

	g_dtracep_qaf_cache = (volatile int *)(uintptr_t)cache_addr;
	*g_dtracep_qaf_cache = 0;
}

static int try_install_dtracep(void)
{
	tai_module_info_t info = { .size = sizeof(info) };

	if (g_status[MOD_DTRACEP].state == RL_STATE_ACTIVE)
		return 0;
	if (taiGetModuleInfoForKernel(KERNEL_PID, DTRACEP_MODULE_NAME, &info) < 0)
		return -1;
	if (!nid_known(DTRACEP_KNOWN_NIDS, ARRAY_LEN(DTRACEP_KNOWN_NIDS), info.module_nid)) {
		set_mod_status(MOD_DTRACEP, info.module_nid, RL_STATE_UNKNOWN_NID,
			       0, 1, 0);
		return -1;
	}

	if (slot_install_import(&g_dtracep_imp, DTRACEP_MODULE_NAME,
				LIB_SCE_QAFMGR_FOR_DRIVER, NID_QAF_IS_INTERNAL,
				hook_return_one_void) < 0) {
		set_mod_status(MOD_DTRACEP, info.module_nid, RL_STATE_FAILED,
			       0, 1, -1);
		return -1;
	}
	reset_dtracep_qaf_cache(info.modid, info.module_nid);
	set_mod_status(MOD_DTRACEP, info.module_nid, RL_STATE_ACTIVE, 1, 1, 0);
	return 0;
}

static const struct {
	int             mod_idx;
	const char     *name;
	const uint32_t *nids;
	int             nid_count;
} g_sys_qaf_targets[4] = {
	{ MOD_SDBGP,   SDBGP_MODULE_NAME,   SDBGP_KNOWN_NIDS,   ARRAY_LEN(SDBGP_KNOWN_NIDS)   },
	{ MOD_SDRFP,   SDRFP_MODULE_NAME,   SDRFP_KNOWN_NIDS,   ARRAY_LEN(SDRFP_KNOWN_NIDS)   },
	{ MOD_SCTTYP,  SCTTYP_MODULE_NAME,  SCTTYP_KNOWN_NIDS,  ARRAY_LEN(SCTTYP_KNOWN_NIDS)  },
	{ MOD_SDECI2P, SDECI2P_MODULE_NAME, SDECI2P_KNOWN_NIDS, ARRAY_LEN(SDECI2P_KNOWN_NIDS) },
};

static void try_install_sys_qaf(void)
{
	for (int i = 0; i < 4; i++) {
		int idx = g_sys_qaf_targets[i].mod_idx;
		tai_module_info_t info = { .size = sizeof(info) };
		if (g_status[idx].state == RL_STATE_ACTIVE)
			continue;
		if (taiGetModuleInfoForKernel(KERNEL_PID, g_sys_qaf_targets[i].name, &info) < 0)
			continue;
		if (!nid_known(g_sys_qaf_targets[i].nids, g_sys_qaf_targets[i].nid_count,
			       info.module_nid)) {
			set_mod_status(idx, info.module_nid, RL_STATE_UNKNOWN_NID,
				       0, 1, 0);
			continue;
		}
		if (slot_install_import(&g_sys_qaf_imp[i], g_sys_qaf_targets[i].name,
					LIB_SCE_QAFMGR_FOR_DRIVER, NID_QAF_IS_INTERNAL,
					hook_return_one_void) == 0) {
			set_mod_status(idx, info.module_nid, RL_STATE_ACTIVE, 1, 1, 0);
		} else {
			set_mod_status(idx, info.module_nid, RL_STATE_FAILED, 0, 1, -1);
		}
	}
}

static int core_modules_pending(void)
{
	for (int i = MOD_RDRFP; i <= MOD_DTRACEP; i++) {
		if (g_status[i].state == RL_STATE_ABSENT)
			return 1;
	}
	return 0;
}

static void try_install_all(void)
{
	try_install_rdrfp();
	try_install_loadp();
	try_install_dbgp();
	try_install_dtracep();
	try_install_sys_qaf();
	flush_status_receipt();
}

static void init_state(void)
{
	static const char *const k_names[MOD_COUNT] = {
		RDRFP_MODULE_NAME, LOADP_MODULE_NAME, DBGP_MODULE_NAME, DTRACEP_MODULE_NAME,
		SDBGP_MODULE_NAME, SDRFP_MODULE_NAME, SCTTYP_MODULE_NAME, SDECI2P_MODULE_NAME,
	};
	for (int i = 0; i < RDRFP_OFF_COUNT; i++) slot_init(&g_rdrfp_off[i]);
	for (int i = 0; i < RDRFP_IMP_COUNT; i++) slot_init(&g_rdrfp_imp[i]);
	for (int i = 0; i < LOADP_IMP_COUNT; i++) slot_init(&g_loadp_imp[i]);
	for (int i = 0; i < DBGP_IMP_COUNT; i++)  slot_init(&g_dbgp_imp[i]);
	slot_init(&g_dtracep_imp);
	for (int i = 0; i < 4; i++)               slot_init(&g_sys_qaf_imp[i]);
	for (int i = 0; i < ARRAY_LEN(g_hotplug_state); i++)
		g_hotplug_state[i] = -1;
	for (int i = 0; i < MOD_COUNT; i++) {
		g_status[i].name        = k_names[i];
		g_status[i].module_nid  = 0;
		g_status[i].state       = RL_STATE_ABSENT;
		g_status[i].hooks_ok    = 0;
		g_status[i].hooks_total = 0;
		g_status[i].detail      = 0;
	}
	g_status_dirty = 1;
}

/* Adaptive continuous watcher: fast 0.5 s polling while core DECI4p modules are
 * still loading at boot (up to 120 s), then steady 2.0 s polling for late-loaded
 * modules (e.g. DTRACEP / system DECI4p) and removable volume hot-plug events. */
static int watch_thread(SceSize args, void *argp)
{
	int fast_ticks = 0;
	(void)args;
	(void)argp;

	while (!g_stop) {
		try_install_all();
		poll_hotplug_volumes();
		if (core_modules_pending() && fast_ticks < WATCH_FAST_TICKS) {
			fast_ticks++;
			ksceKernelDelayThread(WATCH_FAST_INTERVAL_US);
		} else {
			ksceKernelDelayThread(WATCH_SLOW_INTERVAL_US);
		}
	}
	return 0;
}

/* ============================ entry points ============================ */

int module_start(SceSize args, void *argp)
{
	(void)args;
	(void)argp;

	init_state();
	try_install_all();

	g_stop = 0;
	g_watch_thread = ksceKernelCreateThread("deci4p_unlock_watch",
						watch_thread, 0x40, 0x1000, 0, 0, NULL);
	if (g_watch_thread < 0) {
		release_all();
		return SCE_KERNEL_START_FAILED;
	}
	if (ksceKernelStartThread(g_watch_thread, 0, NULL) < 0) {
		ksceKernelDeleteThread(g_watch_thread);
		g_watch_thread = -1;
		release_all();
		return SCE_KERNEL_START_FAILED;
	}
	return SCE_KERNEL_START_SUCCESS;
}

int module_stop(SceSize args, void *argp)
{
	int fail;
	(void)args;
	(void)argp;

	g_stop = 1;
	if (g_watch_thread >= 0) {
		ksceKernelWaitThreadEnd(g_watch_thread, NULL, NULL);
		ksceKernelDeleteThread(g_watch_thread);
		g_watch_thread = -1;
	}

	fail = release_all();
	if (fail > 0) {
		ksceKernelPrintf("[deci4p-unlock] module_stop: %d hook(s) failed to release\n", fail);
		return SCE_KERNEL_STOP_FAIL;
	}
	return SCE_KERNEL_STOP_SUCCESS;
}
