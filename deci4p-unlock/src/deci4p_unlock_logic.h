/*
 * deci4p_unlock_logic.h - the pure, freestanding decisions deci4p-unlock
 * (formerly rdrfp-unlock) injects into SceDeci4pRDrfp and the other DECI4p
 * kernel modules, with no kernel dependencies so they can be exercised by
 * offline host fixtures (tests/test_logic.c, tests/test_loader.c).  main.c
 * includes this and the hooks call straight into it; the tests include it and
 * assert on it, so the two can never drift.
 */

#ifndef DECI4P_UNLOCK_LOGIC_H
#define DECI4P_UNLOCK_LOGIC_H

#include <stdint.h>
#include <stddef.h>

/* ---- dummy process ids and access levels (sysmem/uid_guid.h, acmgr) ---- */
#define RDRFP_DUMMY_PROCESS_GAME_ID    0x10013
#define RDRFP_DUMMY_PROCESS_SYSTEM_ID  0x10015
#define RDRFP_LEVEL_GAME               0x20   /* beginIo() non-elevated */
#define RDRFP_LEVEL_SCE_SYS            0x40   /* beginIo() elevated     */
#define RDRFP_LEVEL_FULL               0x80   /* full FS access (acmgr) */

/* ---- IO mode bits (acmgr_fatfs_attr.c, iofilemgr) ---- */
#define RDRFP_STM_RU                   0x0100u /* SCE_STM_RU (user read)     */
#define RDRFP_STM_WU                   0x0080u /* SCE_STM_WU (user write)    */
#define RDRFP_STM_RS                   0x0004u /* IO_STM_RS  (system read)   */
#define RDRFP_STM_WS                   0x0002u /* IO_STM_WS  (system write)  */
#define RDRFP_STM_FATFS_KERNEL_MASK    0x10186u
#define RDRFP_STM_RAW_ATTR_MAGIC       0x1000000u

/* ---- GET_DEVICE_LIST / DEVICE_NOTIFY wire shapes ---- */
#define RDRFP_HEADER_SIZE              0x18u  /* sizeof(RdrfpHeader)             */
#define RDRFP_DEVLIST_RECORDS_OFFSET   (RDRFP_HEADER_SIZE + 8u) /* +{res,cnt}   */
#define RDRFP_DEVNOTIFY_INFO_OFFSET    (RDRFP_HEADER_SIZE + 4u) /* +{mounted}   */
#define RDRFP_DEV_TYPE                 10u
#define RDRFP_DEVINFO_NAME_OFFSET      0x24u  /* offsetof(RdrfpDeviceInfo, name) */
#define RDRFP_PACKET_MAX               0x10000u
#define RDRFP_TYPE_DEVICE_NOTIFY       0x40u

/* ---- tiny freestanding mem / string helpers ---- */
static inline void rl_memset(void *d, int c, size_t n)
{
	uint8_t *p = (uint8_t *)d;
	while (n--)
		*p++ = (uint8_t)c;
}

static inline void rl_memcpy(void *d, const void *s, size_t n)
{
	uint8_t *p = (uint8_t *)d;
	const uint8_t *q = (const uint8_t *)s;
	while (n--)
		*p++ = *q++;
}

static inline size_t rl_strnlen(const char *s, size_t max)
{
	size_t n = 0;
	while (n < max && s[n])
		n++;
	return n;
}

static inline int rl_strncmp(const char *a, const char *b, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		unsigned char ca = (unsigned char)a[i];
		unsigned char cb = (unsigned char)b[i];
		if (ca != cb)
			return (int)ca - (int)cb;
		if (ca == 0)
			return 0;
	}
	return 0;
}

/*
 * Item 1: raise RDRFP's own file I/O to full-access privilege.  Only the
 * known beginIo() begin-values are remapped; endIo()'s restores pass the
 * thread's saved baseline (never 0x20/0x40) and flow through unchanged.
 */
static inline int rdrfp_remap_access_level(int permission)
{
	if (permission == RDRFP_LEVEL_GAME || permission == RDRFP_LEVEL_SCE_SYS)
		return RDRFP_LEVEL_FULL;
	return permission;
}

/* Item 1: run the I/O as the system dummy process (game -> system). */
static inline int rdrfp_remap_pid(int pid)
{
	if (pid == RDRFP_DUMMY_PROCESS_GAME_ID)
		return RDRFP_DUMMY_PROCESS_SYSTEM_ID;
	return pid;
}

/*
 * Stat/readdir mode reflection: RDRFP maps only user bits (SCE_STM_RU 0x100 /
 * SCE_STM_WU 0x080) to wire IRUSR/IWUSR.  System-only files on ur0:/os0:/vs0:
 * carry IO_STM_RS (0x004) / IO_STM_WS (0x002) with user bits clear, so reflect
 * them into RU/WU for RDRFP's callers.
 */
static inline uint32_t rdrfp_fix_stat_mode(uint32_t mode)
{
	if (mode & RDRFP_STM_RS)
		mode |= RDRFP_STM_RU;
	if (mode & RDRFP_STM_WS)
		mode |= RDRFP_STM_WU;
	return mode;
}

/*
 * Create/mkdir mode normalization at thread access level 0x80:
 * acmgr_fatfs_attr.c switches from fatfsUserModes ({0x180, 0x100}) to
 * fatfsKernelModes (all requiring IO_STM_RS=0x004).  RDRFP passes user-only
 * modes (masked with 0xc180), which would fail with EINVAL at level 0x80.
 * Map user-only modes to the matching fatfsKernelModes class:
 *   read-only (RU set, WU clear) -> class 1 (0x10106)
 *   writable or zero             -> class 0 (0x00186)
 * Modes that already carry system bits (mode & 0x6) or the raw 0x1000000
 * sentinel pass through untouched.
 */
static inline uint32_t rdrfp_normalize_create_mode(uint32_t mode)
{
	uint32_t hi;
	if (mode == RDRFP_STM_RAW_ATTR_MAGIC || (mode & (RDRFP_STM_RS | RDRFP_STM_WS)) != 0)
		return mode;
	hi = mode & ~RDRFP_STM_FATFS_KERNEL_MASK;
	if ((mode & (RDRFP_STM_RU | RDRFP_STM_WU)) == RDRFP_STM_RU)
		return hi | 0x10106u;
	return hi | 0x00186u;
}

/*
 * Chstat (SCE_CST_MODE) normalization at thread access level 0x80:
 * Preserve system-only FAT attribute classes (class 6 = 0x0006, class 7 = 0x0004)
 * when the existing file is system-only ((cur_mode & 0x180) == 0 && (cur_mode & 0x6) != 0);
 * otherwise normalize identically to create/mkdir (0x00186 / 0x10106).
 */
static inline uint32_t rdrfp_normalize_chstat_mode(uint32_t mode,
						   uint32_t cur_mode,
						   int has_cur)
{
	uint32_t hi;
	int readonly;

	if (mode == RDRFP_STM_RAW_ATTR_MAGIC || (mode & (RDRFP_STM_RS | RDRFP_STM_WS)) != 0)
		return mode;
	hi = mode & ~RDRFP_STM_FATFS_KERNEL_MASK;
	readonly = ((mode & (RDRFP_STM_RU | RDRFP_STM_WU)) == RDRFP_STM_RU);
	if (has_cur && (cur_mode & (RDRFP_STM_RU | RDRFP_STM_WU)) == 0 &&
	    (cur_mode & (RDRFP_STM_RS | RDRFP_STM_WS)) != 0)
		return hi | (readonly ? 0x00004u : 0x00006u);
	return hi | (readonly ? 0x10106u : 0x00186u);
}

/* Padded byte size of one RdrfpDeviceInfo record for `name`. */
static inline uint32_t rdrfp_device_record_size(const char *name)
{
	uint32_t name_size = (uint32_t)rl_strnlen(name, 0x20) + 1u;
	return (name_size + RDRFP_DEVINFO_NAME_OFFSET + 3u) & ~3u;
}

/* Guard against overflowing the packet buffer when appending a device record. */
static inline int rdrfp_can_append_device_record(size_t cur_size, size_t max_size,
						 const char *name)
{
	uint32_t rec_size = rdrfp_device_record_size(name);
	if (cur_size > max_size)
		return 0;
	return (max_size - cur_size) >= (size_t)rec_size;
}

/*
 * Item 3: append one RdrfpDeviceInfo record, byte-for-byte as the native
 * rdrfpMakeDeviceInfo (rdrfp_fs.c) would.  Returns the padded record size.
 *
 *   0x00 u32 size     0x04 u32 reserved  0x08 u32 type
 *   0x0c u8 attr[4] = {0,4,0,0}
 *   0x10 u64 total    0x18 u64 free      0x20 u32 nameSize  0x24 char name[]
 */
static inline uint32_t rdrfp_build_device_record(uint8_t *dst, const char *name,
						 uint64_t total, uint64_t free,
						 uint32_t type)
{
	uint32_t name_len = (uint32_t)rl_strnlen(name, 0x20);
	uint32_t name_size = name_len + 1u;
	uint32_t size;

	*(uint32_t *)(dst + 0x00) = 0;
	*(uint32_t *)(dst + 0x04) = 0;
	*(uint32_t *)(dst + 0x08) = type;
	dst[0x0c] = 0; dst[0x0d] = 4; dst[0x0e] = 0; dst[0x0f] = 0;
	rl_memcpy(dst + 0x10, &total, 8);
	rl_memcpy(dst + 0x18, &free, 8);
	*(uint32_t *)(dst + 0x20) = name_size;
	rl_memset(dst + 0x24, 0, (name_len + 4u) & ~3u);
	rl_memcpy(dst + 0x24, name, name_size);

	size = (name_size + RDRFP_DEVINFO_NAME_OFFSET + 3u) & ~3u;
	*(uint32_t *)(dst + 0x00) = size;
	return size;
}

/*
 * LOADP NPXS19999 protection check: loadpLaunchAppCmd and loadpKillAppCmd both
 * call imported strncmp(titleId, "NPXS19999", 10).  Detect that exact call so
 * the hook can return non-zero without disturbing any other strncmp in LOADP.
 */
static inline int rl_is_protected_title_cmp(const char *s1, const char *s2, size_t n)
{
	static const char k_protected[] = "NPXS19999";
	if (!s1 || !s2 || n != 10)
		return 0;
	return rl_strncmp(s2, k_protected, 10) == 0;
}

/*
 * Decode a Thumb-2 MOVW Rd, #imm16 followed immediately by MOVT Rd, #imm16
 * (8 bytes at `code`, two 16-bit halfwords per instruction).
 * Returns 1 on match with the decoded 32-bit value in `*out`, 0 otherwise.
 */
static inline int rl_decode_thumb_movw_movt(const uint8_t *code, uint8_t expected_rd,
					    uint32_t *out)
{
	uint16_t hw0, hw1, hw2, hw3;
	uint32_t lo, hi;
	uint8_t rd0, rd1;

	if (!code || !out)
		return 0;

	hw0 = (uint16_t)((uint16_t)code[0] | ((uint16_t)code[1] << 8));
	hw1 = (uint16_t)((uint16_t)code[2] | ((uint16_t)code[3] << 8));
	hw2 = (uint16_t)((uint16_t)code[4] | ((uint16_t)code[5] << 8));
	hw3 = (uint16_t)((uint16_t)code[6] | ((uint16_t)code[7] << 8));

	/* MOVW: hw0 = 11110 i 100100 imm4, hw1 = 0 imm3 Rd imm8 */
	if ((hw0 & 0xFBF0u) != 0xF240u || (hw1 & 0x8000u) != 0)
		return 0;
	/* MOVT: hw2 = 11110 i 101100 imm4, hw3 = 0 imm3 Rd imm8 */
	if ((hw2 & 0xFBF0u) != 0xF2C0u || (hw3 & 0x8000u) != 0)
		return 0;

	rd0 = (uint8_t)((hw1 >> 8) & 0xFu);
	rd1 = (uint8_t)((hw3 >> 8) & 0xFu);
	if (rd0 != expected_rd || rd1 != expected_rd)
		return 0;

	lo = (((uint32_t)(hw0 & 0x000Fu)) << 12) |
	     (((uint32_t)((hw0 >> 10) & 0x1u)) << 11) |
	     (((uint32_t)((hw1 >> 12) & 0x7u)) << 8) |
	     ((uint32_t)(hw1 & 0x00FFu));
	hi = (((uint32_t)(hw2 & 0x000Fu)) << 12) |
	     (((uint32_t)((hw2 >> 10) & 0x1u)) << 11) |
	     (((uint32_t)((hw3 >> 12) & 0x7u)) << 8) |
	     ((uint32_t)(hw3 & 0x00FFu));

	*out = (hi << 16) | lo;
	return 1;
}

/* ---- status receipt formatting (freestanding, no printf/div64) ---- */
enum rdrfp_mod_state {
	RL_STATE_ABSENT      = 0,
	RL_STATE_UNKNOWN_NID = 1,
	RL_STATE_PARTIAL     = 2,
	RL_STATE_ACTIVE      = 3,
	RL_STATE_FAILED      = 4,
};

struct rdrfp_mod_status {
	const char *name;
	uint32_t    module_nid;
	int         state;
	uint32_t    hooks_ok;
	uint32_t    hooks_total;
	int         detail; /* layout index or last error code */
};

static inline size_t rl_buf_append_str(char *buf, size_t cap, size_t pos, const char *s)
{
	while (s && *s && pos + 1 < cap)
		buf[pos++] = *s++;
	return pos;
}

static inline size_t rl_buf_append_hex32(char *buf, size_t cap, size_t pos, uint32_t v)
{
	static const char hex[] = "0123456789ABCDEF";
	pos = rl_buf_append_str(buf, cap, pos, "0x");
	for (int shift = 28; shift >= 0; shift -= 4) {
		if (pos + 1 < cap)
			buf[pos++] = hex[(v >> shift) & 0xFu];
	}
	return pos;
}

static inline size_t rl_buf_append_u32(char *buf, size_t cap, size_t pos, uint32_t v)
{
	char tmp[12];
	int n = 0;
	if (v == 0) {
		if (pos + 1 < cap)
			buf[pos++] = '0';
		return pos;
	}
	while (v > 0 && n < 12) {
		tmp[n++] = (char)('0' + (v % 10u));
		v /= 10u;
	}
	while (n-- > 0 && pos + 1 < cap)
		buf[pos++] = tmp[n];
	return pos;
}

static inline const char *rl_state_name(int state)
{
	switch (state) {
	case RL_STATE_ABSENT:      return "absent";
	case RL_STATE_UNKNOWN_NID: return "unknown_nid";
	case RL_STATE_PARTIAL:     return "partial";
	case RL_STATE_ACTIVE:      return "active";
	case RL_STATE_FAILED:      return "failed";
	default:                   return "unknown";
	}
}

/*
 * Format a compact plain-text status receipt for ur0:tai/deci4p_unlock.status.
 * Returns the number of bytes written (excluding NUL).  Always NUL-terminates
 * when cap > 0.
 */
static inline size_t rl_format_status_receipt(char *buf, size_t cap,
					      const char *version,
					      const struct rdrfp_mod_status *mods,
					      size_t count)
{
	size_t pos = 0;
	if (!buf || cap == 0)
		return 0;

	pos = rl_buf_append_str(buf, cap, pos, "deci4p_unlock ");
	pos = rl_buf_append_str(buf, cap, pos, version ? version : "2.0");
	pos = rl_buf_append_str(buf, cap, pos, "\n");

	for (size_t i = 0; i < count; i++) {
		pos = rl_buf_append_str(buf, cap, pos, mods[i].name ? mods[i].name : "?");
		pos = rl_buf_append_str(buf, cap, pos, " state=");
		pos = rl_buf_append_str(buf, cap, pos, rl_state_name(mods[i].state));
		pos = rl_buf_append_str(buf, cap, pos, " nid=");
		pos = rl_buf_append_hex32(buf, cap, pos, mods[i].module_nid);
		pos = rl_buf_append_str(buf, cap, pos, " hooks=");
		pos = rl_buf_append_u32(buf, cap, pos, mods[i].hooks_ok);
		pos = rl_buf_append_str(buf, cap, pos, "/");
		pos = rl_buf_append_u32(buf, cap, pos, mods[i].hooks_total);
		if (mods[i].detail < 0) {
			pos = rl_buf_append_str(buf, cap, pos, " err=");
			pos = rl_buf_append_hex32(buf, cap, pos, (uint32_t)mods[i].detail);
		} else if (mods[i].detail > 0) {
			pos = rl_buf_append_str(buf, cap, pos, " layout=");
			pos = rl_buf_append_u32(buf, cap, pos, (uint32_t)mods[i].detail);
		}
		pos = rl_buf_append_str(buf, cap, pos, "\n");
	}
	buf[pos] = '\0';
	return pos;
}

#endif /* DECI4P_UNLOCK_LOGIC_H */
