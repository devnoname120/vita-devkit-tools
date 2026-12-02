/*
 * Offline host fixture: exercise deci4p-unlock's pure injected logic on the
 * host, with no DevKit.  Builds with any host C compiler:
 *
 *   cc -I src -Wall -Wextra -Werror -fsanitize=address,undefined tests/test_logic.c -o /tmp/deci4p_unlock_test_logic && /tmp/deci4p_unlock_test_logic
 */

#include <stdint.h>
#include <string.h>
#include <stdio.h>

#include "deci4p_unlock_logic.h"

static int g_fail;
#define CHECK(cond) do { \
	if (!(cond)) { printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); g_fail++; } \
} while (0)

/* Reference encoder mirroring rdrfp_fs.c rdrfpMakeDeviceInfo exactly. */
static uint32_t ref_make_device_info(uint8_t *info, const char *name,
				     uint64_t total, uint64_t free, uint32_t type)
{
	size_t len = strnlen(name, 0x20);
	uint32_t name_size = (uint32_t)len + 1;
	uint32_t size;

	memset(info, 0, 0x24);
	*(uint32_t *)(info + 0x08) = type;
	info[0x0c] = 0; info[0x0d] = 4; info[0x0e] = 0; info[0x0f] = 0;
	memcpy(info + 0x10, &total, 8);
	memcpy(info + 0x18, &free, 8);
	*(uint32_t *)(info + 0x20) = name_size;
	memset(info + 0x24, 0, ((size_t)len + 4) & ~(size_t)3);
	memcpy(info + 0x24, name, name_size);
	size = (name_size + 0x24 + 3) & ~3u;
	*(uint32_t *)(info) = size;
	return size;
}

static void test_access_level_remap(void)
{
	CHECK(rdrfp_remap_access_level(RDRFP_LEVEL_GAME)    == RDRFP_LEVEL_FULL);
	CHECK(rdrfp_remap_access_level(RDRFP_LEVEL_SCE_SYS) == RDRFP_LEVEL_FULL);
	CHECK(rdrfp_remap_access_level(0x00) == 0x00);
	CHECK(rdrfp_remap_access_level(0x10) == 0x10);
	CHECK(rdrfp_remap_access_level(0x80) == 0x80);
	CHECK(rdrfp_remap_access_level(0x7f) == 0x7f);
}

static void test_pid_remap(void)
{
	CHECK(rdrfp_remap_pid(RDRFP_DUMMY_PROCESS_GAME_ID)   == RDRFP_DUMMY_PROCESS_SYSTEM_ID);
	CHECK(rdrfp_remap_pid(RDRFP_DUMMY_PROCESS_SYSTEM_ID) == RDRFP_DUMMY_PROCESS_SYSTEM_ID);
	CHECK(rdrfp_remap_pid(0x1234)                        == 0x1234);
}

static void test_stat_mode_reflection(void)
{
	/* system-only rw (0x6) -> reflects into user rw (0x186) */
	CHECK(rdrfp_fix_stat_mode(0x0006u) == 0x0186u);
	/* system-only ro (0x4) -> reflects into user r (0x104) */
	CHECK(rdrfp_fix_stat_mode(0x0004u) == 0x0104u);
	/* system write only (0x2) -> reflects into user w (0x082) */
	CHECK(rdrfp_fix_stat_mode(0x0002u) == 0x0082u);
	/* already has user bits -> unchanged */
	CHECK(rdrfp_fix_stat_mode(0x2186u) == 0x2186u);
	/* user-only bits -> unchanged */
	CHECK(rdrfp_fix_stat_mode(0x1100u) == 0x1100u);
}

static void test_create_mode_normalization(void)
{
	/* normal user rw -> kernel class 0 (0x0186) */
	CHECK(rdrfp_normalize_create_mode(0x0180u) == 0x0186u);
	/* zero mode -> kernel class 0 (0x0186) */
	CHECK(rdrfp_normalize_create_mode(0x0000u) == 0x0186u);
	/* user read-only -> kernel class 1 (0x10106) */
	CHECK(rdrfp_normalize_create_mode(0x0100u) == 0x10106u);
	/* preserves high bits (e.g. 0xC000 / 0x2000) */
	CHECK(rdrfp_normalize_create_mode(0xC180u) == 0xC186u);
	CHECK(rdrfp_normalize_create_mode(0xC100u) == 0x1C106u);
	/* already has system bits -> unchanged */
	CHECK(rdrfp_normalize_create_mode(0x0006u) == 0x0006u);
	CHECK(rdrfp_normalize_create_mode(0x0004u) == 0x0004u);
	CHECK(rdrfp_normalize_create_mode(0x10106u) == 0x10106u);
	/* raw attribute magic -> unchanged */
	CHECK(rdrfp_normalize_create_mode(0x1000000u) == 0x1000000u);
}

static void test_chstat_mode_normalization(void)
{
	/* Normal file: behaves like create */
	CHECK(rdrfp_normalize_chstat_mode(0x0180u, 0x0186u, 1) == 0x0186u);
	CHECK(rdrfp_normalize_chstat_mode(0x0100u, 0x0186u, 1) == 0x10106u);
	CHECK(rdrfp_normalize_chstat_mode(0x0180u, 0x0000u, 0) == 0x0186u);
	/* System-only file (cur has 0x6/0x4, no 0x180): stays in class 6/7 */
	CHECK(rdrfp_normalize_chstat_mode(0x0180u, 0x0006u, 1) == 0x0006u);
	CHECK(rdrfp_normalize_chstat_mode(0x0100u, 0x0006u, 1) == 0x0004u);
	CHECK(rdrfp_normalize_chstat_mode(0x0180u, 0x0004u, 1) == 0x0006u);
	/* Explicit system bits pass through unchanged */
	CHECK(rdrfp_normalize_chstat_mode(0x0104u, 0x0006u, 1) == 0x0104u);
}

static void test_device_record_parity(void)
{
	const char *names[] = { "ux0:", "Memory Card:", "Vita Card:", "ur0:",
				"gro0:", "uma0:", "imc0:", "xmc0:", "ud0:",
				"pd0:", "vd0:", "sa0:", "sd0:", "vs0:", "os0:", "tm0:",
				"A", "0123456789abcdef0123" };
	for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		uint8_t got[128], ref[128];
		memset(got, 0xAA, sizeof(got));
		memset(ref, 0xAA, sizeof(ref));
		uint64_t total = 0x1122334455667788ull + i;
		uint64_t free  = 0x00000000deadbeefull + i;
		uint32_t gs = rdrfp_build_device_record(got, names[i], total, free, RDRFP_DEV_TYPE);
		uint32_t rs = ref_make_device_info(ref, names[i], total, free, RDRFP_DEV_TYPE);
		CHECK(gs == rs);
		CHECK(gs == rdrfp_device_record_size(names[i]));
		CHECK(memcmp(got, ref, gs) == 0);
		CHECK(*(uint32_t *)(got + 0x00) == gs);
		CHECK(*(uint32_t *)(got + 0x08) == RDRFP_DEV_TYPE);
		CHECK(got[0x0c] == 0 && got[0x0d] == 4 && got[0x0e] == 0 && got[0x0f] == 0);
		CHECK(memcmp(got + 0x10, &total, 8) == 0);
		CHECK(memcmp(got + 0x18, &free, 8) == 0);
		CHECK(*(uint32_t *)(got + 0x20) == strlen(names[i]) + 1);
		CHECK(strcmp((char *)(got + 0x24), names[i]) == 0);
		CHECK((gs & 3u) == 0);
	}
}

static void test_device_list_bounds(void)
{
	uint32_t sz = rdrfp_device_record_size("ux0:");
	CHECK(sz == 0x2Cu); /* 0x24 + 5 = 0x29 -> 0x2C */
	CHECK(rdrfp_can_append_device_record(0x20, 0x20 + sz, "ux0:") == 1);
	CHECK(rdrfp_can_append_device_record(0x20, 0x20 + sz - 1, "ux0:") == 0);
	CHECK(rdrfp_can_append_device_record(RDRFP_PACKET_MAX + 4, RDRFP_PACKET_MAX, "ux0:") == 0);
}

static void test_device_list_assembly(void)
{
	const char *mounted[] = { "ux0:", "Memory Card:", "Vita Card:", "ur0:", "gro0:" };
	uint8_t pkt[512];
	memset(pkt, 0, sizeof(pkt));
	uint32_t size = RDRFP_DEVLIST_RECORDS_OFFSET;
	int count = 0;
	CHECK(RDRFP_DEVLIST_RECORDS_OFFSET == 0x20);
	for (unsigned i = 0; i < sizeof(mounted) / sizeof(mounted[0]); i++) {
		uint32_t before = size;
		CHECK(rdrfp_can_append_device_record(size, sizeof(pkt), mounted[i]));
		size += rdrfp_build_device_record(pkt + size, mounted[i],
						  1000 + i, 500 + i, RDRFP_DEV_TYPE);
		CHECK(*(uint32_t *)(pkt + before) == size - before);
		count++;
	}
	*(uint32_t *)(pkt + 0x18) = 0;
	*(uint32_t *)(pkt + 0x1c) = (uint32_t)count;
	CHECK(count == 5);
	CHECK(*(uint32_t *)(pkt + 0x1c) == 5);
}

static void test_protected_title_cmp(void)
{
	CHECK(rl_is_protected_title_cmp("NPXS19999", "NPXS19999", 10) == 1);
	CHECK(rl_is_protected_title_cmp("PCSA00001", "NPXS19999", 10) == 1);
	CHECK(rl_is_protected_title_cmp("NPXS19999", "NPXS19999", 9)  == 0);
	CHECK(rl_is_protected_title_cmp("NPXS19999", "NPXS10000", 10) == 0);
	CHECK(rl_is_protected_title_cmp(NULL, "NPXS19999", 10)        == 0);
	CHECK(rl_is_protected_title_cmp("NPXS19999", NULL, 10)        == 0);
}

static void encode_movw_movt(uint8_t out[8], uint8_t rd, uint32_t val)
{
	uint16_t lo = (uint16_t)(val & 0xFFFFu);
	uint16_t hi = (uint16_t)(val >> 16);
	uint16_t hw0 = (uint16_t)(0xF240u | (((lo >> 11) & 1u) << 10) | ((lo >> 12) & 0xFu));
	uint16_t hw1 = (uint16_t)((((lo >> 8) & 7u) << 12) | ((uint16_t)(rd & 0xFu) << 8) | (lo & 0xFFu));
	uint16_t hw2 = (uint16_t)(0xF2C0u | (((hi >> 11) & 1u) << 10) | ((hi >> 12) & 0xFu));
	uint16_t hw3 = (uint16_t)((((hi >> 8) & 7u) << 12) | ((uint16_t)(rd & 0xFu) << 8) | (hi & 0xFFu));
	out[0] = (uint8_t)(hw0 & 0xFFu); out[1] = (uint8_t)(hw0 >> 8);
	out[2] = (uint8_t)(hw1 & 0xFFu); out[3] = (uint8_t)(hw1 >> 8);
	out[4] = (uint8_t)(hw2 & 0xFFu); out[5] = (uint8_t)(hw2 >> 8);
	out[6] = (uint8_t)(hw3 & 0xFFu); out[7] = (uint8_t)(hw3 >> 8);
}

static void test_thumb_movw_movt_decode(void)
{
	uint8_t code[8];
	uint32_t out = 0;

	encode_movw_movt(code, 4, 0x81051234u);
	CHECK(rl_decode_thumb_movw_movt(code, 4, &out) == 1);
	CHECK(out == 0x81051234u);
	/* Wrong expected register must fail */
	CHECK(rl_decode_thumb_movw_movt(code, 3, &out) == 0);

	/* Edge value with all imm bits set */
	encode_movw_movt(code, 4, 0xFFFFFFFFu);
	CHECK(rl_decode_thumb_movw_movt(code, 4, &out) == 1);
	CHECK(out == 0xFFFFFFFFu);

	/* Corrupt opcode must fail */
	code[0] = 0x00; code[1] = 0xBF;
	CHECK(rl_decode_thumb_movw_movt(code, 4, &out) == 0);
}

static void test_status_receipt_format(void)
{
	struct rdrfp_mod_status mods[2] = {
		{ "SceDeci4pRDrfp", 0xE09101DFu, RL_STATE_ACTIVE, 18, 18, 1 },
		{ "SceDeci4pLoadp", 0x19E5CFFAu, RL_STATE_FAILED,  0,  5, -1 },
	};
	char buf[512];
	size_t n = rl_format_status_receipt(buf, sizeof(buf), "2.0", mods, 2);
	CHECK(n > 0);
	CHECK(n == strlen(buf));
	CHECK(strstr(buf, "deci4p_unlock 2.0\n") != NULL);
	CHECK(strstr(buf, "SceDeci4pRDrfp state=active nid=0xE09101DF hooks=18/18 layout=1\n") != NULL);
	CHECK(strstr(buf, "SceDeci4pLoadp state=failed nid=0x19E5CFFA hooks=0/5 err=0xFFFFFFFF\n") != NULL);

	/* Truncation safety */
	char tiny[16];
	size_t tn = rl_format_status_receipt(tiny, sizeof(tiny), "2.0", mods, 2);
	CHECK(tn == 15 && tiny[15] == '\0');
}

int main(void)
{
	test_access_level_remap();
	test_pid_remap();
	test_stat_mode_reflection();
	test_create_mode_normalization();
	test_chstat_mode_normalization();
	test_device_record_parity();
	test_device_list_bounds();
	test_device_list_assembly();
	test_protected_title_cmp();
	test_thumb_movw_movt_decode();
	test_status_receipt_format();
	if (g_fail) {
		printf("\n%d CHECK(s) FAILED\n", g_fail);
		return 1;
	}
	printf("all offline logic fixtures passed\n");
	return 0;
}
