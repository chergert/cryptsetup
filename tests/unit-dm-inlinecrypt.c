// SPDX-License-Identifier: GPL-2.0-or-later

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "utils_dm_inlinecrypt.h"

#define ASSERT(expression) do { \
	if (!(expression)) { \
		fprintf(stderr, "Assertion failed at %s:%d: %s\n", __FILE__, __LINE__, #expression); \
		return EXIT_FAILURE; \
	} \
} while (0)

static int test_corrected_roundtrip(void)
{
	struct dm_inlinecrypt_params parsed;
	char params[512];

	ASSERT(dm_inlinecrypt_params_format(params, sizeof(params),
		"aes-xts-plain64", "aabbccdd", 8, "253:0", 16, 4096,
		DM_INLINECRYPT_KEY_HW_WRAPPED, true) == 0);
	ASSERT(!strcmp(params,
		"aes-xts-plain64 aabbccdd 8 253:0 16 4 keytype:hw-wrapped allow_discards sector_size:4096 iv_large_sectors"));
	ASSERT(dm_inlinecrypt_params_parse(params, &parsed) == 0);
	ASSERT(!strcmp(parsed.cipher, "aes-xts-plain64"));
	ASSERT(!strcmp(parsed.key, "aabbccdd"));
	ASSERT(!strcmp(parsed.device, "253:0"));
	ASSERT(parsed.iv_offset == 8);
	ASSERT(parsed.data_offset == 16);
	ASSERT(parsed.sector_size == 4096);
	ASSERT(parsed.key_type == DM_INLINECRYPT_KEY_HW_WRAPPED);
	ASSERT(parsed.allow_discards);
	ASSERT(parsed.iv_large_sectors);
	ASSERT(!parsed.legacy_key_type);

	return EXIT_SUCCESS;
}

static int test_legacy_status(void)
{
	struct dm_inlinecrypt_params parsed;
	char params[] =
		"aes-xts-plain64 aabbccdd 1 8 253:0 16 3 allow_discards sector_size:4096 iv_large_sectors";

	ASSERT(dm_inlinecrypt_params_parse(params, &parsed) == 0);
	ASSERT(parsed.key_type == DM_INLINECRYPT_KEY_HW_WRAPPED);
	ASSERT(parsed.legacy_key_type);
	ASSERT(parsed.iv_offset == 8);
	ASSERT(!strcmp(parsed.device, "253:0"));
	ASSERT(parsed.data_offset == 16);
	ASSERT(parsed.sector_size == 4096);
	ASSERT(parsed.allow_discards);
	ASSERT(parsed.iv_large_sectors);

	return EXIT_SUCCESS;
}

static int test_sector_matrix(void)
{
	static const uint32_t sector_sizes[] = { 512, 1024, 2048, 4096 };
	struct dm_inlinecrypt_params parsed;
	char params[512];
	unsigned int i;

	for (i = 0; i < sizeof(sector_sizes) / sizeof(sector_sizes[0]); i++) {
		bool allow_discards = i % 2;

		ASSERT(dm_inlinecrypt_params_format(params, sizeof(params),
			"aes-xts-plain64", "aabbccdd", 8, "253:0", 16,
			sector_sizes[i], DM_INLINECRYPT_KEY_HW_WRAPPED, allow_discards) == 0);
		ASSERT(dm_inlinecrypt_params_parse(params, &parsed) == 0);
		ASSERT(parsed.iv_offset == 8);
		ASSERT(parsed.data_offset == 16);
		ASSERT(parsed.sector_size == sector_sizes[i]);
		ASSERT(parsed.key_type == DM_INLINECRYPT_KEY_HW_WRAPPED);
		ASSERT(parsed.allow_discards == allow_discards);
		ASSERT(parsed.iv_large_sectors == (sector_sizes[i] != 512));
	}

	return EXIT_SUCCESS;
}

static int test_invalid_params(void)
{
	static const char *const invalid[] = {
		"aes-xts-plain64 aabb 0 253:0",
		"aes-xts-plain64 aabb 2 8 253:0 16",
		"aes-xts-plain64 aabb 8 253:0 16 1 unknown",
		"aes-xts-plain64 aabb 8 253:0 16 2 allow_discards",
		"aes-xts-plain64 aabb 8 253:0 16 1 sector_size:4096junk",
		"aes-xts-plain64 aabb -8 253:0 16",
		"aes-xts-plain64 aabb 8 253:0 -16",
		"aes-xts-plain64 aabb 8 253:0 16 1 sector_size:4096",
		"aes-xts-plain64 aabb 8 253:0 16 2 sector_size:768 iv_large_sectors",
		"aes-xts-plain64 aabb 8 253:0 16 2 keytype:raw keytype:hw-wrapped",
		"aes-xts-plain64 aabb 1 8 253:0 16 1 keytype:hw-wrapped",
	};
	struct dm_inlinecrypt_params parsed;
	char params[256], tiny[8];
	unsigned int i;

	for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
		ASSERT(strlen(invalid[i]) < sizeof(params));
		strcpy(params, invalid[i]);
		ASSERT(dm_inlinecrypt_params_parse(params, &parsed) == -EINVAL);
	}

	ASSERT(dm_inlinecrypt_params_format(tiny, sizeof(tiny),
		"aes-xts-plain64", "aabb", 0, "253:0", 0, 512,
		DM_INLINECRYPT_KEY_RAW, false) == -ENOSPC);

	return EXIT_SUCCESS;
}

int main(void)
{
	if (test_corrected_roundtrip() || test_legacy_status() || test_sector_matrix() ||
	    test_invalid_params())
		return EXIT_FAILURE;

	puts("dm-inlinecrypt formatter/parser tests: [OK]");
	return EXIT_SUCCESS;
}
