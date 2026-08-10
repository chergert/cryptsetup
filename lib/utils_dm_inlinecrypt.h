/* SPDX-License-Identifier: LGPL-2.1-or-later */

#ifndef UTILS_DM_INLINECRYPT_H
#define UTILS_DM_INLINECRYPT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
	DM_INLINECRYPT_KEY_RAW,
	DM_INLINECRYPT_KEY_HW_WRAPPED,
} dm_inlinecrypt_key_type;

struct dm_inlinecrypt_params {
	char *cipher;
	char *key;
	char *device;
	uint64_t iv_offset;
	uint64_t data_offset;
	uint32_t sector_size;
	dm_inlinecrypt_key_type key_type;
	bool allow_discards;
	bool iv_large_sectors;
	bool legacy_key_type;
};

int dm_inlinecrypt_params_parse(char *params, struct dm_inlinecrypt_params *ret);
int dm_inlinecrypt_params_format(char *buffer, size_t buffer_size,
	const char *cipher, const char *key, uint64_t iv_offset,
	const char *device, uint64_t data_offset, uint32_t sector_size,
	dm_inlinecrypt_key_type key_type, bool allow_discards);

#endif /* UTILS_DM_INLINECRYPT_H */
