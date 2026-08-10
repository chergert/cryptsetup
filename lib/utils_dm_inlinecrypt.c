/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "utils_dm_inlinecrypt.h"

#define DM_INLINECRYPT_SECTOR_SIZE_DEFAULT 512U
#define DM_INLINECRYPT_MAX_FEATURES 4U

static int parse_u64(const char *value, uint64_t *ret)
{
	unsigned long long parsed;
	char *end;

	if (!value || !*value || !ret)
		return -EINVAL;
	for (const char *p = value; *p; p++)
		if (!isdigit((unsigned char)*p))
			return -EINVAL;

	errno = 0;
	parsed = strtoull(value, &end, 10);
	if (errno || *end)
		return -EINVAL;

	*ret = parsed;
	return 0;
}

static int parse_u32(const char *value, uint32_t *ret)
{
	uint64_t parsed;
	int r;

	r = parse_u64(value, &parsed);
	if (r < 0 || parsed > UINT32_MAX)
		return -EINVAL;

	*ret = parsed;
	return 0;
}

int dm_inlinecrypt_params_parse(char *params, struct dm_inlinecrypt_params *ret)
{
	struct dm_inlinecrypt_params p = {
		.sector_size = DM_INLINECRYPT_SECTOR_SIZE_DEFAULT,
		.key_type = DM_INLINECRYPT_KEY_RAW,
	};
	char *iv_arg, *next_arg, *offset_arg, *end, *arg;
	bool key_type_seen = false, sector_size_seen = false;
	uint64_t feature_count, possible_iv;
	unsigned int i;
	int r;

	if (!params || !ret)
		return -EINVAL;

	p.cipher = strsep(&params, " ");
	p.key = strsep(&params, " ");
	iv_arg = strsep(&params, " ");
	next_arg = strsep(&params, " ");
	*ret = p; /* Let the caller erase the key even if later parsing fails. */
	if (!p.cipher || !*p.cipher || !p.key || !*p.key ||
	    !iv_arg || !*iv_arg || !next_arg || !*next_arg)
		return -EINVAL;

	/* dm-inlinecrypt 1.0 emitted key_type as an extra positional value:
	 * <cipher> <key> <key_type> <iv_offset> <device> <offset>. */
	if (parse_u64(next_arg, &possible_iv) >= 0) {
		uint64_t legacy_key_type;

		r = parse_u64(iv_arg, &legacy_key_type);
		if (r < 0 || legacy_key_type > 1)
			return -EINVAL;

		p.legacy_key_type = true;
		p.key_type = legacy_key_type ?
			DM_INLINECRYPT_KEY_HW_WRAPPED : DM_INLINECRYPT_KEY_RAW;
		p.iv_offset = possible_iv;
		p.device = strsep(&params, " ");
		if (!p.device || !*p.device)
			return -EINVAL;
	} else {
		r = parse_u64(iv_arg, &p.iv_offset);
		if (r < 0)
			return r;
		p.device = next_arg;
	}

	offset_arg = strsep(&params, " ");
	if (!offset_arg || parse_u64(offset_arg, &p.data_offset) < 0)
		return -EINVAL;

	if (!params) {
		*ret = p;
		return 0;
	}

	errno = 0;
	if (!isdigit((unsigned char)params[0]))
		return -EINVAL;
	feature_count = strtoull(params, &end, 10);
	if (errno || end == params || feature_count > DM_INLINECRYPT_MAX_FEATURES)
		return -EINVAL;
	if (feature_count == 0) {
		if (*end)
			return -EINVAL;
		*ret = p;
		return 0;
	}
	if (*end != ' ' || !end[1])
		return -EINVAL;
	params = end + 1;

	for (i = 0; i < feature_count; i++) {
		char *sector_size;

		if (!params)
			return -EINVAL;
		arg = strsep(&params, " ");
		if (!arg || !*arg)
			return -EINVAL;

		if (!strcmp(arg, "keytype:hw-wrapped")) {
			if (key_type_seen || p.legacy_key_type)
				return -EINVAL;
			p.key_type = DM_INLINECRYPT_KEY_HW_WRAPPED;
			key_type_seen = true;
		} else if (!strcmp(arg, "keytype:raw")) {
			if (key_type_seen || p.legacy_key_type)
				return -EINVAL;
			p.key_type = DM_INLINECRYPT_KEY_RAW;
			key_type_seen = true;
		} else if (!strcmp(arg, "allow_discards")) {
			if (p.allow_discards)
				return -EINVAL;
			p.allow_discards = true;
		} else if (!strcmp(arg, "iv_large_sectors")) {
			if (p.iv_large_sectors)
				return -EINVAL;
			p.iv_large_sectors = true;
		} else if ((sector_size = strstr(arg, "sector_size:")) == arg) {
			if (sector_size_seen || parse_u32(sector_size + strlen("sector_size:"), &p.sector_size) < 0 ||
			    p.sector_size < DM_INLINECRYPT_SECTOR_SIZE_DEFAULT || p.sector_size > 4096 ||
			    (p.sector_size & (p.sector_size - 1)) != 0)
				return -EINVAL;
			sector_size_seen = true;
		} else
			return -EINVAL;
	}
	if (params)
		return -EINVAL;
	if (p.sector_size != DM_INLINECRYPT_SECTOR_SIZE_DEFAULT && !p.iv_large_sectors)
		return -EINVAL;

	*ret = p;
	return 0;
}

int dm_inlinecrypt_params_format(char *buffer, size_t buffer_size,
	const char *cipher, const char *key, uint64_t iv_offset,
	const char *device, uint64_t data_offset, uint32_t sector_size,
	dm_inlinecrypt_key_type key_type, bool allow_discards)
{
	unsigned int feature_count;
	char features[128] = {};
	int n, r;

	if (!buffer || buffer_size == 0 || !cipher || !*cipher || !key || !*key ||
	    !device || !*device || sector_size < DM_INLINECRYPT_SECTOR_SIZE_DEFAULT ||
	    sector_size > 4096 || (sector_size & (sector_size - 1)) != 0 ||
	    (key_type != DM_INLINECRYPT_KEY_RAW && key_type != DM_INLINECRYPT_KEY_HW_WRAPPED))
		return -EINVAL;

	feature_count = (key_type == DM_INLINECRYPT_KEY_HW_WRAPPED) + allow_discards +
		2 * (sector_size != DM_INLINECRYPT_SECTOR_SIZE_DEFAULT);
	if (feature_count) {
		n = snprintf(features, sizeof(features), " %u%s%s", feature_count,
			key_type == DM_INLINECRYPT_KEY_HW_WRAPPED ? " keytype:hw-wrapped" : "",
			allow_discards ? " allow_discards" : "");
		if (n < 0 || (size_t)n >= sizeof(features))
			return -EINVAL;
		if (sector_size != DM_INLINECRYPT_SECTOR_SIZE_DEFAULT) {
			r = snprintf(features + n, sizeof(features) - (size_t)n,
				" sector_size:%u iv_large_sectors", sector_size);
			if (r < 0 || (size_t)r >= sizeof(features) - (size_t)n)
				return -EINVAL;
		}
	}

	r = snprintf(buffer, buffer_size, "%s %s %" PRIu64 " %s %" PRIu64 "%s",
		cipher, key, iv_offset, device, data_offset, features);
	if (r < 0)
		return -EINVAL;
	if ((size_t)r >= buffer_size)
		return -ENOSPC;

	return 0;
}
