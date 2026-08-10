// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Hardware-wrapped inline encryption key helpers
 */

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <uuid/uuid.h>

#include "internal.h"
#include "hw_wrapped_key.h"

#define HW_WRAPPED_INTEGRITY_INFO "cryptsetup dm-integrity internal-hmac v1"

struct crypt_blk_crypto_import_key_arg {
	uint64_t raw_key_ptr;
	uint64_t raw_key_size;
	uint64_t lt_key_ptr;
	uint64_t lt_key_size;
	uint64_t reserved[4];
};

struct crypt_blk_crypto_generate_key_arg {
	uint64_t lt_key_ptr;
	uint64_t lt_key_size;
	uint64_t reserved[4];
};

struct crypt_blk_crypto_prepare_key_arg {
	uint64_t lt_key_ptr;
	uint64_t lt_key_size;
	uint64_t eph_key_ptr;
	uint64_t eph_key_size;
	uint64_t reserved[4];
};

struct crypt_blk_crypto_derive_sw_secret_arg {
	uint64_t lt_key_ptr;
	uint64_t lt_key_size;
	uint64_t sw_secret_ptr;
	uint64_t sw_secret_size;
	uint64_t reserved[4];
};

#ifndef BLKCRYPTOIMPORTKEY
#define BLKCRYPTOIMPORTKEY _IOWR(0x12, 137, struct crypt_blk_crypto_import_key_arg)
#endif
#ifndef BLKCRYPTOGENERATEKEY
#define BLKCRYPTOGENERATEKEY _IOWR(0x12, 138, struct crypt_blk_crypto_generate_key_arg)
#endif
#ifndef BLKCRYPTOPREPAREKEY
#define BLKCRYPTOPREPAREKEY _IOWR(0x12, 139, struct crypt_blk_crypto_prepare_key_arg)
#endif
#ifndef BLKCRYPTODERIVESECRET
#define BLKCRYPTODERIVESECRET _IOWR(0x12, 140, struct crypt_blk_crypto_derive_sw_secret_arg)
#endif

static int hw_wrapped_key_ioctl(struct crypt_device *cd, unsigned long request, void *arg)
{
	int fd, r;

	fd = device_open(cd, crypt_data_device(cd), O_RDWR);
	if (fd < 0)
		return fd;

	r = ioctl(fd, request, arg);
	if (r < 0)
		return errno == ENOTTY ? -EOPNOTSUPP : -errno;

	return 0;
}

static int alloc_wrapped_key(const char *key, uint64_t key_size, volume_key_type type,
			     struct volume_key **ret_key)
{
	struct volume_key *vk;

	if (!key_size || key_size > HW_WRAPPED_KEY_MAX_SIZE)
		return -EINVAL;

	vk = crypt_alloc_volume_key_typed((size_t)key_size, key, type);
	if (!vk)
		return -ENOMEM;

	*ret_key = vk;
	return 0;
}

int hw_wrapped_key_generate(struct crypt_device *cd, struct volume_key **ret_key)
{
	struct crypt_blk_crypto_generate_key_arg arg = {};
	char *key;
	int r;

	if (!cd || !ret_key)
		return -EINVAL;
	*ret_key = NULL;

	key = crypt_safe_alloc(HW_WRAPPED_KEY_MAX_SIZE);
	if (!key)
		return -ENOMEM;

	arg.lt_key_ptr = (uintptr_t)key;
	arg.lt_key_size = HW_WRAPPED_KEY_MAX_SIZE;

	r = hw_wrapped_key_ioctl(cd, BLKCRYPTOGENERATEKEY, &arg);
	if (!r)
		r = alloc_wrapped_key(key, arg.lt_key_size, VOLUME_KEY_HW_WRAPPED_LONG_TERM,
				      ret_key);

	crypt_safe_free(key);
	return r;
}

int hw_wrapped_key_import(struct crypt_device *cd, const char *raw_key, size_t raw_key_size,
			  struct volume_key **ret_key)
{
	struct crypt_blk_crypto_import_key_arg arg = {};
	char *key;
	int r;

	if (!cd || !raw_key || !raw_key_size || !ret_key)
		return -EINVAL;
	*ret_key = NULL;

	key = crypt_safe_alloc(HW_WRAPPED_KEY_MAX_SIZE);
	if (!key)
		return -ENOMEM;

	arg.raw_key_ptr = (uintptr_t)raw_key;
	arg.raw_key_size = raw_key_size;
	arg.lt_key_ptr = (uintptr_t)key;
	arg.lt_key_size = HW_WRAPPED_KEY_MAX_SIZE;

	r = hw_wrapped_key_ioctl(cd, BLKCRYPTOIMPORTKEY, &arg);
	if (!r)
		r = alloc_wrapped_key(key, arg.lt_key_size, VOLUME_KEY_HW_WRAPPED_LONG_TERM,
				      ret_key);

	crypt_safe_free(key);
	return r;
}

int hw_wrapped_key_prepare(struct crypt_device *cd, const struct volume_key *lt_key,
			   struct volume_key **ret_key)
{
	struct crypt_blk_crypto_prepare_key_arg arg = {};
	char *key;
	int r;

	if (!cd || !lt_key || !ret_key ||
	    crypt_volume_key_get_type(lt_key) != VOLUME_KEY_HW_WRAPPED_LONG_TERM)
		return -EINVAL;
	*ret_key = NULL;

	key = crypt_safe_alloc(HW_WRAPPED_KEY_MAX_SIZE);
	if (!key)
		return -ENOMEM;

	arg.lt_key_ptr = (uintptr_t)crypt_volume_key_get_key(lt_key);
	arg.lt_key_size = crypt_volume_key_length(lt_key);
	arg.eph_key_ptr = (uintptr_t)key;
	arg.eph_key_size = HW_WRAPPED_KEY_MAX_SIZE;

	r = hw_wrapped_key_ioctl(cd, BLKCRYPTOPREPAREKEY, &arg);
	if (!r)
		r = alloc_wrapped_key(key, arg.eph_key_size, VOLUME_KEY_HW_WRAPPED_EPHEMERAL,
				      ret_key);

	crypt_safe_free(key);
	return r;
}

int hw_wrapped_key_derive_secret(struct crypt_device *cd, const struct volume_key *lt_key,
				 char **ret_secret, size_t *ret_secret_size)
{
	struct crypt_blk_crypto_derive_sw_secret_arg arg = {};
	char *secret;
	int r;

	if (!cd || !lt_key || !ret_secret || !ret_secret_size ||
	    crypt_volume_key_get_type(lt_key) != VOLUME_KEY_HW_WRAPPED_LONG_TERM ||
	    !crypt_volume_key_length(lt_key) ||
	    crypt_volume_key_length(lt_key) > HW_WRAPPED_KEY_MAX_SIZE)
		return -EINVAL;

	*ret_secret = NULL;
	*ret_secret_size = 0;

	secret = crypt_safe_alloc(CRYPT_HW_WRAPPED_KEY_SW_SECRET_SIZE);
	if (!secret)
		return -ENOMEM;

	arg.lt_key_ptr = (uintptr_t)crypt_volume_key_get_key(lt_key);
	arg.lt_key_size = crypt_volume_key_length(lt_key);
	arg.sw_secret_ptr = (uintptr_t)secret;
	arg.sw_secret_size = CRYPT_HW_WRAPPED_KEY_SW_SECRET_SIZE;

	r = hw_wrapped_key_ioctl(cd, BLKCRYPTODERIVESECRET, &arg);
	if (!r && arg.sw_secret_size != CRYPT_HW_WRAPPED_KEY_SW_SECRET_SIZE)
		r = -EINVAL;
	if (r) {
		crypt_safe_free(secret);
		return r;
	}

	*ret_secret = secret;
	*ret_secret_size = arg.sw_secret_size;
	return 0;
}

int hw_wrapped_key_hkdf_sha256(const char *secret, size_t secret_size,
			       const char *salt, size_t salt_size,
			       const char *info, size_t info_size,
			       char *key, size_t key_size)
{
	if (key_size > HW_WRAPPED_INTEGRITY_KEY_SIZE)
		return -EINVAL;

	return crypt_hkdf("sha256", secret, secret_size, salt, salt_size,
			  info, info_size, key, key_size);
}

int hw_wrapped_key_derive_integrity_key(struct crypt_device *cd,
					const struct volume_key *lt_key,
					const char *uuid,
					struct volume_key **integrity_key)
{
	char key[HW_WRAPPED_INTEGRITY_KEY_SIZE], *secret = NULL;
	size_t secret_size = 0;
	uuid_t uuid_bin;
	int r;

	if (!cd || !lt_key || !uuid || !integrity_key || uuid_parse(uuid, uuid_bin) < 0)
		return -EINVAL;
	*integrity_key = NULL;

	log_dbg(cd, "Deriving hardware-wrapped integrity key for UUID %s.", uuid);
	r = hw_wrapped_key_derive_secret(cd, lt_key, &secret, &secret_size);
	if (r < 0) {
		log_dbg(cd, "Hardware-wrapped software secret derivation failed with %d.", r);
		return r;
	}

	r = hw_wrapped_key_hkdf_sha256(secret, secret_size,
					  (const char *)uuid_bin, sizeof(uuid_bin),
					  HW_WRAPPED_INTEGRITY_INFO,
					  sizeof(HW_WRAPPED_INTEGRITY_INFO) - 1,
					  key, sizeof(key));
	crypt_safe_free(secret);
	if (r < 0)
		log_dbg(cd, "Hardware-wrapped integrity HKDF failed with %d.", r);
	if (!r) {
		*integrity_key = crypt_alloc_volume_key(sizeof(key), key);
		if (!*integrity_key)
			r = -ENOMEM;
	}

	crypt_backend_memzero(key, sizeof(key));
	return r;
}

bool hw_wrapped_integrity_params_valid(const struct crypt_params_luks2 *params)
{
	const struct crypt_params_integrity *ip;

	if (!params || !params->integrity ||
	    strcmp(params->integrity, HW_WRAPPED_INTEGRITY_ALGORITHM) ||
	    params->sector_size != HW_WRAPPED_INTEGRITY_SECTOR_SIZE ||
	    !(ip = params->integrity_params))
		return false;

	return ip->journal_size == HW_WRAPPED_INTEGRITY_JOURNAL_SIZE &&
	       !ip->journal_watermark && !ip->journal_commit_time &&
	       !ip->interleave_sectors && !ip->buffer_sectors &&
	       ip->tag_size == HW_WRAPPED_INTEGRITY_TAG_SIZE &&
	       ip->sector_size == HW_WRAPPED_INTEGRITY_SECTOR_SIZE &&
	       ip->integrity && !strcmp(ip->integrity, HW_WRAPPED_INTEGRITY_ALGORITHM) &&
	       ip->integrity_key_size == HW_WRAPPED_INTEGRITY_KEY_SIZE &&
	       !ip->journal_integrity && !ip->journal_integrity_key &&
	       !ip->journal_integrity_key_size && !ip->journal_crypt &&
	       !ip->journal_crypt_key && !ip->journal_crypt_key_size;
}

void hw_wrapped_integrity_params_init(struct crypt_params_integrity *params)
{
	assert(params);

	memset(params, 0, sizeof(*params));
	params->journal_size = HW_WRAPPED_INTEGRITY_JOURNAL_SIZE;
	params->tag_size = HW_WRAPPED_INTEGRITY_TAG_SIZE;
	params->sector_size = HW_WRAPPED_INTEGRITY_SECTOR_SIZE;
	params->integrity = HW_WRAPPED_INTEGRITY_ALGORITHM;
	params->integrity_key_size = HW_WRAPPED_INTEGRITY_KEY_SIZE;
}

int hw_wrapped_integrity_check_dm_support(struct crypt_device *cd)
{
	const uint64_t integrity_required = DM_INTEGRITY_SUPPORTED |
		DM_INTEGRITY_FIX_PADDING_SUPPORTED | DM_INTEGRITY_FIX_HMAC_SUPPORTED |
		DM_INTEGRITY_DISCARDS_SUPPORTED | DM_INTEGRITY_KEY_WIPE_SUPPORTED |
		DM_SECTOR_SIZE_SUPPORTED;
	const uint64_t inlinecrypt_required = DM_INLINECRYPT_SUPPORTED |
		DM_INLINECRYPT_KEY_WIPE_SUPPORTED;
	uint64_t flags;

	if (dm_flags(cd, DM_INTEGRITY, &flags) ||
	    (flags & integrity_required) != integrity_required)
		return -ENOTSUP;
	if (dm_flags(cd, DM_INLINECRYPT, &flags) ||
	    (flags & inlinecrypt_required) != inlinecrypt_required)
		return -ENOTSUP;

	return 0;
}
