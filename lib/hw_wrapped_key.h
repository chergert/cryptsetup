// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Hardware-wrapped inline encryption key helpers
 */

#ifndef _HW_WRAPPED_KEY_H
#define _HW_WRAPPED_KEY_H

#include <stddef.h>
#include <stdint.h>

struct crypt_device;
struct crypt_params_integrity;
struct crypt_params_luks2;
struct volume_key;

#define HW_WRAPPED_KEY_MAX_SIZE 128
#define HW_WRAPPED_INTEGRITY_ALGORITHM "hmac(sha256)"
#define HW_WRAPPED_INTEGRITY_KEY_SIZE 32
#define HW_WRAPPED_INTEGRITY_TAG_SIZE 32
#define HW_WRAPPED_INTEGRITY_SECTOR_SIZE 4096
#define HW_WRAPPED_INTEGRITY_JOURNAL_SIZE (UINT64_C(32) * 1024 * 1024)
#define HW_WRAPPED_INTEGRITY_MODE "internal-hash"

int hw_wrapped_key_generate(struct crypt_device *cd, struct volume_key **vk);
int hw_wrapped_key_import(struct crypt_device *cd, const char *raw_key, size_t raw_key_size,
			  struct volume_key **vk);
int hw_wrapped_key_prepare(struct crypt_device *cd, const struct volume_key *lt_key,
			   struct volume_key **eph_key);
int hw_wrapped_key_derive_secret(struct crypt_device *cd, const struct volume_key *lt_key,
				 char **secret, size_t *secret_size);
int hw_wrapped_key_hkdf_sha256(const char *secret, size_t secret_size,
			       const char *salt, size_t salt_size,
			       const char *info, size_t info_size,
			       char *key, size_t key_size);
int hw_wrapped_key_derive_integrity_key(struct crypt_device *cd,
					const struct volume_key *lt_key,
					const char *uuid,
					struct volume_key **integrity_key);
bool hw_wrapped_integrity_params_valid(const struct crypt_params_luks2 *params);
void hw_wrapped_integrity_params_init(struct crypt_params_integrity *params);
int hw_wrapped_integrity_check_dm_support(struct crypt_device *cd);

#endif
