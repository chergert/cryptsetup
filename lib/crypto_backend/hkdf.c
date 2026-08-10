// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * RFC 5869 HKDF using the selected cryptsetup crypto backend.
 */

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "crypto_backend.h"

int crypt_hkdf(const char *hash, const char *secret, size_t secret_size,
	       const char *salt, size_t salt_size,
	       const char *info, size_t info_size,
	       char *key, size_t key_size)
{
	struct crypt_hmac *hmac = NULL;
	char *prk = NULL, *block = NULL, *zero_salt = NULL;
	size_t copied = 0, copy_size;
	unsigned int i, blocks;
	int hash_size, r = -EINVAL;
	uint8_t counter;

	if (!hash || !secret || !secret_size || (!salt && salt_size) ||
	    (!info && info_size) || !key || !key_size)
		return -EINVAL;

	hash_size = crypt_hmac_size(hash);
	if (hash_size <= 0 || key_size > (size_t)hash_size * UINT8_MAX) {
		crypt_backend_memzero(key, key_size);
		return -EINVAL;
	}

	prk = calloc(1, hash_size);
	block = calloc(1, hash_size);
	if (!prk || !block) {
		r = -ENOMEM;
		goto out;
	}

	if (!salt) {
		zero_salt = calloc(1, hash_size);
		if (!zero_salt) {
			r = -ENOMEM;
			goto out;
		}
		salt = zero_salt;
		salt_size = hash_size;
	}

	r = crypt_hmac_init(&hmac, hash, salt, salt_size);
	if (r < 0)
		goto out;
	r = crypt_hmac_write(hmac, secret, secret_size);
	if (r < 0)
		goto out;
	r = crypt_hmac_final(hmac, prk, hash_size);
	crypt_hmac_destroy(hmac);
	hmac = NULL;
	if (r < 0)
		goto out;

	blocks = (key_size + hash_size - 1) / hash_size;
	for (i = 1; i <= blocks; i++) {
		counter = i;
		r = crypt_hmac_init(&hmac, hash, prk, hash_size);
		if (r < 0)
			goto out;
		if (i > 1 && (r = crypt_hmac_write(hmac, block, hash_size)) < 0)
			goto out;
		if (info_size && (r = crypt_hmac_write(hmac, info, info_size)) < 0)
			goto out;
		if ((r = crypt_hmac_write(hmac, (const char *)&counter, sizeof(counter))) < 0)
			goto out;
		if ((r = crypt_hmac_final(hmac, block, hash_size)) < 0)
			goto out;
		crypt_hmac_destroy(hmac);
		hmac = NULL;

		copy_size = key_size - copied;
		if (copy_size > (size_t)hash_size)
			copy_size = hash_size;
		memcpy(key + copied, block, copy_size);
		copied += copy_size;
	}

	r = 0;
out:
	if (hmac)
		crypt_hmac_destroy(hmac);
	if (zero_salt)
		crypt_backend_memzero(zero_salt, hash_size);
	if (block)
		crypt_backend_memzero(block, hash_size);
	if (prk)
		crypt_backend_memzero(prk, hash_size);
	free(zero_salt);
	free(block);
	free(prk);
	if (r < 0)
		crypt_backend_memzero(key, key_size);
	return r;
}
