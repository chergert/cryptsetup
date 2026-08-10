// SPDX-License-Identifier: GPL-2.0-or-later
/* Destructive integration test for hardware-wrapped inline encryption. */

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "libcryptsetup.h"

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define WRAPPED_KEY_SIZE 128

struct blk_crypto_prepare_key_arg {
	uint64_t lt_key_ptr;
	uint64_t lt_key_size;
	uint64_t eph_key_ptr;
	uint64_t eph_key_size;
	uint64_t reserved[4];
};

#define BLKCRYPTOPREPAREKEY _IOWR(0x12, 139, struct blk_crypto_prepare_key_arg)

static int fail(const char *operation, int error)
{
	fprintf(stderr, "hw-wrapped integration: %s failed: %s (%d)\n",
		operation, strerror(error < 0 ? -error : error), error);
	return 1;
}

#define CHECK(call) do { \
	int _r = (call); \
	if (_r < 0) \
		return fail(#call, _r); \
} while (0)

static int test_ioctl_errors(const char *device, const char *wrapped_key,
			     size_t wrapped_key_size)
{
	struct blk_crypto_prepare_key_arg arg = {};
	char output[WRAPPED_KEY_SIZE];
	int fd;

	fd = open(device, O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return fail("open data device", -errno);

	arg.lt_key_ptr = (uintptr_t)wrapped_key;
	arg.lt_key_size = wrapped_key_size;
	arg.eph_key_ptr = (uintptr_t)output;
	arg.eph_key_size = sizeof(output) - 1;
	if (ioctl(fd, BLKCRYPTOPREPAREKEY, &arg) == 0 || errno != EOVERFLOW) {
		close(fd);
		return fail("undersized BLKCRYPTOPREPAREKEY buffer", -errno);
	}

	arg.lt_key_size = wrapped_key_size - 1;
	arg.eph_key_size = sizeof(output);
	if (ioctl(fd, BLKCRYPTOPREPAREKEY, &arg) == 0 || errno != EBADMSG) {
		close(fd);
		return fail("truncated wrapped key", -errno);
	}
	close(fd);
	return 0;
}

static int verify_mapping_io(const char *name, unsigned int seed)
{
	char path[256];
	uint8_t written[4096];
	uint8_t read_back[4096];
	ssize_t n;
	int fd;

	if (snprintf(path, sizeof(path), "/dev/mapper/%s", name) >= sizeof(path))
		return fail("mapping name too long", -ENAMETOOLONG);
	fd = open(path, O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return fail("open active mapping", -errno);
	for (size_t i = 0; i < sizeof(written); i++)
		written[i] = seed + i * 29;
	n = pwrite(fd, written, sizeof(written), 8 * 1024 * 1024);
	if (n != sizeof(written)) {
		close(fd);
		return fail("write active mapping", n < 0 ? -errno : -EIO);
	}
	if (fsync(fd) < 0) {
		close(fd);
		return fail("flush active mapping", -errno);
	}
	memset(read_back, 0, sizeof(read_back));
	n = pread(fd, read_back, sizeof(read_back), 8 * 1024 * 1024);
	close(fd);
	if (n != sizeof(read_back) || memcmp(written, read_back, sizeof(written)))
		return fail("verify active mapping", -EIO);
	return 0;
}

static int verify_deferred_suspend_resume(struct crypt_device *cd,
					  const char *name, const char *password,
					  unsigned int seed)
{
	struct crypt_device *resume_cd = NULL;
	char path[256];
	int fd, r;

	if (snprintf(path, sizeof(path), "/dev/mapper/%s", name) >= sizeof(path))
		return fail("mapping name too long", -ENAMETOOLONG);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return fail("hold active mapping open", -errno);

	r = crypt_deactivate_by_name(cd, name, CRYPT_DEACTIVATE_DEFERRED);
	if (r < 0) {
		close(fd);
		return fail("schedule deferred deactivation", r);
	}
	r = crypt_suspend(cd, name);
	if (r < 0) {
		close(fd);
		return fail("suspend deferred mapping", r);
	}
	r = crypt_init_by_name(&resume_cd, name);
	if (r < 0) {
		close(fd);
		return fail("initialize suspended mapping", r);
	}
	r = crypt_resume_by_passphrase(resume_cd, name, CRYPT_ANY_SLOT, password,
				       strlen(password));
	crypt_free(resume_cd);
	if (r < 0) {
		close(fd);
		return fail("resume deferred mapping", r);
	}
	if (verify_mapping_io(name, seed)) {
		close(fd);
		return 1;
	}
	if (close(fd) < 0)
		return fail("release deferred mapping", -errno);

	for (unsigned int i = 0; i < 100; i++) {
		if (crypt_status(cd, name) == CRYPT_INACTIVE)
			return 0;
		usleep(10000);
	}

	return fail("complete deferred deactivation", -EBUSY);
}

static int run_luks_profile(const char *device, const char *wrapped_key,
			    size_t wrapped_key_size, bool protected, int sequence)
{
	static const char old_password[] = "wrapped-test-password";
	static const char new_password[] = "rotated-wrapped-test-password";
	const struct crypt_pbkdf_type pbkdf = {
		.type = CRYPT_KDF_PBKDF2,
		.hash = "sha256",
		.iterations = 1000,
		.flags = CRYPT_PBKDF_NO_BENCHMARK,
	};
	const struct crypt_params_integrity integrity = {
		.journal_size = UINT64_C(32) * 1024 * 1024,
		.tag_size = 32,
		.sector_size = 4096,
		.integrity = "hmac(sha256)",
		.integrity_key_size = 32,
	};
	struct crypt_params_luks2 params = {
		.pbkdf = &pbkdf,
		.sector_size = 4096,
		.integrity = protected ? "hmac(sha256)" : NULL,
		.integrity_params = protected ? &integrity : NULL,
	};
	struct crypt_device *cd = NULL;
	char name[64];
	int slot;
	int r;

	if (snprintf(name, sizeof(name), "wrapped-integration-%d", sequence) >=
	    sizeof(name))
		return fail("mapping name", -ENAMETOOLONG);
	CHECK(crypt_init(&cd, device));
	CHECK(crypt_format_luks2_hw_wrapped(cd, "aes", "xts-plain64", NULL,
					     wrapped_key, wrapped_key_size, &params));
	if (crypt_get_hw_encryption_type(cd) != CRYPT_INLINE_HW_WRAPPED) {
		crypt_free(cd);
		return fail("formatted key type", -EINVAL);
	}
	slot = crypt_keyslot_add_by_volume_key(cd, CRYPT_ANY_SLOT, wrapped_key,
					       wrapped_key_size, old_password,
					       strlen(old_password));
	if (slot < 0) {
		crypt_free(cd);
		return fail("add initial keyslot", slot);
	}
	crypt_free(cd);
	cd = NULL;

	CHECK(crypt_init(&cd, device));
	CHECK(crypt_load(cd, CRYPT_LUKS2, NULL));
	if (crypt_activate_by_passphrase(cd, NULL, CRYPT_ANY_SLOT,
					 "incorrect", 9, 0) >= 0) {
		crypt_free(cd);
		return fail("wrong passphrase accepted", -EPERM);
	}
	CHECK(crypt_activate_by_passphrase(cd, name, CRYPT_ANY_SLOT, old_password,
					   strlen(old_password), 0));
	if (verify_mapping_io(name, 0x31 + sequence)) {
		crypt_deactivate(cd, name);
		crypt_free(cd);
		return 1;
	}
	/* LUKS2 integrity mappings deliberately do not support resizing. */
	if (!protected)
		CHECK(crypt_resize(cd, name, 0));
	CHECK(crypt_suspend(cd, name));
	CHECK(crypt_resume_by_passphrase(cd, name, CRYPT_ANY_SLOT, old_password,
					 strlen(old_password)));
	slot = crypt_keyslot_add_by_passphrase(cd, CRYPT_ANY_SLOT, old_password,
					       strlen(old_password), new_password,
					       strlen(new_password));
	if (slot < 0) {
		crypt_deactivate(cd, name);
		crypt_free(cd);
		return fail("add rotated keyslot", slot);
	}
	CHECK(crypt_deactivate(cd, name));
	CHECK(crypt_activate_by_passphrase(cd, name, CRYPT_ANY_SLOT, new_password,
					   strlen(new_password), 0));
	if (protected) {
		if (verify_deferred_suspend_resume(cd, name, new_password,
						   0x51 + sequence)) {
			crypt_free(cd);
			return 1;
		}
	} else
		CHECK(crypt_deactivate(cd, name));

	r = crypt_activate_by_volume_key(cd, NULL, wrapped_key,
					 wrapped_key_size, 0);
	if (r < 0) {
		crypt_free(cd);
		return fail("verify wrapped volume key", r);
	}
	crypt_free(cd);
	return 0;
}

int main(int argc, char **argv)
{
	uint8_t raw_key[64];
	char *imported = NULL;
	char *generated = NULL;
	char *secret = NULL;
	char *secret_again = NULL;
	char *invalid_secret = NULL;
	char corrupted[WRAPPED_KEY_SIZE];
	struct crypt_device *cd = NULL;
	size_t imported_size = 0;
	size_t generated_size = 0;
	size_t secret_size = 0;
	size_t secret_again_size = 0;
	const char *device;
	int r;

	setvbuf(stdout, NULL, _IONBF, 0);
	setvbuf(stderr, NULL, _IONBF, 0);
	if (getenv("CRYPTSETUP_TEST_DEBUG"))
		crypt_set_debug_level(CRYPT_DEBUG_ALL);

	device = argc > 1 ? argv[1] : getenv("CRYPTSETUP_TEST_HW_WRAPPED_DEVICE");
	if (!device || !*device) {
		fprintf(stderr, "hw-wrapped integration: set CRYPTSETUP_TEST_HW_WRAPPED_DEVICE; skipping\n");
		return 77;
	}
	for (size_t i = 0; i < ARRAY_SIZE(raw_key); i++)
		raw_key[i] = i * 3 + 1;

	CHECK(crypt_init(&cd, device));
	CHECK(crypt_hw_wrapped_key_import(cd, (const char *)raw_key,
					  sizeof(raw_key), &imported,
					  &imported_size));
	CHECK(crypt_hw_wrapped_key_generate(cd, &generated, &generated_size));
	if (imported_size != WRAPPED_KEY_SIZE || generated_size != WRAPPED_KEY_SIZE ||
	    !memcmp(imported, generated, WRAPPED_KEY_SIZE))
		return fail("wrapped key sizes or uniqueness", -EINVAL);
	CHECK(crypt_hw_wrapped_key_derive_secret(cd, imported, imported_size,
						 &secret, &secret_size));
	CHECK(crypt_hw_wrapped_key_derive_secret(cd, imported, imported_size,
						 &secret_again,
						 &secret_again_size));
	if (secret_size != CRYPT_HW_WRAPPED_KEY_SW_SECRET_SIZE ||
	    secret_again_size != secret_size ||
	    memcmp(secret, secret_again, secret_size))
		return fail("stable software secret", -EIO);

	memcpy(corrupted, imported, sizeof(corrupted));
	corrupted[71] ^= 0x40;
	r = crypt_hw_wrapped_key_derive_secret(cd, corrupted, sizeof(corrupted),
					       &invalid_secret, &secret_again_size);
	if (r != -EBADMSG)
		return fail("corrupted wrapped key rejection", r ?: -EINVAL);
	if (test_ioctl_errors(device, imported, imported_size))
		return 1;
	crypt_free(cd);
	cd = NULL;

	if (run_luks_profile(device, imported, imported_size, false, 0) ||
	    run_luks_profile(device, imported, imported_size, true, 1))
		return 1;

	crypt_safe_free(imported);
	crypt_safe_free(generated);
	crypt_safe_free(secret);
	crypt_safe_free(secret_again);
	crypt_safe_free(invalid_secret);
	printf("CRYPTSETUP_HW_WRAPPED_PASS device=%s\n", device);
	return 0;
}
