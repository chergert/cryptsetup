#!/bin/bash

. lib.sh

# Generate an internal-HMAC segment with a non-fixed tag/key profile.

generate()
{
	json_str=$(_jq '.segments."0".key_type = "hw-wrapped" |
		.segments."0".encryption = "aes-xts-plain64" |
		.segments."0".sector_size = 4096 |
		.segments."0".integrity = {
			"type": "hmac(sha256)", "key_size": 16,
			"journal_encryption": "none", "journal_integrity": "none",
			"mode": "internal-hash"
		} |
		.config.requirements.mandatory =
			["hw-wrapped-key", "hw-wrapped-key-integrity"]' $TMPDIR/json0)
	test ${#json_str} -lt $((LUKS2_JSON_SIZE*512)) || exit 2

	write_luks2_json "$json_str" $TMPDIR/json0
	lib_mangle_json_hdr0_kill_hdr1
}

check() { lib_hdr1_killed || exit 2; }

lib_prepare $@
generate
check
lib_cleanup
