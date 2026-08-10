#!/bin/bash

. lib.sh

# Generate a hardware-wrapped segment using a cipher unsupported by dm-inlinecrypt.

generate()
{
	json_str=$(_jq '.segments."0".key_type = "hw-wrapped" |
		.segments."0".encryption = "aes-cbc-essiv:sha256" |
		.config.requirements.mandatory = ["hw-wrapped-key"]' $TMPDIR/json0)
	test ${#json_str} -lt $((LUKS2_JSON_SIZE*512)) || exit 2

	write_luks2_json "$json_str" $TMPDIR/json0
	lib_mangle_json_hdr0_kill_hdr1
}

check()
{
	lib_hdr1_killed || exit 2
	read_luks2_json0 $TGT_IMG $TMPDIR/json_res0
	_jq 'if .segments."0".encryption != "aes-cbc-essiv:sha256"
		then error("Unexpected encryption metadata") else empty end' \
		$TMPDIR/json_res0 || exit 5
}

lib_prepare $@
generate
check
lib_cleanup
