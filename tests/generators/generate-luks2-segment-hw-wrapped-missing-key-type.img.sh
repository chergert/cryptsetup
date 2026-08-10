#!/bin/bash

. lib.sh

# Generate a hardware-wrapped requirement without a matching segment key type.

generate()
{
	json_str=$(_jq '.config.requirements.mandatory = ["hw-wrapped-key"]' $TMPDIR/json0)
	test ${#json_str} -lt $((LUKS2_JSON_SIZE*512)) || exit 2

	write_luks2_json "$json_str" $TMPDIR/json0
	lib_mangle_json_hdr0_kill_hdr1
}

check()
{
	lib_hdr1_killed || exit 2
	read_luks2_json0 $TGT_IMG $TMPDIR/json_res0
	_jq 'if (.config.requirements.mandatory | index("hw-wrapped-key") | not)
		then error("Missing hardware-wrapped requirement") else empty end' \
		$TMPDIR/json_res0 || exit 5
}

lib_prepare $@
generate
check
lib_cleanup
