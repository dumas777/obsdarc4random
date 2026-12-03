#!/bin/sh
# The release libraries contain none of the test hooks (arc4random_port_*):
# hidden visibility keeps them out of the shared library's exports, but any
# object in a program linking libarc4random.a could still call them, and
# arc4random_port_rsx() hands out the key state.  A4 FIX (#3).
rc=0
for lib in "$@"; do
	found=$(${NM:-nm} -P -g "$lib" 2>/dev/null |
	    awk '$2 != "U" && $2 != "w" && $1 ~ /^arc4random_port_/ { print $1 }' |
	    sort -u | tr '\n' ' ')
	if ! ${NM:-nm} -P -g "$lib" 2>/dev/null | grep -q '^arc4random '; then
		printf '%-24s FAIL\n' "check_no_hooks"
		echo "    $lib: no symbols read (wrong nm?)"
		rc=1
	elif [ -n "$found" ]; then
		printf '%-24s FAIL\n' "check_no_hooks"
		echo "    $lib defines: $found"
		rc=1
	fi
done
[ $rc = 0 ] && printf '%-24s ok\n' check_no_hooks
exit $rc
