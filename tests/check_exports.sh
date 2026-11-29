#!/bin/sh
# The shared library exports arc4random, arc4random_buf and
# arc4random_uniform, and nothing else.
lib=${1:-libarc4random.so}

want="arc4random arc4random_buf arc4random_uniform "
actual=$(${NM:-nm} -D --defined-only "$lib" 2>/dev/null |
    awk '$2 ~ /^[A-Z]$/ { print $3 }' |
    grep -v -e '^_init$' -e '^_fini$' -e '^_edata$' -e '^_end$' \
        -e '^__bss_start$' | sort | tr '\n' ' ')

if [ "$actual" = "$want" ]; then
	printf '%-24s ok\n' check_exports
	exit 0
fi
printf '%-24s FAIL\n' check_exports
echo "    expected: $want"
echo "    actual:   $actual"
exit 1
