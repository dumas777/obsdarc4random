/*
 * A program built against the installed header and the shared library:
 * the three functions resolve to libarc4random, not to some other
 * definition (glibc 2.36+ has its own), and they work.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

#include <arc4random.h>

static int
from_lib(const char *name, void *fn)
{
	Dl_info info;

	if (dladdr(fn, &info) == 0 || info.dli_fname == NULL ||
	    strstr(info.dli_fname, "libarc4random.so") == NULL) {
		printf("%s comes from %s\n", name,
		    info.dli_fname ? info.dli_fname : "?");
		return 0;
	}
	return 1;
}

int
main(void)
{
	unsigned char a[32], b[32];
	int ok = 1;

	ok &= from_lib("arc4random", (void *)arc4random);
	ok &= from_lib("arc4random_buf", (void *)arc4random_buf);
	ok &= from_lib("arc4random_uniform", (void *)arc4random_uniform);
	arc4random_buf(a, sizeof(a));
	arc4random_buf(b, sizeof(b));
	ok &= memcmp(a, b, sizeof(a)) != 0;
	ok &= arc4random_uniform(10) < 10;
	(void)arc4random();
	printf("%-24s %s\n", "link_test", ok ? "ok" : "FAIL");
	return !ok;
}
