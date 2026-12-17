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

/*
 * Where this program's calls to name go: the first definition after the
 * program itself, which defines none of the three.  Not the function's
 * address as the program sees it: in a program not built as PIE (the
 * default of Rocky Linux's gcc and clang) that is a stub inside the
 * program, whatever the calls bind to.
 */
static int
from_lib(const char *name)
{
	Dl_info info = { 0 };
	void *fn = dlsym(RTLD_NEXT, name);

	if (fn == NULL || dladdr(fn, &info) == 0 || info.dli_fname == NULL ||
	    strstr(info.dli_fname, "libarc4random.so") == NULL) {
		printf("%s comes from %s\n", name, fn == NULL ? "nowhere" :
		    info.dli_fname != NULL ? info.dli_fname : "?");
		return 0;
	}
	return 1;
}

int
main(void)
{
	unsigned char a[32], b[32];
	int ok = 1;

	ok &= from_lib("arc4random");
	ok &= from_lib("arc4random_buf");
	ok &= from_lib("arc4random_uniform");
	arc4random_buf(a, sizeof(a));
	arc4random_buf(b, sizeof(b));
	ok &= memcmp(a, b, sizeof(a)) != 0;
	ok &= arc4random_uniform(10) < 10;
	(void)arc4random();
	printf("%-24s %s\n", "link_test", ok ? "ok" : "FAIL");
	return !ok;
}
