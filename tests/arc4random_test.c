/*
 * Test suite for the Linux port of OpenBSD's arc4random.
 *
 *   ./arc4random_test            run every test, each in a fresh child
 *   ./arc4random_test <name>     run one test in this process
 *   ./arc4random_test -l         list the tests
 *
 * It links a copy of the library built with getentropy renamed to
 * arc4test_getentropy (defined below), so the tests can count reseeds and
 * make the entropy source fail.  The same file is also linked against a
 * copy built with -DARC4RANDOM_NO_WIPEONFORK, which forces the fallback
 * fork detection that kernels without MADV_WIPEONFORK (before 4.14) use.
 */
#define _GNU_SOURCE
#include <sys/types.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../include/arc4random.h"

#define KEYSTREAM_ONLY
#include "../upstream/chacha_private.h"

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define SANITIZED	1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || \
    __has_feature(memory_sanitizer)
#define SANITIZED	1
#endif
#endif
#ifndef SANITIZED
#define SANITIZED	0
#endif
#if defined(__SANITIZE_THREAD__)
#define UNDER_TSAN	1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define UNDER_TSAN	1
#endif
#endif
#ifndef UNDER_TSAN
#define UNDER_TSAN	0
#endif
#define EXIT_SKIP	77

static __attribute__((__noreturn__)) void
skip(const char *why)
{
	fprintf(stderr, "skipped: %s\n", why);
	exit(EXIT_SKIP);
}

#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK	18
#endif

#define TIMEOUT_SECS	60

/* in the library (hidden; reachable because we link it statically) */
int	arc4random_port_wipeonfork(void);
const void *arc4random_port_rsx(size_t *);
void	*arc4random_port_set_rsx(void *);
void	*arc4random_port_rs(void);

/* upstream/arc4random.c's struct _rs and _rsx, for the white-box tests */
struct rs_view {
	size_t		have;		/* valid bytes at the end of buf */
	size_t		count;		/* bytes until the next seed */
};
struct rsx_view {
	chacha_ctx	chacha;
	unsigned char	buf[16 * 64];
};

#define CHECK(cond) do {						\
	if (!(cond)) {							\
		fprintf(stderr, "CHECK failed %s:%d: %s\n",		\
		    __FILE__, __LINE__, #cond);				\
		exit(1);						\
	}								\
} while (0)

static const struct rsx_view *
rsx_view(void)
{
	size_t len;
	const void *p = arc4random_port_rsx(&len);

	CHECK(p != NULL && len == sizeof(struct rsx_view));
	return p;
}

/* ------------------------------------------------------------------ */
/* The library's entropy source                                       */
/* ------------------------------------------------------------------ */

/*
 * volatile: glibc 2.36+ declares arc4random*() leaf functions (__THROW),
 * which lets the compiler assume a call never changes this file's statics
 * and keep the counter in a register across it.
 */
static volatile unsigned entropy_calls;
static volatile int entropy_fail;
static void (*volatile entropy_hook)(void);	/* called once, with the seed */

int
arc4test_getentropy(void *buf, size_t len)
{
	entropy_calls++;
	if (entropy_fail) {
		errno = EIO;
		return -1;
	}
	if (getentropy(buf, len) != 0)
		return -1;
	if (entropy_hook != NULL) {
		void (*f)(void) = entropy_hook;

		entropy_hook = NULL;
		f();
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */

static void
unhex(const char *s, unsigned char *out, size_t n)
{
	size_t i;
	unsigned v;

	for (i = 0; i < n; i++) {
		CHECK(sscanf(s + 2 * i, "%2x", &v) == 1);
		out[i] = (unsigned char)v;
	}
}

static int
all_bytes(const unsigned char *p, size_t n, unsigned char c)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (p[i] != c)
			return 0;
	return 1;
}

static void
write_all(int fd, const void *buf, size_t n)
{
	const char *p = buf;
	ssize_t w;

	while (n > 0) {
		w = write(fd, p, n);
		if (w < 0 && errno == EINTR)
			continue;
		CHECK(w > 0);
		p += w;
		n -= (size_t)w;
	}
}

static void
read_all(int fd, void *buf, size_t n)
{
	char *p = buf;
	ssize_t r;

	while (n > 0) {
		r = read(fd, p, n);
		if (r < 0 && errno == EINTR)
			continue;
		CHECK(r > 0);
		p += r;
		n -= (size_t)r;
	}
}

/* What a child reports about its first draw after fork. */
struct child_report {
	unsigned char	bytes[32];
	unsigned	reseeds;	/* getentropy calls for that draw */
};

static void
child_draw(int fd)
{
	struct child_report r;
	unsigned before = entropy_calls;

	arc4random_buf(r.bytes, sizeof(r.bytes));
	r.reseeds = entropy_calls - before;
	write_all(fd, &r, sizeof(r));
	_exit(0);
}

static void
wait_ok(pid_t pid)
{
	int st;

	CHECK(waitpid(pid, &st, 0) == pid);
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

/* fork(2) as libc does it, or a raw clone that skips pthread_atfork */
static pid_t
raw_fork(void)
{
	return (pid_t)syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
}

static void
check_fork_divergence(pid_t (*forker)(void))
{
	unsigned char mine[32], warm[4];
	struct child_report r;
	int fds[2];
	pid_t pid;

	arc4random_buf(warm, sizeof(warm));	/* state exists before fork */
	CHECK(pipe(fds) == 0);
	pid = forker();
	CHECK(pid >= 0);
	if (pid == 0) {
		close(fds[0]);
		child_draw(fds[1]);
	}
	close(fds[1]);
	arc4random_buf(mine, sizeof(mine));
	read_all(fds[0], &r, sizeof(r));
	close(fds[0]);
	wait_ok(pid);
	/* the child reseeded from the kernel instead of reusing our stream */
	CHECK(r.reseeds >= 1);
	CHECK(memcmp(mine, r.bytes, sizeof(mine)) != 0);
}

/* ------------------------------------------------------------------ */
/* Tests                                                              */
/* ------------------------------------------------------------------ */

/* The unmodified upstream ChaCha against reference keystreams. */
static void
t_chacha_kat(void)
{
	static const struct {
		const char *key, *iv, *stream;
	} kat[] = {
		{ "0000000000000000000000000000000000000000000000000000000000000000",
		  "0000000000000000",
		  "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
		  "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586" },
		{ "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
		  "65666768696a6b6c",
		  "e50c865012eaddec5e2ba010a5ad80311f6d64f46116a1cd17e1b556703b90c5"
		  "aeee2147be1ef01b305b5cf880b706633ae64d9985ffabdfa13a13dcb7c478c1"
		  "4bb249d48f66d294fad1cc3ed081909aceb5ebe839659568e3e60f2340fe674a"
		  "bb1c4af7e27377fa58f14b96b2dd1c3553b366924a6c041816764912ef736820" },
	};
	unsigned char key[32], iv[8], want[128], got[128];
	chacha_ctx ctx;
	size_t i, n;

	for (i = 0; i < sizeof(kat) / sizeof(kat[0]); i++) {
		n = strlen(kat[i].stream) / 2;
		unhex(kat[i].key, key, sizeof(key));
		unhex(kat[i].iv, iv, sizeof(iv));
		unhex(kat[i].stream, want, n);
		memset(got, 0, sizeof(got));
		chacha_keysetup(&ctx, key, 256);
		chacha_ivsetup(&ctx, iv);
		chacha_encrypt_bytes(&ctx, got, got, (u32)n);
		CHECK(memcmp(got, want, n) == 0);
	}
}

/* Every length fills exactly the buffer, with fresh bytes each time. */
static void
t_buf_lengths(void)
{
	static const size_t lens[] = { 0, 1, 3, 4, 5, 39, 40, 41, 63, 64, 65,
	    983, 984, 985, 1023, 1024, 1025, 4096, 40000, 3 * 1024 * 1024 };
	size_t i, n;

	for (i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
		unsigned char *a, *b;

		n = lens[i];
		CHECK((a = malloc(n + 32)) != NULL);
		CHECK((b = malloc(n + 32)) != NULL);
		memset(a, 0xa5, n + 32);
		memset(b, 0xa5, n + 32);
		arc4random_buf(a + 16, n);
		arc4random_buf(b + 16, n);
		/* guard bytes either side untouched */
		CHECK(all_bytes(a, 16, 0xa5) && all_bytes(a + 16 + n, 16, 0xa5));
		CHECK(all_bytes(b, 16, 0xa5) && all_bytes(b + 16 + n, 16, 0xa5));
		if (n >= 8) {
			CHECK(memcmp(a + 16, b + 16, n) != 0);
			CHECK(!all_bytes(a + 16, n, 0xa5));
			CHECK(!all_bytes(a + 16, n, 0));
		}
		free(a);
		free(b);
	}
}

/*
 * Backtracking resistance, part 1: bytes handed out are erased from the
 * keystream buffer, so a later memory disclosure cannot reveal them.
 */
static void
t_no_leftover_output(void)
{
	unsigned char out[24];
	uint32_t v;
	int i;

	for (i = 0; i < 100; i++) {
		arc4random_buf(out, sizeof(out));
		CHECK(memmem(rsx_view()->buf, sizeof(rsx_view()->buf), out,
		    sizeof(out)) == NULL);
	}
	for (i = 0; i < 100; i++) {
		unsigned char four[8];

		v = arc4random();
		memcpy(four, &v, 4);
		v = arc4random();
		memcpy(four + 4, &v, 4);
		CHECK(memmem(rsx_view()->buf, sizeof(rsx_view()->buf), four,
		    sizeof(four)) == NULL);
	}
}

/*
 * Backtracking resistance, part 2: every refill of the keystream buffer
 * also replaces the ChaCha key, so the current state cannot regenerate
 * earlier output.
 */
static void
t_rekey_each_block(void)
{
	unsigned char out[16 * 64];
	u32 key[8];
	int i;

	(void)arc4random();
	for (i = 0; i < 20; i++) {
		memcpy(key, &rsx_view()->chacha.input[4], sizeof(key));
		arc4random_buf(out, sizeof(out));	/* >= one refill */
		CHECK(memcmp(key, &rsx_view()->chacha.input[4],
		    sizeof(key)) != 0);
	}
}

/* Each bit of arc4random() is set about half the time. */
static void
t_u32_bits(void)
{
	unsigned count[32] = { 0 };
	const unsigned n = 100000;
	unsigned i, b;
	uint32_t v, prev = 0;
	unsigned repeats = 0;

	for (i = 0; i < n; i++) {
		v = arc4random();
		if (i > 0 && v == prev)
			repeats++;
		prev = v;
		for (b = 0; b < 32; b++)
			count[b] += (v >> b) & 1;
	}
	CHECK(repeats < 3);
	for (b = 0; b < 32; b++)
		CHECK(count[b] > n * 45 / 100 && count[b] < n * 55 / 100);
}

static void
t_uniform_small(void)
{
	unsigned count[3] = { 0 };
	const unsigned n = 60000;
	unsigned i;

	CHECK(arc4random_uniform(0) == 0);
	CHECK(arc4random_uniform(1) == 0);
	for (i = 0; i < 1000; i++) {
		CHECK(arc4random_uniform(2) < 2);
		CHECK(arc4random_uniform(7) < 7);
		CHECK(arc4random_uniform(0x80000001u) < 0x80000001u);
		CHECK(arc4random_uniform(UINT32_MAX) < UINT32_MAX);
	}
	for (i = 0; i < n; i++)
		count[arc4random_uniform(3)]++;
	for (i = 0; i < 3; i++)
		CHECK(count[i] > n * 30 / 100 && count[i] < n * 36 / 100);
}

/*
 * No modulo bias.  With bound b = 2/3 of 2^32, plain "r % b" lands in the
 * lower half of [0, b) two times in three; rejection sampling gives one in
 * two.
 */
static void
t_uniform_bias(void)
{
	const uint32_t b = 0xaaaaaaabu;
	const unsigned n = 100000;
	unsigned i, low = 0;

	for (i = 0; i < n; i++)
		if (arc4random_uniform(b) < b / 2)
			low++;
	CHECK(low > n * 46 / 100 && low < n * 54 / 100);
}

/*
 * Reseeding: the key comes from getentropy again after 1-2 MiB of output
 * (REKEY_BASE plus a random fuzz), so 8 MiB costs about 4 to 9 calls.
 */
static void
t_reseed_interval(void)
{
	static unsigned char buf[64 * 1024];
	unsigned before, calls, i;

	arc4random_buf(buf, 1);
	CHECK(entropy_calls == 1);		/* the first use seeds */
	before = entropy_calls;
	for (i = 0; i < 8 * 1024 * 1024 / sizeof(buf); i++)
		arc4random_buf(buf, sizeof(buf));
	calls = entropy_calls - before;
	CHECK(calls >= 4 && calls <= 9);

	/* small draws count towards the interval too */
	before = entropy_calls;
	for (i = 0; i < 4 * 1024 * 1024 / 4; i++)
		(void)arc4random();
	calls = entropy_calls - before;
	CHECK(calls >= 2 && calls <= 5);
}

/* A fork child reseeds instead of repeating the parent's stream. */
static void
t_fork(void)
{
	check_fork_divergence(fork);
}

/* Even a fork that bypasses pthread_atfork (a raw clone syscall). */
static void
t_fork_raw(void)
{
	check_fork_divergence(raw_fork);
}

/* A grandchild reseeds too, and so do siblings, each differently. */
static void
t_fork_nested(void)
{
	unsigned char a[32], b[32];
	struct child_report r;
	int fds[2];
	pid_t pid;

	arc4random_buf(a, sizeof(a));
	CHECK(pipe(fds) == 0);
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		pid_t gc;

		arc4random_buf(b, sizeof(b));	/* child: stir, then fork */
		gc = fork();
		CHECK(gc >= 0);
		if (gc == 0)
			child_draw(fds[1]);
		wait_ok(gc);
		arc4random_buf(b, sizeof(b));
		write_all(fds[1], b, sizeof(b));
		_exit(0);
	}
	close(fds[1]);
	read_all(fds[0], &r, sizeof(r));
	read_all(fds[0], b, sizeof(b));
	wait_ok(pid);
	CHECK(r.reseeds >= 1);
	CHECK(memcmp(r.bytes, b, sizeof(b)) != 0);
}

/* Threads share one generator without handing out the same bytes twice. */
#define NTHREADS	8
#define PER_THREAD	4096

static unsigned char draws[NTHREADS * PER_THREAD][16];

static void *
draw_thread(void *arg)
{
	size_t t = (size_t)arg, i;

	for (i = 0; i < PER_THREAD; i++) {
		if (i % 2)
			arc4random_buf(draws[t * PER_THREAD + i], 16);
		else {
			uint32_t v[4] = { arc4random(), arc4random(),
			    arc4random(), arc4random() };

			memcpy(draws[t * PER_THREAD + i], v, 16);
		}
	}
	return NULL;
}

static int
cmp16(const void *a, const void *b)
{
	return memcmp(a, b, 16);
}

static void
t_threads(void)
{
	pthread_t th[NTHREADS];
	size_t i;

	for (i = 0; i < NTHREADS; i++)
		CHECK(pthread_create(&th[i], NULL, draw_thread,
		    (void *)i) == 0);
	for (i = 0; i < NTHREADS; i++)
		CHECK(pthread_join(th[i], NULL) == 0);
	qsort(draws, NTHREADS * PER_THREAD, 16, cmp16);
	for (i = 1; i < NTHREADS * PER_THREAD; i++)
		CHECK(memcmp(draws[i - 1], draws[i], 16) != 0);
}

/*
 * fork() while other threads are inside arc4random must not leave the
 * child with a lock held by a thread that no longer exists.
 */
static atomic_int stop_spinning;

static void *
spin_thread(void *arg)
{
	unsigned char buf[2048];

	(void)arg;
	while (!atomic_load(&stop_spinning))
		arc4random_buf(buf, sizeof(buf));
	return NULL;
}

static void
t_fork_threads(void)
{
	pthread_t th[4];
	int i, st;

	for (i = 0; i < 4; i++)
		CHECK(pthread_create(&th[i], NULL, spin_thread, NULL) == 0);
	for (i = 0; i < 200; i++) {
		pid_t pid = fork();

		CHECK(pid >= 0);
		if (pid == 0) {
			unsigned char b[64];

			alarm(5);		/* a deadlock dies of SIGALRM */
			arc4random_buf(b, sizeof(b));
			(void)arc4random_uniform(1000);
			_exit(0);
		}
		CHECK(waitpid(pid, &st, 0) == pid);
		if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
			fprintf(stderr, "child %d: status %#x\n", i, st);
			exit(1);
		}
	}
	atomic_store(&stop_spinning, 1);
	for (i = 0; i < 4; i++)
		CHECK(pthread_join(th[i], NULL) == 0);
}

/*
 * Fork detection mode: the state is wiped by the kernel in fork children
 * (MADV_WIPEONFORK, like OpenBSD's MAP_INHERIT_ZERO) whenever the kernel
 * supports it, and only the fallback build does without.
 */
#ifndef ARC4RANDOM_NO_WIPEONFORK
static int
kernel_has_wipeonfork(void)
{
	long pg = sysconf(_SC_PAGESIZE);
	void *p = mmap(NULL, (size_t)pg, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	int ok;

	CHECK(p != MAP_FAILED);
	ok = madvise(p, (size_t)pg, MADV_WIPEONFORK) == 0;
	munmap(p, (size_t)pg);
	return ok;
}
#endif

static void
t_mode(void)
{
	CHECK(arc4random_port_wipeonfork() == -1);	/* nothing yet */
	(void)arc4random();
#ifdef ARC4RANDOM_NO_WIPEONFORK
	CHECK(arc4random_port_wipeonfork() == 0);
#else
	CHECK(arc4random_port_wipeonfork() == kernel_has_wipeonfork());
#endif
}

/*
 * A4 FIX (#1): a fork child can see the state half set up, if another
 * thread was in its first arc4random call when this one forked: rs
 * already set, rsx still NULL (nothing orders the two stores, neither the
 * compiler nor an aarch64 CPU).  The child must not crash on that.
 */
static void
t_fork_torn_init(void)
{
	unsigned char b[32];
	void *saved;
	pid_t pid;
	int st;

	(void)arc4random();
	saved = arc4random_port_set_rsx(NULL);	/* what the child sees */
	pid = fork();
	if (pid == 0) {
		unsigned before = entropy_calls;

		arc4random_buf(b, sizeof(b));
		CHECK(entropy_calls > before);
		CHECK(arc4random_port_rsx(&(size_t){ 0 }) != NULL);
		_exit(0);
	}
	arc4random_port_set_rsx(saved);
	CHECK(pid > 0);
	CHECK(waitpid(pid, &st, 0) == pid);
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		fprintf(stderr, "child status %#x\n", st);
		exit(1);
	}
	arc4random_buf(b, sizeof(b));		/* parent unaffected */
}

/*
 * A4 FIX (#5): a fork child holds nothing of its parent's state once the
 * atfork child handler has run, before it draws a byte.  Without
 * MADV_WIPEONFORK (kernels before 4.14; the _nowipe build), the handler
 * only marked the state, and until its first draw every child kept the
 * parent's key and buffered keystream, from which the parent's next
 * output follows.
 */
static void
t_fork_state_cleared(void)
{
	const unsigned char *v;
	pid_t pid;

	(void)arc4random();
	v = (const unsigned char *)rsx_view();
	CHECK(!all_bytes(v, sizeof(struct rsx_view), 0));
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0)
		_exit(!all_bytes(v, sizeof(struct rsx_view), 0));
	wait_ok(pid);
	CHECK(!all_bytes(v, sizeof(struct rsx_view), 0)); /* the parent's */
}

/*
 * The flags of the mapping holding the generator state, from
 * /proc/self/smaps: "dd" = MADV_DONTDUMP, "wf" = MADV_WIPEONFORK.
 */
static int
state_has_vmflag(const char *flag)
{
	uintptr_t addr = (uintptr_t)rsx_view(), lo, hi;
	char line[512];
	int in = 0, found = -1;
	FILE *f = fopen("/proc/self/smaps", "r");

	CHECK(f != NULL);
	while (fgets(line, sizeof(line), f) != NULL) {
		if (sscanf(line, "%lx-%lx ", &lo, &hi) == 2 &&
		    strchr(line, '-') < strchr(line, ' ')) {
			in = addr >= lo && addr < hi;
			continue;
		}
		if (in && strncmp(line, "VmFlags:", 8) == 0) {
			char want[8];

			snprintf(want, sizeof(want), " %s", flag);
			found = strstr(line, want) != NULL;
			break;
		}
	}
	fclose(f);
	CHECK(found != -1);			/* the mapping was found */
	return found;
}

/*
 * A4 FIX (#2), hardening: the key is left out of core dumps, so a dump
 * cannot predict what a still-running copy of the program draws next.
 */
static void
t_not_in_core_dumps(void)
{
	(void)arc4random();
	CHECK(state_has_vmflag("dd"));
#ifndef ARC4RANDOM_NO_WIPEONFORK
	if (kernel_has_wipeonfork())
		CHECK(state_has_vmflag("wf"));
#else
	CHECK(!state_has_vmflag("wf"));
#endif
}

/* No entropy, no numbers: upstream kills the process with SIGKILL. */
static void
t_entropy_fail(void)
{
	entropy_fail = 1;
	(void)arc4random();
	fprintf(stderr, "arc4random returned without entropy\n");
	exit(1);
}

/*
 * A4 FIX (#12): the same in a child made past the C library's fork().  musl's
 * raise() signals the thread ID that it remembers, there the parent's: the
 * healthy parent was killed.
 */
static void
t_entropy_fail_raw_child(void)
{
	pid_t pid, parent;
	int st;

	(void)arc4random();
	/* one more process, to see how the parent ends */
	parent = fork();
	CHECK(parent >= 0);
	if (parent == 0) {
		pid = raw_fork();
		if (pid == 0) {
			entropy_fail = 1;
			(void)arc4random();
			_exit(1);
		}
		if (pid < 0 || waitpid(pid, &st, 0) != pid)
			_exit(2);
		_exit(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL ? 0 : 3);
	}
	CHECK(waitpid(parent, &st, 0) == parent);
	if (st != 0)
		fprintf(stderr, "the child's parent ended with status %#x\n",
		    (unsigned)st);
	CHECK(st == 0);
}

/*
 * A4 FIX (#4): the same as PID 1 of a PID namespace (a container's first
 * process, or unshare -p -f), which Linux keeps from killing itself:
 * raise(SIGKILL) returned there, and arc4random keyed ChaCha from an
 * uninitialised buffer.  The child must not return from arc4random(), by
 * whatever signal it dies.  The fault handlers are reset first because a
 * sanitizer runtime would turn the C library's last resort (a fault) into
 * a report and an exit.  Skipped, with a note, where the namespaces cannot
 * be made: unprivileged user namespaces not allowed, or under TSan, whose
 * runtime thread makes unshare(CLONE_NEWUSER) fail with EINVAL.
 *
 * A child makes the namespaces and leaves with _exit(), so this process
 * keeps its own: LeakSanitizer cannot run at exit in the new user
 * namespace.
 */
enum { PID1_DIED, PID1_NOT_PID1 = 2, PID1_RETURNED, PID1_NO_NS, PID1_ERROR };

static int
entropy_fail_as_pid1(void)
{
	pid_t pid;
	int st;

	if (unshare(CLONE_NEWUSER | CLONE_NEWPID) != 0) {
		fprintf(stderr, "entropy_fail_pid1: skipped: unshare(CLONE_NEWUSER"
		    " | CLONE_NEWPID): %s\n", strerror(errno));
		return PID1_NO_NS;
	}
	pid = fork();
	if (pid < 0)
		return PID1_ERROR;
	if (pid == 0) {
		if (getpid() != 1)
			_exit(PID1_NOT_PID1);
		signal(SIGSEGV, SIG_DFL);
		signal(SIGBUS, SIG_DFL);
		signal(SIGILL, SIG_DFL);
		signal(SIGTRAP, SIG_DFL);
		entropy_fail = 1;
		(void)arc4random();
		_exit(PID1_RETURNED);
	}
	if (waitpid(pid, &st, 0) != pid)
		return PID1_ERROR;
	if (WIFEXITED(st) && (WEXITSTATUS(st) == PID1_NOT_PID1 ||
	    WEXITSTATUS(st) == PID1_RETURNED))
		return WEXITSTATUS(st);
	return PID1_DIED;
}

static void
t_entropy_fail_pid1(void)
{
	pid_t pid;
	int st;

	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0)
		_exit(entropy_fail_as_pid1());
	CHECK(waitpid(pid, &st, 0) == pid);
	CHECK(WIFEXITED(st));
	if (WEXITSTATUS(st) == PID1_NO_NS)
		return;
	if (WEXITSTATUS(st) == PID1_RETURNED)
		fprintf(stderr, "arc4random returned without entropy as "
		    "PID 1\n");
	CHECK(WEXITSTATUS(st) == PID1_DIED);
}

/* ------------------------------------------------------------------ */
/* Runner                                                             */
/* ------------------------------------------------------------------ */

/*
 * A4 FIX (#9): fork() in a signal handler that interrupted a draw.  The child
 * returns into the draw, which goes on where it was, on a state that the
 * kernel or the child handler has cleared meanwhile.  Here the "handler" runs
 * at an exact point: while a new seed is on its way into the state, or (from
 * SIGSEGV, at the caller's buffer) between reading the state and updating it.
 */
static pid_t (*mid_forker)(void);
static volatile pid_t mid_child = -1;
static char *mid_page;
static size_t mid_len;

static void
mid_fork(void)
{
	mid_child = mid_forker();
}

static void
mid_fault(int sig)
{
	(void)sig;
	if (mprotect(mid_page, mid_len, PROT_READ | PROT_WRITE) != 0)
		_exit(9);
	mid_fork();
}

enum { MID_LEN = 3 * 65536 };

struct mid_report {
	unsigned char	drawn[MID_LEN];	/* by the interrupted draw */
	unsigned char	next[32];
	unsigned	reseeds;
	size_t		have, count;
};

static void
check_fork_in_draw(pid_t (*forker)(void), int in_seed)
{
	static struct mid_report mine, childs;
	static unsigned char zero[MID_LEN];
	struct sigaction sa;
	const struct rs_view *rs;
	unsigned before;
	pid_t pid;
	int fds[2];
	size_t i;

	if (UNDER_TSAN && !in_seed)
		skip("ThreadSanitizer reports any fork() in a signal handler");
	CHECK(pipe(fds) == 0);
	mid_forker = forker;
	mid_len = MID_LEN;
	mid_page = mmap(NULL, mid_len, in_seed ? PROT_READ | PROT_WRITE :
	    PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(mid_page != MAP_FAILED);
	if (in_seed)
		entropy_hook = mid_fork;
	else {
		(void)arc4random();		/* there is a state */
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = mid_fault;
		sa.sa_flags = SA_RESETHAND;	/* never a chain of forks */
		CHECK(sigaction(SIGSEGV, &sa, NULL) == 0);
	}
	before = entropy_calls;
	arc4random_buf(mid_page, mid_len);
	signal(SIGSEGV, SIG_DFL);
	CHECK(mid_child != -1);
	memcpy(mine.drawn, mid_page, mid_len);
	mine.reseeds = entropy_calls - before;
	arc4random_buf(mine.next, sizeof(mine.next));
	rs = arc4random_port_rs();
	mine.have = rs->have;
	mine.count = rs->count;
	if (mid_child == 0) {
		write_all(fds[1], &mine, sizeof(mine));
		_exit(0);
	}
	close(fds[1]);
	read_all(fds[0], &childs, sizeof(childs));
	close(fds[0]);
	pid = mid_child;
	wait_ok(pid);
	CHECK(memcmp(mine.drawn, childs.drawn, MID_LEN) != 0);
	for (i = 0; i + 32 <= MID_LEN; i += 32) {
		/* not the parent's bytes, and nothing known from a cleared key */
		CHECK(memcmp(mine.drawn + i, childs.drawn + i, 32) != 0);
		CHECK(memcmp(childs.drawn + i, zero, 32) != 0);
	}
	CHECK(memcmp(mine.next, childs.next, sizeof(mine.next)) != 0);
	CHECK(childs.reseeds >= (in_seed ? 2u : 1u));	/* its own seed */
	CHECK(childs.have <= sizeof(((struct rsx_view *)0)->buf));
	CHECK(childs.count <= 2 * 1024 * 1024);
}

static void
t_fork_in_seed(void)
{
	check_fork_in_draw(fork, 1);
}

static void
t_fork_in_seed_raw(void)
{
	check_fork_in_draw(raw_fork, 1);
}

static void
t_fork_in_reseed(void)
{
	struct rs_view *rs;

	(void)arc4random();
	rs = arc4random_port_rs();
	rs->count = 0;			/* time for a new seed */
	check_fork_in_draw(fork, 1);
}

static void
t_fork_in_reseed_raw(void)
{
	struct rs_view *rs;

	(void)arc4random();
	rs = arc4random_port_rs();
	rs->count = 0;
	check_fork_in_draw(raw_fork, 1);
}

static void
t_fork_in_draw(void)
{
	check_fork_in_draw(fork, 0);
}

static void
t_fork_in_draw_raw(void)
{
	check_fork_in_draw(raw_fork, 0);
}

/*
 * The same when the handler's child draws itself, before it returns into the
 * interrupted draw: that one must still notice.
 */
static pid_t
fork_and_draw(void)
{
	unsigned char b[16];
	pid_t pid = fork();

	if (pid == 0)
		arc4random_buf(b, sizeof(b));
	return pid;
}

static void
t_fork_in_draw_nested(void)
{
	check_fork_in_draw(fork_and_draw, 0);
}

static void
t_fork_in_seed_nested(void)
{
	check_fork_in_draw(fork_and_draw, 1);
}

/*
 * A4 FIX (#10): a signal in the middle of clearing the state, whose handler
 * draws, or makes a child that does.  That puts a new key and new counts there;
 * then the rest was cleared, the key last: the next draws came from a key of
 * zeros, or were zeros.
 */
void	arc4random_port_when_half_cleared(void (*)(void));

static int
draws_look_random(void)
{
	static const unsigned char zero[32];
	unsigned char b[1200];
	size_t i;

	if (arc4random() == 0 && arc4random() == 0)
		return 0;
	arc4random_buf(b, sizeof(b));
	for (i = 0; i + 32 <= sizeof(b); i += 32)
		if (memcmp(b + i, zero, 32) == 0)
			return 0;
	return 1;
}

static void
draw_some(void)
{
	unsigned char b[16];

	arc4random_buf(b, sizeof(b));
}

static void
t_clearing_interrupted(void)
{
	pid_t pid;

	(void)arc4random();
	arc4random_port_when_half_cleared(draw_some);
	pid = fork();			/* the child handler clears */
	CHECK(pid >= 0);
	if (pid == 0)
		_exit(!draws_look_random());
	wait_ok(pid);
}

/*
 * ... or at the end of a draw that a fork() cut in two: the child notices, and
 * is just clearing the state when another signal handler makes one more.
 */
static volatile pid_t second_child = -1;

static void
fork_and_draw_again(void)
{
	second_child = fork_and_draw();
}

static pid_t
fork_to_clear(void)
{
	pid_t pid = fork();

	if (pid == 0)
		arc4random_port_when_half_cleared(fork_and_draw_again);
	return pid;
}

static void
t_fork_while_clearing(void)
{
	mid_forker = fork_to_clear;
	entropy_hook = mid_fork;
	(void)arc4random();
	CHECK(mid_child != -1);
	if (mid_child == 0) {
		if (second_child == -1)
			_exit(3);
		if (second_child != 0)
			wait_ok(second_child);
		_exit(!draws_look_random());
	}
	wait_ok(mid_child);
}

/*
 * A4 FIX (#11): rs says that the state is there, so it must be stored last.
 * Where the compiler stored it first, a child that a signal handler forked in
 * between, and that drew in a fork handler, crashed.  The source cannot show
 * the order, so step through the machine code with ptrace(2), from the last
 * system call before the stores.
 */
void	arc4random_port_where(void *[2]);

/* A child that stops before its first draw; -1 if it cannot be traced. */
static pid_t
traced_draw(void)
{
	pid_t pid = fork();
	int st;

	CHECK(pid >= 0);
	if (pid == 0) {
		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0)
			_exit(1);
		raise(SIGSTOP);
		(void)arc4random();
		_exit(0);
	}
	CHECK(waitpid(pid, &st, 0) == pid);
	return WIFSTOPPED(st) ? pid : -1;
}

static int
is_set(pid_t pid, void *where)
{
	long v;

	errno = 0;
	v = ptrace(PTRACE_PEEKDATA, pid, where, NULL);
	CHECK(errno == 0);
	return v != 0;
}

static void
t_state_stored_last(void)
{
	void *w[2];
	pid_t pid;
	int st, i, stops = 0;

	arc4random_port_where(w);
	if ((pid = traced_draw()) == -1)
		skip("ptrace(2) is not allowed here");
	CHECK(!is_set(pid, w[0]) && !is_set(pid, w[1]));
	do {				/* how many stops until it is there? */
		CHECK(ptrace(PTRACE_SYSCALL, pid, NULL, NULL) == 0);
		CHECK(waitpid(pid, &st, 0) == pid && WIFSTOPPED(st));
		stops++;
	} while (!is_set(pid, w[0]));
	kill(pid, SIGKILL);
	CHECK(waitpid(pid, &st, 0) == pid);

	CHECK((pid = traced_draw()) != -1);
	for (i = 1; i < stops; i++) {
		CHECK(ptrace(PTRACE_SYSCALL, pid, NULL, NULL) == 0);
		CHECK(waitpid(pid, &st, 0) == pid && WIFSTOPPED(st));
	}
	CHECK(!is_set(pid, w[0]) && !is_set(pid, w[1]));
	for (i = 0; !is_set(pid, w[0]); i++) {
		if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) != 0) {
			CHECK(i == 0);
			kill(pid, SIGKILL);
			skip("this kernel cannot step through a program");
		}
		CHECK(waitpid(pid, &st, 0) == pid);
		/* Linux 6.18 on an e5500 (ppc64): it accepts, and runs on */
		if (i == 0 && WIFEXITED(st))
			skip("this kernel cannot step through a program");
		CHECK(WIFSTOPPED(st));
		CHECK(i < 100000);
	}
	st = is_set(pid, w[1]);
	kill(pid, SIGKILL);
	if (!st)
		fprintf(stderr, "rs is stored before rsx\n");
	CHECK(st);
}

/*
 * A4 FIX (#10): the first draw of all, by PID 1 of a PID namespace, and a
 * signal handler that makes a child which is PID 1 as well.  There was nothing
 * yet that the kernel could have wiped, so the child did not notice.
 */
static pid_t
clone_pid1(void)
{
	return (pid_t)syscall(SYS_clone, SIGCHLD | CLONE_NEWPID, 0, 0, 0, 0);
}

static void
first_draw_as_pid1(void)
{
	uint32_t mine[2], childs[2];
	int fds[2], st;

	if (getpid() != 1 || pipe(fds) != 0)
		_exit(PID1_ERROR);
	mid_forker = clone_pid1;
	entropy_hook = mid_fork;
	mine[0] = arc4random();
	mine[1] = arc4random();
	if (mid_child == 0) {
		if (getpid() != 1)
			_exit(PID1_NOT_PID1);
		_exit(write(fds[1], mine, sizeof(mine)) != sizeof(mine));
	}
	if (mid_child < 0)
		_exit(PID1_NO_NS);
	if (read(fds[0], childs, sizeof(childs)) != sizeof(childs) ||
	    waitpid(mid_child, &st, 0) != mid_child || st != 0)
		_exit(PID1_ERROR);
	_exit(memcmp(mine, childs, sizeof(mine)) == 0 ? PID1_RETURNED : 0);
}

static void
t_first_draw_pid1(void)
{
	pid_t pid, p1;
	int st;

	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		if (unshare(CLONE_NEWUSER | CLONE_NEWPID) != 0)
			_exit(PID1_NO_NS);
		p1 = fork();
		if (p1 == 0)
			first_draw_as_pid1();
		if (p1 < 0 || waitpid(p1, &st, 0) != p1 || !WIFEXITED(st))
			_exit(PID1_ERROR);
		_exit(WEXITSTATUS(st));
	}
	CHECK(waitpid(pid, &st, 0) == pid);
	CHECK(WIFEXITED(st));
	if (WEXITSTATUS(st) == PID1_NO_NS)
		skip("no new PID namespace can be made here");
	if (WEXITSTATUS(st) == PID1_RETURNED &&
	    (arc4random(), arc4random_port_wipeonfork()) == 0)
		skip("only the process ID tells, in a build or on a kernel "
		    "without the wipe (documented)");
	CHECK(WEXITSTATUS(st) == 0);
}

/* 1 if the byte cannot be read */
static int
unreadable(const volatile void *p)
{
	int fds[2], r;

	CHECK(pipe(fds) == 0);
	r = write(fds[1], (const void *)p, 1) < 0 && errno == EFAULT;
	close(fds[0]);
	close(fds[1]);
	return r;
}

/*
 * A4 FIX (#8): a guard page on each side of the state.  Without them it lay
 * where the kernel put it, on Linux right below the program's last mapping:
 * an overflow or over-read there reached the key.
 */
static void
t_state_guarded(void)
{
	uintptr_t p, pg = (uintptr_t)sysconf(_SC_PAGESIZE);
	size_t len;
	char *around;

	/* something of the program's right above and below, if possible */
	around = mmap(NULL, 4 * pg, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(around != MAP_FAILED);
	(void)arc4random();
	p = (uintptr_t)arc4random_port_rsx(&len) & ~(pg - 1);
	CHECK(!unreadable((void *)p));
	CHECK(unreadable((void *)(p - 1)));
	p = ((uintptr_t)arc4random_port_rsx(&len) + len + pg - 1) & ~(pg - 1);
	CHECK(unreadable((void *)p));
}

/*
 * A4 FIX (#8): the count of bytes left says where the next ones are read and
 * then cleared.  Overwritten, it must end the program, not clear memory
 * somewhere else.
 */
static void
t_state_spoiled(void)
{
	struct rs_view *rs;

	(void)arc4random();
	rs = arc4random_port_rs();
	rs->have = sizeof(((struct rsx_view *)0)->buf) + 64;
	(void)arc4random();
}

static void
t_state_spoiled_buf(void)
{
	struct rs_view *rs;
	unsigned char b[64];

	(void)arc4random();
	rs = arc4random_port_rs();
	rs->have = (size_t)0 - 4096;
	arc4random_buf(b, sizeof(b));
}

/*
 * A4 FIX (#10): 40 bytes of each buffer are the next key, so more than the
 * rest cannot be left; and no more than 2 MiB can be left until a new seed.
 */
static void
t_state_spoiled_little(void)
{
	struct rs_view *rs;

	(void)arc4random();
	rs = arc4random_port_rs();
	rs->have = sizeof(((struct rsx_view *)0)->buf) - 32;
	(void)arc4random();
}

static void
t_state_spoiled_count(void)
{
	struct rs_view *rs;

	(void)arc4random();
	rs = arc4random_port_rs();
	rs->count = (size_t)1 << 40;
	(void)arc4random();
}

/*
 * A4 FIX (#7): the generator left its key on the stack, below its caller's
 * frame.  Look for it there after every draw that changed the key.
 */
enum { DEAD_WORDS = 4096 };
static uint32_t dead_stack[DEAD_WORDS];

static __attribute__((__noinline__)) void
clear_dead_stack(void)
{
	volatile uint32_t w[DEAD_WORDS + 1024];
	int i;

	for (i = 0; i < DEAD_WORDS + 1024; i++)
		w[i] = 0;
	(void)w[0];
}

static __attribute__((__noinline__)) void
draw_and_look(void *buf, size_t n)
{
	volatile uint32_t *sp;
	int i;

	arc4random_buf(buf, n);
	sp = (volatile uint32_t *)((uintptr_t)__builtin_frame_address(0) &
	    ~(uintptr_t)15) - DEAD_WORDS;
	for (i = 0; i < DEAD_WORDS; i++)
		dead_stack[i] = sp[i];
}

/*
 * The key, each word changed by KEY_MASK: otherwise the compiler may keep this
 * test's own copy in registers, which the functions it calls then save on the
 * stack (clang, on aarch64 and riscv64).
 */
#define KEY_MASK	0x5a5a5a5aU

static __attribute__((__noinline__)) void
masked_key(uint32_t *to)
{
	const volatile uint32_t *from = &rsx_view()->chacha.input[4];
	int i;

	for (i = 0; i < 8; i++)
		to[i] = from[i] ^ KEY_MASK;
}

static void
t_no_key_on_stack(void)
{
	unsigned char out[700];
	u32 key[2][8];
	int i, j, k, w, found = 0;

	if (SANITIZED)
		skip("it reads below the stack pointer, which a sanitizer forbids");
	(void)arc4random();
	/* the dynamic linker saves registers when it binds a function */
	draw_and_look(out, sizeof(out));
	for (i = 0; i < 20; i++) {
		if (i % 5 == 0)		/* a new seed, too */
			((struct rs_view *)arc4random_port_rs())->count = 0;
		masked_key(key[0]);
		clear_dead_stack();
		draw_and_look(out, sizeof(out));
		masked_key(key[1]);
		for (k = 0; k < 2; k++)
			for (w = 0; w < 8; w++)
				for (j = 0; j < DEAD_WORDS; j++)
					if (key[k][w] != KEY_MASK &&
					    (dead_stack[j] ^ KEY_MASK) ==
					    key[k][w]) {
						found++;
						break;
					}
	}
	if (found != 0)
		fprintf(stderr, "%d words of the generator's keys left on "
		    "the stack by 20 draws\n", found);
	CHECK(found == 0);
}

static const struct test {
	const char	*name;
	void		(*fn)(void);
	int		signal;		/* expected fatal signal, 0 = exit 0 */
} tests[] = {
	{ "chacha_kat",		t_chacha_kat,		0 },
	{ "buf_lengths",	t_buf_lengths,		0 },
	{ "u32_bits",		t_u32_bits,		0 },
	{ "no_leftover_output",	t_no_leftover_output,	0 },
	{ "rekey_each_block",	t_rekey_each_block,	0 },
	{ "uniform_small",	t_uniform_small,	0 },
	{ "uniform_bias",	t_uniform_bias,		0 },
	{ "reseed_interval",	t_reseed_interval,	0 },
	{ "fork",		t_fork,			0 },
	{ "fork_raw",		t_fork_raw,		0 },
	{ "fork_nested",	t_fork_nested,		0 },
	{ "threads",		t_threads,		0 },
	{ "fork_threads",	t_fork_threads,		0 },
	{ "mode",		t_mode,			0 },
	{ "fork_torn_init",	t_fork_torn_init,	0 },
	{ "fork_state_cleared",	t_fork_state_cleared,	0 },
	{ "not_in_core_dumps",	t_not_in_core_dumps,	0 },
	{ "fork_in_seed",	t_fork_in_seed,		0 },
	{ "fork_in_seed_raw",	t_fork_in_seed_raw,	0 },
	{ "fork_in_seed_nested", t_fork_in_seed_nested,	0 },
	{ "fork_in_reseed",	t_fork_in_reseed,	0 },
	{ "fork_in_reseed_raw",	t_fork_in_reseed_raw,	0 },
	{ "fork_in_draw",	t_fork_in_draw,		0 },
	{ "fork_in_draw_raw",	t_fork_in_draw_raw,	0 },
	{ "fork_in_draw_nested", t_fork_in_draw_nested,	0 },
	{ "clearing_interrupted", t_clearing_interrupted, 0 },
	{ "fork_while_clearing", t_fork_while_clearing,	0 },
	{ "first_draw_pid1",	t_first_draw_pid1,	0 },
	{ "state_stored_last",	t_state_stored_last,	0 },
	{ "state_guarded",	t_state_guarded,	0 },
	{ "state_spoiled",	t_state_spoiled,	SIGKILL },
	{ "state_spoiled_buf",	t_state_spoiled_buf,	SIGKILL },
	{ "state_spoiled_little", t_state_spoiled_little, SIGKILL },
	{ "state_spoiled_count", t_state_spoiled_count,	SIGKILL },
	{ "no_key_on_stack",	t_no_key_on_stack,	0 },
	{ "entropy_fail",	t_entropy_fail,		SIGKILL },
	{ "entropy_fail_raw_child", t_entropy_fail_raw_child, 0 },
	{ "entropy_fail_pid1",	t_entropy_fail_pid1,	0 },
};
#define NTESTS	(sizeof(tests) / sizeof(tests[0]))

static int
run(const struct test *t, const char *self)
{
	int st;
	pid_t pid;

	pid = fork();
	if (pid < 0)
		return 0;
	if (pid == 0) {
		alarm(TIMEOUT_SECS);
		execl(self, self, t->name, (char *)NULL);
		_exit(127);
	}
	if (waitpid(pid, &st, 0) != pid)
		return 0;
	if (WIFEXITED(st) && WEXITSTATUS(st) == EXIT_SKIP)
		return 2;
	if (WIFSIGNALED(st) && WTERMSIG(st) != t->signal)
		fprintf(stderr, "%s: killed by signal %d\n", t->name,
		    WTERMSIG(st));
	if (t->signal == 0)
		return WIFEXITED(st) && WEXITSTATUS(st) == 0;
	return WIFSIGNALED(st) && WTERMSIG(st) == t->signal;
}

int
main(int argc, char *argv[])
{
	const char *label = getenv("ARC4TEST_LABEL");
	size_t i;
	int failures = 0;

	if (argc == 2 && strcmp(argv[1], "-l") == 0) {
		for (i = 0; i < NTESTS; i++)
			puts(tests[i].name);
		return 0;
	}
	if (argc == 2) {
		for (i = 0; i < NTESTS; i++)
			if (strcmp(argv[1], tests[i].name) == 0) {
				tests[i].fn();
				return 0;
			}
		fprintf(stderr, "no test %s\n", argv[1]);
		return 2;
	}
	for (i = 0; i < NTESTS; i++) {
		int ok = run(&tests[i], "/proc/self/exe");

		printf("%s%-24s %s\n", label ? label : "", tests[i].name,
		    ok == 2 ? "skipped (reason above)" :
		    ok ? "ok" : "FAIL");
		if (!ok)
			failures++;
	}
	return failures != 0;
}
