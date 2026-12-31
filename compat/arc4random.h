/*
 * Copyright (c) 1996, David Mazieres <dm@uun.org>
 * Copyright (c) 2008, Damien Miller <djm@openbsd.org>
 * Copyright (c) 2013, Markus Friedl <markus@openbsd.org>
 * Copyright (c) 2014, Theo de Raadt <deraadt@openbsd.org>
 * Copyright (c) 2026 The arc4random-musl authors
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * Linux replacement for OpenBSD's lib/libc/crypt/arc4random.h (rev 1.4,
 * kept as upstream/arc4random.h.openbsd): the OS glue that
 * upstream/arc4random.c includes after declaring its state.
 *
 * Fork safety.  OpenBSD marks the state mapping MAP_INHERIT_ZERO, so a
 * fork child finds it zeroed (rs_count == 0) and reseeds from getentropy
 * on its next call instead of repeating the parent's stream.  Linux 4.14+
 * has the same thing as madvise(MADV_WIPEONFORK), and it also covers forks
 * that bypass libc (a raw clone syscall).  On older kernels the madvise
 * fails: the pthread_atfork child handler zeroes the state (A4 FIX #5),
 * and _rs_forkdetect() does when getpid() changes (a raw clone).
 *
 * Locking.  One mutex, as OpenBSD's _ARC4_LOCK.  A fork child must not
 * inherit it held by a thread that does not exist there, so the atfork
 * child handler reinitialises it.  There is deliberately no prepare
 * handler: taking the lock before fork would deadlock against a program
 * whose own prepare handler needs a lock that a thread holds while calling
 * arc4random.  The child never uses whatever the parent's threads left
 * half-written, because the state is zeroed (kernel, child handler or
 * _rs_forkdetect) before its first use there.  What the forking thread
 * itself was in the middle of (fork() in a signal handler) is thrown away
 * and drawn again: see _ARC4_LOCK.
 */
#include <sys/mman.h>

#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK		18	/* Linux 4.14 */
#endif
#ifndef MADV_DONTDUMP
#define MADV_DONTDUMP		16	/* Linux 3.4 */
#endif

static pthread_mutex_t arc4random_mtx = PTHREAD_MUTEX_INITIALIZER;

static int	rs_wipeonfork;		/* the kernel zeroes state in children */
static pid_t	rs_pid;			/* fallback: owner of the state */
static volatile sig_atomic_t rs_forked;	/* fallback: atfork child ran */

/*
 * A4 FIX (#9): a signal handler can interrupt a draw and call fork() (or
 * _Fork(), or clone), and its child then returns into the draw, half-way.
 * With OpenBSD's code the child
 * - put the seed that its parent had just fetched into its own state, and so
 *   drew the same random bytes as its parent from then on, or
 * - went on with the state that the kernel or the child handler had zeroed
 *   meanwhile: a known key, or counts that wrapped round below zero, so that
 *   it read and cleared memory outside rs_buf, or never took a new seed.
 * So such a child throws the state and what it has drawn away, and draws
 * again.  It finds out at the end of the draw: the number of the draw, kept
 * with the state, is gone where the kernel wiped it; the child handler
 * counts; and without a wipe the pid tells.
 * All three are remembered on the stack of the draw itself, because the
 * handler may draw as well before it returns.
 */
struct a4_draw {
	uint64_t	nr;
	unsigned	forks;
	pid_t		pid;		/* 0: rs_draw tells */
};
static volatile uint64_t *rs_draw;	/* next to the state: this draw's nr */
static uint64_t	rs_draws;
static volatile unsigned rs_forks;	/* how often the child handler ran */
static volatile sig_atomic_t rs_drawing; /* rs_drawer is in a draw */
static volatile pthread_t rs_drawer;	/* set before rs_drawing */

#ifdef ARC4RANDOM_TEST_HOOKS
/*
 * For the tests: do() once, when the state is next cleared, between its two
 * parts, as a signal handler might run there.
 */
void	arc4random_port_when_half_cleared(void (*)(void));
static void (*a4_half_cleared)(void);

void
arc4random_port_when_half_cleared(void (*f)(void))
{
	a4_half_cleared = f;
}
#endif

/*
 * Throw the state away: the next draw takes a new seed.
 *
 * A4 FIX (#10): the key and the bytes first, the counts last, and never the
 * other way round (hence the barrier).  A signal handler can come in between
 * whose child draws, in a fork handler for example, or which draws itself
 * although it must not.  That puts a new key and new counts there.  With the
 * key cleared last, the counts then vouched for a key and bytes of zeros.
 * (No test notices if the barrier alone is missing: the tests' own call in
 * between has the same effect.)
 */
static void
a4_forget(void)
{
	if (rsx != NULL)
		memset(rsx, 0, sizeof(*rsx));
	__asm__ __volatile__("" : : : "memory");
#ifdef ARC4RANDOM_TEST_HOOKS
	if (a4_half_cleared != NULL) {
		void (*f)(void) = a4_half_cleared;

		a4_half_cleared = NULL;
		f();
	}
#endif
	if (rs != NULL)
		memset(rs, 0, sizeof(*rs));
}

static void
a4_draw_begin(struct a4_draw *d)
{
	pthread_mutex_lock(&arc4random_mtx);
	rs_drawer = pthread_self();
	rs_drawing = 1;
	d->forks = rs_forks;
	d->nr = ++rs_draws;
	/*
	 * A4 FIX (#10): before the first seed is fetched, not after it, so
	 * that there is something for the kernel to wipe: the pid does not
	 * tell a child that is PID 1 of its namespace from a parent that is.
	 */
	if (rs == NULL && _rs_allocate(&rs, &rsx) == -1)
		_exit(1);		/* as _rs_init() does */
	if (rs_wipeonfork && rs_draw != NULL) {
		d->pid = 0;
		*rs_draw = d->nr;
	} else
		d->pid = getpid();
}

/* 1: we are such a child; again */
static int
a4_draw_end(const struct a4_draw *d)
{
	int handled = d->forks != rs_forks;

	if (!handled && (d->pid != 0 ? d->pid == getpid() :
	    *rs_draw == d->nr)) {
		rs_drawing = 0;
		pthread_mutex_unlock(&arc4random_mtx);
		return 0;
	}
	if (handled)			/* the handler made the lock anew */
		pthread_mutex_lock(&arc4random_mtx);
	a4_forget();
	rs_drawing = 0;
	pthread_mutex_unlock(&arc4random_mtx);
	return 1;
}

/* what upstream's functions have between these two is done again if needed */
#define _ARC4_LOCK()	struct a4_draw a4_draw; do { a4_draw_begin(&a4_draw)
#define _ARC4_UNLOCK()	} while (a4_draw_end(&a4_draw))

/*
 * A4 FIX (#7): OpenBSD's ChaCha leaves the key it was given on the stack,
 * below its caller's frame, and nothing ever cleared it: there it stayed for
 * whoever could read the stack, a fork child, or a core dump, although the
 * state itself is kept from both.  Neither function may become part of its
 * caller, or the two would not use the same part of the stack.
 */
static __attribute__((__noinline__)) void
a4_chacha_blocks(chacha_ctx *x, const u_char *m, u_char *c, uint32_t bytes)
{
	chacha_encrypt_bytes(x, m, c, bytes);
}

static __attribute__((__noinline__)) void
a4_clear_stack(void)
{
	unsigned char b[1024];

	explicit_bzero(b, sizeof(b));
}

static void
a4_chacha(chacha_ctx *x, const u_char *m, u_char *c, uint32_t bytes)
{
	a4_chacha_blocks(x, m, c, bytes);
	a4_clear_stack();
}
#define chacha_encrypt_bytes	a4_chacha

static void
_rs_atfork_child(void)
{
	int ours = rs_drawing && pthread_equal(rs_drawer, pthread_self());

	rs_forked = 1;
	rs_forks++;
	/*
	 * A4 FIX (#1): if another thread was setting the state up when we
	 * forked, the child may see rs without rsx (the stores are not
	 * ordered).  Forget the half-made state; the next call maps a new
	 * one.  The orphaned page is not freed: this child may not own it.
	 * If it was this thread, it goes on with that when the signal handler
	 * that called fork() returns (A4 FIX #9): leave it.
	 */
	if (rs == NULL || rsx == NULL) {
		if (!ours) {
			rs = NULL;
			rsx = NULL;
			rs_draw = NULL;
		}
	} else {
		/*
		 * A4 FIX (#5), hardening: zero a whole state here and now, as
		 * MADV_WIPEONFORK would have, not at the child's first draw
		 * (_rs_forkdetect(), which still runs, for raw clones).  On
		 * kernels without it, every fork child used to hold the
		 * parent's key and buffered keystream until then, from which
		 * the parent's next output follows.
		 */
		a4_forget();
	}
	if (!ours)
		rs_drawing = 0;
	/* reinitialise rather than unlock: the owner is not in this process */
	pthread_mutex_init(&arc4random_mtx, NULL);
}

/*
 * Registered at load: child handlers run in the order of their registration,
 * so those that the program registers later find a cleared state, and may draw.
 */
__attribute__((constructor))
static void
_rs_register_atfork(void)
{
	pthread_atfork(NULL, NULL, _rs_atfork_child);
}

static inline void
_getentropy_fail(void)
{
	/*
	 * A4 FIX (#12): not with raise().  musl's signals the thread ID that
	 * it remembers, in a bare clone(2)'s child that of the parent's
	 * thread, and SIGKILL ends all of the parent.
	 */
	kill(getpid(), SIGKILL);
	/*
	 * A4 FIX (#4): Linux drops a SIGKILL that PID 1 of a PID namespace (a
	 * container's first process, unshare -p -f) sends itself, so this
	 * returned, and upstream's _rs_stir() keyed ChaCha from an
	 * uninitialised buffer.  abort() never returns: where SIGABRT is
	 * dropped too, the C library ends with a fault, which the kernel
	 * always delivers.
	 */
	abort();
}

static inline int
_rs_allocate(struct _rs **rsp, struct _rsx **rsxp)
{
	struct a4_state {
		struct _rs rs;
		struct _rsx rsx;
		uint64_t draw;
	} *p;
	size_t pg = (size_t)sysconf(_SC_PAGESIZE);
	size_t len = (sizeof(*p) + pg - 1) & ~(pg - 1);
	char *area;

	/*
	 * A4 FIX (#8), hardening: with a guard page on each side.  OpenBSD's
	 * kernel places every mapping at random; Linux puts the program's
	 * next one right below this, from where an overflow reached the
	 * counts and the key.
	 */
	if ((area = mmap(NULL, len + 2 * pg, PROT_NONE,
	    MAP_ANON|MAP_PRIVATE, -1, 0)) == MAP_FAILED)
		return (-1);
	if (mprotect(area + pg, len, PROT_READ|PROT_WRITE) != 0) {
		munmap(area, len + 2 * pg);
		return (-1);
	}
	p = (struct a4_state *)(void *)(area + pg);
	/*
	 * A4 FIX (#2), hardening: keep the key out of core dumps.  Best
	 * effort: an error only means the kernel predates Linux 3.4.
	 */
	(void)madvise(p, sizeof(*p), MADV_DONTDUMP);
#ifndef ARC4RANDOM_NO_WIPEONFORK	/* test builds of the fallback */
	if (madvise(p, sizeof(*p), MADV_WIPEONFORK) == 0)
		rs_wipeonfork = 1;
#endif
	rs_pid = getpid();
	rs_forked = 0;
	rs_draw = &p->draw;

	*rsxp = &p->rsx;
	/*
	 * A4 FIX (#11): rs last, since it says that the rest is there: a
	 * signal handler may fork a child here that draws.  gcc turned the
	 * two round.
	 */
	__asm__ __volatile__("" : : : "memory");
	*rsp = &p->rs;
	return (0);
}

static inline void
_rs_forkdetect(void)
{
	pid_t pid;

	if (rs == NULL)
		return;
	/*
	 * A4 FIX (#8), hardening: rs_have says where the next bytes are read
	 * and then cleared.  Overwritten, it made the next draw clear memory
	 * anywhere.  There is no way on.  A4 FIX (#10): nor if it counts
	 * bytes that were used for the next key, or rs_count is more than a
	 * new seed is good for: then none would be taken for a long time.
	 */
	if (rs->rs_have > sizeof(rsx->rs_buf) - KEYSZ - IVSZ ||
	    rs->rs_count > 2 * REKEY_BASE)
		_getentropy_fail();
	if (rs_wipeonfork)
		return;
	pid = getpid();
	if (rs_forked || pid != rs_pid) {
		rs_forked = 0;
		rs_pid = pid;
		/* what MAP_INHERIT_ZERO / MADV_WIPEONFORK would have done */
		a4_forget();
	}
}

#ifdef ARC4RANDOM_TEST_HOOKS
/*
 * For the tests only.  A4 FIX (#3): compiled only into the test builds.
 * Hidden visibility kept them out of the shared library's exports, but in
 * libarc4random.a they were ordinary global symbols, which any object in
 * the program could call (arc4random_port_rsx() returns the key state).
 *
 * The fork detection mode, 1 = MADV_WIPEONFORK, 0 = fallback, -1 = no
 * state yet; and the keystream state, for the backtracking tests.
 */
int	arc4random_port_wipeonfork(void);
const void *arc4random_port_rsx(size_t *);

int
arc4random_port_wipeonfork(void)
{
	return rs == NULL ? -1 : rs_wipeonfork;
}

const void *
arc4random_port_rsx(size_t *lenp)
{
	*lenp = sizeof(*rsx);
	return rsx;
}

/* For the tests: where the pointers to the two parts of the state are. */
void	arc4random_port_where(void *[2]);

void
arc4random_port_where(void *w[2])
{
	w[0] = &rs;
	w[1] = &rsx;
}

/* For the tests: the counts, to change them. */
void	*arc4random_port_rs(void);

void *
arc4random_port_rs(void)
{
	return rs;
}

/* For the tests: replace rsx (to fake a half set-up state); returns it. */
void	*arc4random_port_set_rsx(void *);

void *
arc4random_port_set_rsx(void *p)
{
	void *old = rsx;

	rsx = p;
	return old;
}

/* For the fuzzer: leave the state as a fork child finds it. */
void	arc4random_port_wipe(void);

void
arc4random_port_wipe(void)
{
	pthread_mutex_lock(&arc4random_mtx);
	a4_forget();
	pthread_mutex_unlock(&arc4random_mtx);
}
#endif /* ARC4RANDOM_TEST_HOOKS */
