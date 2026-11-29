/*
 * Differential fuzzer: the library against an independent model.
 *
 * The input is a seed for the entropy source, then a list of operations
 * (arc4random_buf of various sizes, arc4random, arc4random_uniform, and a
 * state wipe as a fork child sees it).  Every byte the library returns
 * must equal the model's, and after every operation the library's
 * keystream buffer and ChaCha state must equal the model's too.  The
 * model follows OpenBSD's construction, but its ChaCha20 is written from
 * the specification, not taken from upstream/chacha_private.h.
 *
 * Built two ways:
 *   -DA4_LIBFUZZER   libFuzzer entry point (make fuzz-libfuzzer CC=clang)
 *   otherwise        a built-in driver: ./fuzz_model [-t secs] [-s seed]
 *                    [file ...]; with files, replay them.  On failure
 *                    the input is saved with -o file.
 *
 * The library is linked statically, built with getentropy renamed to
 * arc4fuzz_getentropy (below).
 */
#define _GNU_SOURCE
#include <sys/types.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "../include/arc4random.h"

/* in the library (hidden; test builds only) */
const void *arc4random_port_rsx(size_t *);
void	arc4random_port_wipe(void);

#define KEYSZ		32
#define IVSZ		8
#define RSBUFSZ		1024
#define REKEY_BASE	(1024 * 1024)
#define MAX_OUTPUT	(6 * 1024 * 1024)	/* per input */

static void
fail(const char *what)
{
	fprintf(stderr, "fuzz_model: %s\n", what);
	abort();
}

/* ------------------------------------------------------------------ */
/* Entropy: a deterministic stream from the input's seed               */
/* ------------------------------------------------------------------ */

static uint64_t ent_state;

static uint64_t
splitmix64(uint64_t *s)
{
	uint64_t z = (*s += 0x9e3779b97f4a7c15ull);

	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
	return z ^ (z >> 31);
}

static void
entropy(void *buf, size_t len)
{
	unsigned char *p = buf;
	size_t i;

	for (i = 0; i < len; i++)
		p[i] = (unsigned char)splitmix64(&ent_state);
}

/* model and library each draw from their own copy of the stream */
static uint64_t lib_ent, model_ent;

int
arc4fuzz_getentropy(void *buf, size_t len)
{
	if (len > 256) {
		errno = EIO;
		return -1;
	}
	ent_state = lib_ent;
	entropy(buf, len);
	lib_ent = ent_state;
	return 0;
}

/* ------------------------------------------------------------------ */
/* The model                                                          */
/* ------------------------------------------------------------------ */

static uint32_t
rotl(uint32_t v, int c)
{
	return (v << c) | (v >> (32 - c));
}

#define QR(a, b, c, d) do {						\
	a += b; d ^= a; d = rotl(d, 16);				\
	c += d; b ^= c; b = rotl(b, 12);				\
	a += b; d ^= a; d = rotl(d, 8);					\
	c += d; b ^= c; b = rotl(b, 7);					\
} while (0)

static uint32_t
le32(const unsigned char *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
	    (uint32_t)p[3] << 24;
}

/* RFC 8439 section 2.3, with the original 64-bit counter and nonce */
static void
chacha20_block(const uint32_t in[16], unsigned char out[64])
{
	uint32_t x[16];
	int i;

	memcpy(x, in, sizeof(x));
	for (i = 0; i < 10; i++) {
		QR(x[0], x[4], x[8], x[12]);
		QR(x[1], x[5], x[9], x[13]);
		QR(x[2], x[6], x[10], x[14]);
		QR(x[3], x[7], x[11], x[15]);
		QR(x[0], x[5], x[10], x[15]);
		QR(x[1], x[6], x[11], x[12]);
		QR(x[2], x[7], x[8], x[13]);
		QR(x[3], x[4], x[9], x[14]);
	}
	for (i = 0; i < 16; i++) {
		uint32_t v = x[i] + in[i];

		out[4 * i] = (unsigned char)v;
		out[4 * i + 1] = (unsigned char)(v >> 8);
		out[4 * i + 2] = (unsigned char)(v >> 16);
		out[4 * i + 3] = (unsigned char)(v >> 24);
	}
}

static struct model {
	uint32_t	st[16];		/* ChaCha input block */
	unsigned char	buf[RSBUFSZ];
	size_t		have, count;
	int		allocated;
} m;

/* keystream; like upstream, a partial block still uses up the block */
static void
m_keystream(unsigned char *out, size_t n)
{
	unsigned char blk[64];

	while (n > 0) {
		size_t k = n < 64 ? n : 64;

		chacha20_block(m.st, blk);
		if (++m.st[12] == 0)
			m.st[13]++;
		memcpy(out, blk, k);
		out += k;
		n -= k;
	}
}

static void
m_setup(const unsigned char *kiv)
{
	static const unsigned char sigma[16] = "expand 32-byte k";
	int i;

	for (i = 0; i < 4; i++)
		m.st[i] = le32(sigma + 4 * i);
	for (i = 0; i < 8; i++)
		m.st[4 + i] = le32(kiv + 4 * i);
	m.st[12] = m.st[13] = 0;
	m.st[14] = le32(kiv + KEYSZ);
	m.st[15] = le32(kiv + KEYSZ + 4);
}

static void
m_rekey(const unsigned char *dat)
{
	int i;

	m_keystream(m.buf, sizeof(m.buf));
	if (dat != NULL)
		for (i = 0; i < KEYSZ + IVSZ; i++)
			m.buf[i] ^= dat[i];
	m_setup(m.buf);
	memset(m.buf, 0, KEYSZ + IVSZ);
	m.have = sizeof(m.buf) - KEYSZ - IVSZ;
}

static void
m_stir(void)
{
	unsigned char rnd[KEYSZ + IVSZ], f[4];
	uint32_t fuzz;

	ent_state = model_ent;
	entropy(rnd, sizeof(rnd));
	model_ent = ent_state;
	if (!m.allocated) {
		m.allocated = 1;
		m_setup(rnd);
	} else
		m_rekey(rnd);
	m.have = 0;
	memset(m.buf, 0, sizeof(m.buf));
	m_keystream(f, sizeof(f));
	memcpy(&fuzz, f, sizeof(fuzz));		/* native order, as upstream */
	m.count = REKEY_BASE + fuzz % REKEY_BASE;
}

static void
m_stir_if_needed(size_t len)
{
	if (!m.allocated || m.count <= len)
		m_stir();
	m.count = m.count <= len ? 0 : m.count - len;
}

static void
m_buf(unsigned char *out, size_t n)
{
	m_stir_if_needed(n);
	while (n > 0) {
		if (m.have > 0) {
			size_t k = n < m.have ? n : m.have;
			unsigned char *ks = m.buf + sizeof(m.buf) - m.have;

			memcpy(out, ks, k);
			memset(ks, 0, k);
			out += k;
			n -= k;
			m.have -= k;
		}
		if (m.have == 0)
			m_rekey(NULL);
	}
}

static uint32_t
m_u32(void)
{
	unsigned char *ks;
	uint32_t v;

	m_stir_if_needed(sizeof(v));
	if (m.have < sizeof(v))
		m_rekey(NULL);
	ks = m.buf + sizeof(m.buf) - m.have;
	memcpy(&v, ks, sizeof(v));
	memset(ks, 0, sizeof(v));
	m.have -= sizeof(v);
	return v;
}

static uint32_t
m_uniform(uint32_t bound)
{
	uint32_t r, min;

	if (bound < 2)
		return 0;
	/* 2^32 mod bound, computed differently from upstream */
	min = (uint32_t)((UINT64_C(1) << 32) % bound);
	do
		r = m_u32();
	while (r < min);
	return r % bound;
}

/* what MADV_WIPEONFORK leaves a fork child */
static void
m_wipe(void)
{
	if (!m.allocated)
		return;
	memset(m.st, 0, sizeof(m.st));
	memset(m.buf, 0, sizeof(m.buf));
	m.have = m.count = 0;
}

/* ------------------------------------------------------------------ */
/* One input                                                          */
/* ------------------------------------------------------------------ */

struct rsx_view {
	uint32_t	input[16];
	unsigned char	buf[RSBUFSZ];
};

static void
compare_state(void)
{
	const struct rsx_view *v;
	size_t len;

	v = arc4random_port_rsx(&len);
	if (v == NULL || len != sizeof(*v))
		fail("library state missing or of unexpected size");
	if (memcmp(v->input, m.st, sizeof(m.st)) != 0)
		fail("ChaCha state differs from the model");
	if (memcmp(v->buf, m.buf, sizeof(m.buf)) != 0)
		fail("keystream buffer differs from the model");
}

struct reader {
	const uint8_t	*p;
	size_t		n;
};

static uint32_t
take(struct reader *r, int bytes)
{
	uint32_t v = 0;
	int i;

	for (i = 0; i < bytes; i++) {
		v = v << 8;
		if (r->n > 0) {
			v |= *r->p++;
			r->n--;
		}
	}
	return v;
}

static int first_input = 1;

static void
run_input(const uint8_t *data, size_t size)
{
	struct reader r = { data, size };
	size_t total = 0;
	unsigned char *a, *b;
	uint64_t seed;
	int i;

	seed = (uint64_t)take(&r, 4) << 32;
	seed |= take(&r, 4);
	lib_ent = model_ent = seed;

	/* every input starts from the state a fork child gets */
	if (first_input) {
		first_input = 0;
	} else {
		arc4random_port_wipe();
		m_wipe();
	}

	while (r.n > 0 && total < MAX_OUTPUT) {
		uint8_t op = (uint8_t)take(&r, 1);
		size_t len = 0;

		switch (op % 8) {
		case 0:				/* small buffer */
			len = take(&r, 2) % 2100;
			break;
		case 1:				/* up to ~1 MiB */
			len = (size_t)take(&r, 2) * 16;
			break;
		case 2:				/* across reseeds */
			len = REKEY_BASE + take(&r, 3) % (2 * REKEY_BASE);
			break;
		case 3: {			/* arc4random() */
			int n = 1 + (int)(take(&r, 1) % 64);

			for (i = 0; i < n; i++)
				if (arc4random() != m_u32())
					fail("arc4random differs");
			total += 4 * (size_t)n;
			break;
		}
		case 4: {			/* arc4random_uniform() */
			uint32_t bound = take(&r, 4);

			if (op & 0x80)
				bound >>= op & 31;	/* small bounds too */
			if (arc4random_uniform(bound) != m_uniform(bound))
				fail("arc4random_uniform differs");
			total += 4;
			break;
		}
		case 5:				/* fork child's view */
			arc4random_port_wipe();
			m_wipe();
			break;
		case 6:				/* 0..7 bytes */
			len = op >> 5;
			break;
		case 7:				/* exactly what is left */
			len = m.allocated ? m.have : 0;
			break;
		}
		if (op % 8 == 0 || op % 8 == 1 || op % 8 == 2 ||
		    op % 8 == 6 || op % 8 == 7) {
			if (total + len > MAX_OUTPUT)
				len = MAX_OUTPUT - total;
			/* exact-size heap buffers, so ASan sees overruns */
			a = malloc(len ? len : 1);
			b = malloc(len ? len : 1);
			if (a == NULL || b == NULL)
				fail("out of memory");
			arc4random_buf(a, len);
			m_buf(b, len);
			if (memcmp(a, b, len) != 0)
				fail("arc4random_buf differs");
			free(a);
			free(b);
			total += len;
		}
		if (m.allocated)
			compare_state();
	}
}

/* ------------------------------------------------------------------ */
/* Drivers                                                            */
/* ------------------------------------------------------------------ */

#ifdef A4_LIBFUZZER

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	run_input(data, size);
	return 0;
}

#else

static const char *save_path;
static uint8_t *cur;
static size_t cur_len;

static void
save_on_abort(void)
{
	FILE *f;

	if (save_path == NULL || cur == NULL)
		return;
	if ((f = fopen(save_path, "wb")) != NULL) {
		fwrite(cur, 1, cur_len, f);
		fclose(f);
		fprintf(stderr, "fuzz_model: input saved to %s\n", save_path);
	}
}

#include <signal.h>

static void
on_abort(int sig)
{
	(void)sig;
	save_on_abort();
	signal(SIGABRT, SIG_DFL);
	abort();
}

static int
replay(const char *path)
{
	FILE *f = fopen(path, "rb");
	uint8_t *buf;
	long n;

	if (f == NULL) {
		perror(path);
		return 1;
	}
	if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0 ||
	    fseek(f, 0, SEEK_SET) != 0 ||
	    (buf = malloc((size_t)n + 1)) == NULL) {
		perror(path);
		fclose(f);
		return 1;
	}
	if (fread(buf, 1, (size_t)n, f) != (size_t)n) {
		perror(path);
		free(buf);
		fclose(f);
		return 1;
	}
	fclose(f);
	run_input(buf, (size_t)n);
	free(buf);
	return 0;
}

int
main(int argc, char *argv[])
{
	uint64_t rs = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32);
	unsigned long iters = 0;
	double secs = 10;
	time_t end;
	int c, i;

	while ((c = getopt(argc, argv, "t:s:o:")) != -1) {
		switch (c) {
		case 't':
			secs = atof(optarg);
			break;
		case 's':
			rs = strtoull(optarg, NULL, 0);
			break;
		case 'o':
			save_path = optarg;
			break;
		default:
			fprintf(stderr, "usage: fuzz_model [-t secs] [-s seed] "
			    "[-o crashfile] [file ...]\n");
			return 2;
		}
	}
	if (optind < argc) {
		for (i = optind; i < argc; i++)
			if (replay(argv[i]) != 0)
				return 1;
		printf("%-24s ok (%d replayed)\n", "fuzz_model", argc - optind);
		return 0;
	}
	signal(SIGABRT, on_abort);
	fprintf(stderr, "fuzz_model: seed %#llx\n", (unsigned long long)rs);
	end = time(NULL) + (time_t)secs;
	do {
		/* mostly short inputs; now and then a long one */
		size_t len = splitmix64(&rs) % 16 == 0 ?
		    splitmix64(&rs) % 4096 : splitmix64(&rs) % 96;
		size_t j;

		free(cur);
		if ((cur = malloc(len + 1)) == NULL)
			fail("out of memory");
		for (j = 0; j < len; j++)
			cur[j] = (uint8_t)splitmix64(&rs);
		cur_len = len;
		run_input(cur, len);
		iters++;
	} while (time(NULL) < end);
	printf("%-24s ok (%lu inputs)\n", "fuzz_model", iters);
	return 0;
}

#endif /* !A4_LIBFUZZER */
