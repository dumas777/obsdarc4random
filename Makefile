# arc4random-musl: OpenBSD's arc4random(3) for Linux C libraries without
# it (musl; glibc before 2.36).  Works with BSD make and GNU make.
#
#   make              libarc4random.a, libarc4random.so
#   make test         build and run the tests
#   make gnu-test     clean, then the tests built only with GNU: gcc,
#                     ld.bfd, ar, nm
#   make llvm-test    clean, then the tests built only with LLVM: clang,
#                     ld.lld, llvm-ar, llvm-nm
#   (both toolchains are supported equally; CC, AR, NM, LDFLAGS override)
#   make sanitize     the tests under ASan+UBSan (glibc; on musl clang
#                     with compiler-rt: Void's gcc has no sanitizer
#                     runtimes)
#   make fuzz         differential fuzzer, built-in driver, FUZZ_SECS
#                     (without ASan: FUZZ_SAN="-fsanitize=undefined
#                      -fsanitize-trap=undefined")
#   make tsan         the thread and fork tests under TSan (gcc or clang;
#                     not on Void's musl: clang's TSan crashes at start)
#   make fuzz-libfuzzer CC=clang     coverage-guided, ASan+UBSan
#   make fuzz-msan CC=clang          coverage-guided, MemorySanitizer
#                     (clang only: gcc has neither libFuzzer nor MSan)
#   make install      PREFIX=/usr/local, DESTDIR supported
#   make clean

CC ?=		cc
AR ?=		ar
NM ?=		nm
CFLAGS ?=	-O2 -g
PREFIX ?=	/usr/local
SOVERSION =	0

# The CPU's branch protection (A4 FIX #6), where the compiler has it for
# this processor (x86_64 and aarch64): landing pads for indirect branches,
# and return addresses kept on the CPU's shadow stack or signed.  A program
# gets the shadow stack only if every library it loads is built for it.
# "make HARDEN=0" builds without.
HARDEN ?=	1
HARDEN_BRANCH != [ "$(HARDEN)" = 0 ] || \
		for f in -fcf-protection=full -mbranch-protection=standard; do \
		    echo 'int main(void) { return 0; }' | $(CC) -Werror $$f \
		    -x c -o a4_probe.out - >/dev/null 2>&1 && \
		    printf '%s ' "$$f"; \
		done; rm -f a4_probe.out

A4_CFLAGS =	-std=gnu11 -fPIC -fvisibility=hidden -Wall -Icompat \
		$(HARDEN_BRANCH)
LIBS =		-lpthread

SRCS =		arc4random_port.c compat/arc4random.h include/arc4random.h \
		upstream/arc4random.c upstream/arc4random_uniform.c \
		upstream/chacha_private.h

all: libarc4random.a libarc4random.so

arc4random.o: $(SRCS)
	$(CC) $(CFLAGS) $(CPPFLAGS) $(A4_CFLAGS) -c arc4random_port.c -o $@

libarc4random.a: arc4random.o
	rm -f $@
	$(AR) rcs $@ arc4random.o

libarc4random.so.$(SOVERSION): arc4random.o
	$(CC) $(CFLAGS) $(LDFLAGS) -shared \
	    -Wl,-soname,libarc4random.so.$(SOVERSION) -o $@ arc4random.o $(LIBS)

libarc4random.so: libarc4random.so.$(SOVERSION)
	ln -sf libarc4random.so.$(SOVERSION) $@

# --- tests ---------------------------------------------------------------
#
# The suite links the library statically, built with getentropy renamed so
# the tests can count reseeds and make it fail; the _nowipe copy forces the
# fork detection used on kernels without MADV_WIPEONFORK.

TEST_DEFS =	-Dgetentropy=arc4test_getentropy -DARC4RANDOM_TEST_HOOKS

tests/port.o: $(SRCS)
	$(CC) $(CFLAGS) $(CPPFLAGS) $(A4_CFLAGS) $(TEST_DEFS) \
	    -c arc4random_port.c -o $@

tests/port_nowipe.o: $(SRCS)
	$(CC) $(CFLAGS) $(CPPFLAGS) $(A4_CFLAGS) $(TEST_DEFS) \
	    -DARC4RANDOM_NO_WIPEONFORK -c arc4random_port.c -o $@

tests/arc4random_test: tests/arc4random_test.c tests/port.o
	$(CC) $(CFLAGS) $(LDFLAGS) -Wall -o $@ tests/arc4random_test.c tests/port.o $(LIBS)

tests/arc4random_test_nowipe: tests/arc4random_test.c tests/port_nowipe.o
	$(CC) $(CFLAGS) $(LDFLAGS) -Wall -DARC4RANDOM_NO_WIPEONFORK -o $@ \
	    tests/arc4random_test.c tests/port_nowipe.o $(LIBS)

tests/link_test: tests/link_test.c libarc4random.so
	$(CC) $(CFLAGS) $(LDFLAGS) -Wall -Iinclude -o $@ tests/link_test.c \
	    -L. -larc4random -ldl

# The differential fuzzer (tests/fuzz_model.c), unsanitised, for a short
# run and the regression replays in "make test".
FUZZ_DEFS =	-Dgetentropy=arc4fuzz_getentropy -DARC4RANDOM_TEST_HOOKS

tests/port_fuzz.o: $(SRCS)
	$(CC) $(CFLAGS) $(CPPFLAGS) $(A4_CFLAGS) $(FUZZ_DEFS) \
	    -c arc4random_port.c -o $@

tests/fuzz_model: tests/fuzz_model.c tests/port_fuzz.o
	$(CC) $(CFLAGS) $(LDFLAGS) -Wall -o $@ tests/fuzz_model.c tests/port_fuzz.o $(LIBS)

TESTS =		tests/arc4random_test tests/arc4random_test_nowipe \
		tests/link_test tests/fuzz_model

test: all $(TESTS)
	@rc=0; \
	./tests/arc4random_test || rc=1; \
	ARC4TEST_LABEL="nowipe: " ./tests/arc4random_test_nowipe || rc=1; \
	LD_LIBRARY_PATH=. ./tests/link_test || rc=1; \
	NM="$(NM)" sh tests/check_exports.sh libarc4random.so || rc=1; \
	NM="$(NM)" sh tests/check_no_hooks.sh libarc4random.a \
	    libarc4random.so.$(SOVERSION) || rc=1; \
	sh tests/check_branch.sh libarc4random.so \
	    "$(CC) $(CFLAGS) $(LDFLAGS)" $(HARDEN) || rc=1; \
	sh tests/check_install.sh "$(MAKE)" \
	    libarc4random.so.$(SOVERSION) || rc=1; \
	./tests/fuzz_model -t 3 >/dev/null 2>&1 || { \
	    echo "fuzz_model               FAIL"; rc=1; }; \
	set -- tests/regressions/*.bin; \
	if [ -e "$$1" ]; then ./tests/fuzz_model "$$@" || rc=1; fi; \
	exit $$rc

SAN =		-fsanitize=address,undefined -fno-sanitize-recover=all \
		-fno-omit-frame-pointer

tests/arc4random_test_san: tests/arc4random_test.c $(SRCS)
	$(CC) -O1 -g $(SAN) $(CPPFLAGS) $(A4_CFLAGS) $(TEST_DEFS) \
	    -c arc4random_port.c -o tests/port_san.o
	$(CC) -O1 -g $(SAN) $(LDFLAGS) -Wall -o $@ tests/arc4random_test.c \
	    tests/port_san.o $(LIBS)

sanitize: tests/arc4random_test_san
	ARC4TEST_LABEL="asan: " ./tests/arc4random_test_san

gnu-test:
	$(MAKE) clean
	$(MAKE) test CC=gcc AR=ar NM=nm LDFLAGS="$(LDFLAGS) -fuse-ld=bfd"

llvm-test:
	$(MAKE) clean
	$(MAKE) test CC=clang AR=llvm-ar NM=llvm-nm LDFLAGS="$(LDFLAGS) -fuse-ld=lld"

# --- fuzzing -------------------------------------------------------------
#
# A failing input from "make fuzz" is saved as tests/fuzz-crash.bin; replay
# it with ./tests/fuzz_model_san tests/fuzz-crash.bin.  Inputs that ever
# found a bug go into tests/regressions/, which "make test" replays.

FUZZ_SECS =	60
FUZZ_SAN =	-fsanitize=address,undefined -fno-sanitize-recover=all
FUZZ_FLAGS =	-O1 -g -fno-omit-frame-pointer

tests/fuzz_model_san: tests/fuzz_model.c $(SRCS)
	$(CC) $(FUZZ_FLAGS) $(FUZZ_SAN) $(CPPFLAGS) $(A4_CFLAGS) $(FUZZ_DEFS) \
	    -c arc4random_port.c -o tests/port_fuzz_san.o
	$(CC) $(FUZZ_FLAGS) $(FUZZ_SAN) $(LDFLAGS) -Wall -o $@ tests/fuzz_model.c \
	    tests/port_fuzz_san.o $(LIBS)

fuzz: tests/fuzz_model_san
	./tests/fuzz_model_san -t $(FUZZ_SECS) -o tests/fuzz-crash.bin

tests/fuzz_model_libfuzzer: tests/fuzz_model.c $(SRCS)
	$(CC) $(FUZZ_FLAGS) -fsanitize=fuzzer-no-link,address,undefined \
	    -fno-sanitize-recover=all $(CPPFLAGS) $(A4_CFLAGS) $(FUZZ_DEFS) \
	    -c arc4random_port.c -o tests/port_fuzz_lf.o
	$(CC) $(FUZZ_FLAGS) -fsanitize=fuzzer,address,undefined \
	    -fno-sanitize-recover=all -Wall -DA4_LIBFUZZER -o $@ \
	    tests/fuzz_model.c tests/port_fuzz_lf.o $(LIBS)

fuzz-libfuzzer: tests/fuzz_model_libfuzzer
	mkdir -p tests/corpus tests/lf-crashes
	./tests/fuzz_model_libfuzzer -max_total_time=$(FUZZ_SECS) \
	    -max_len=4096 -rss_limit_mb=4096 \
	    -artifact_prefix=tests/lf-crashes/ tests/corpus

tests/fuzz_model_msan: tests/fuzz_model.c $(SRCS)
	$(CC) $(FUZZ_FLAGS) -fsanitize=fuzzer-no-link,memory \
	    -fsanitize-memory-track-origins $(CPPFLAGS) $(A4_CFLAGS) \
	    $(FUZZ_DEFS) -c arc4random_port.c -o tests/port_fuzz_msan.o
	$(CC) $(FUZZ_FLAGS) -fsanitize=fuzzer,memory \
	    -fsanitize-memory-track-origins -Wall -DA4_LIBFUZZER -o $@ \
	    tests/fuzz_model.c tests/port_fuzz_msan.o $(LIBS)

fuzz-msan: tests/fuzz_model_msan
	mkdir -p tests/corpus tests/lf-crashes
	./tests/fuzz_model_msan -max_total_time=$(FUZZ_SECS) -max_len=4096 \
	    -artifact_prefix=tests/lf-crashes/ tests/corpus

# Data races: the suite (its thread and fork tests) under ThreadSanitizer.
# Where it stops at start with "unexpected memory mapping" (gcc 14 under
# WSL2's Linux 6.18), run ./tests/arc4random_test_tsan under setarch -R.
tests/arc4random_test_tsan: tests/arc4random_test.c $(SRCS)
	$(CC) -O1 -g -fsanitize=thread $(CPPFLAGS) $(A4_CFLAGS) $(TEST_DEFS) \
	    -c arc4random_port.c -o tests/port_tsan.o
	$(CC) -O1 -g -fsanitize=thread $(LDFLAGS) -Wall -o $@ tests/arc4random_test.c \
	    tests/port_tsan.o $(LIBS)

tsan: tests/arc4random_test_tsan
	ARC4TEST_LABEL="tsan: " ./tests/arc4random_test_tsan

# --- install -------------------------------------------------------------

# The library is renamed into place, never written over the old one: programs
# that use it have that file mapped and would crash (tests/check_install.sh).
install: all
	mkdir -p $(DESTDIR)$(PREFIX)/include $(DESTDIR)$(PREFIX)/lib \
	    $(DESTDIR)$(PREFIX)/share/man/man3
	cp include/arc4random.h $(DESTDIR)$(PREFIX)/include/
	cp libarc4random.a $(DESTDIR)$(PREFIX)/lib/
	cp libarc4random.so.$(SOVERSION) \
	    $(DESTDIR)$(PREFIX)/lib/libarc4random.so.$(SOVERSION).new
	chmod 755 $(DESTDIR)$(PREFIX)/lib/libarc4random.so.$(SOVERSION).new
	mv -f $(DESTDIR)$(PREFIX)/lib/libarc4random.so.$(SOVERSION).new \
	    $(DESTDIR)$(PREFIX)/lib/libarc4random.so.$(SOVERSION)
	ln -sf libarc4random.so.$(SOVERSION) \
	    $(DESTDIR)$(PREFIX)/lib/libarc4random.so
	cp upstream/arc4random.3 $(DESTDIR)$(PREFIX)/share/man/man3/
	for f in arc4random_buf arc4random_uniform; do \
	    echo ".so man3/arc4random.3" > \
	        $(DESTDIR)$(PREFIX)/share/man/man3/$$f.3; \
	done

clean:
	rm -f arc4random.o libarc4random.a libarc4random.so \
	    libarc4random.so.$(SOVERSION) tests/*.o $(TESTS) \
	    tests/arc4random_test_san tests/arc4random_test_tsan \
	    tests/fuzz_model_san tests/fuzz_model_libfuzzer \
	    tests/fuzz_model_msan tests/entry_marks a4_probe.out
	rm -f tests/install-tmp/in-use tests/install-tmp/log \
	    tests/install-tmp/p/lib/libarc4random.* \
	    tests/install-tmp/p/include/arc4random.h \
	    tests/install-tmp/p/share/man/man3/arc4random*.3
	for d in tests/install-tmp/p/share/man/man3 \
	    tests/install-tmp/p/share/man tests/install-tmp/p/share \
	    tests/install-tmp/p/include tests/install-tmp/p/lib \
	    tests/install-tmp/p tests/install-tmp; do \
	    if [ -d $$d ]; then rmdir $$d; fi; done

.PHONY: all test gnu-test llvm-test sanitize fuzz fuzz-libfuzzer fuzz-msan tsan \
		install clean
