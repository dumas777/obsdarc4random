# Security review

Date: 2026-11-29. Scope: everything that is compiled into the library.

- **Upstream OpenBSD code, unmodified**, in `upstream/`:
  - `arc4random.c` rev 1.58
  - `arc4random_uniform.c` rev 1.3
  - `chacha_private.h` rev 1.3
- **Port code**: `compat/arc4random.h`, `arc4random_port.c` and `include/arc4random.h`.

Result: **no vulnerabilities were found in the upstream code**. The port had two bugs (#1, #4), now fixed, and gained four hardening changes (#2, #3, #5, #6). Fixes are marked `A4 FIX (#n)` in the source, and each has a test that fails without it. Nothing was changed in `upstream/`, and nothing was sent to OpenBSD.

## Findings

| # | Where | Severity | Status | Finding |
|---|-------|----------|--------|---------|
| 1 | port (`_rs_atfork_child`) | low (crash) | fixed | **A fork child could crash on half-initialised state.** A thread forks while another thread is inside its first arc4random call. `_rs_allocate()` stores `rsx` and then `rs`, but neither the compiler nor the CPU (aarch64 is weakly ordered) guarantees that order. So the child can see `rs` set and `rsx` still NULL, and its first call then dereferences NULL. The fix: the atfork child handler discards a half-made state, and the child maps a new one. Test: `fork_torn_init`. |
| 2 | port (`_rs_allocate`) | low (hardening) | fixed | **The key state went into core dumps.** A core dump (a crash, or `gcore` of a live process) contained the current ChaCha key, from which every later output of that process can be computed. OpenBSD has no equivalent flag here. The fix is `madvise(MADV_DONTDUMP)` on the state mapping. Test: `not_in_core_dumps`, which checks the `dd` VmFlag. |
| 3 | port (test hooks) | low (hardening) | fixed | **The test hooks were in the release libraries.** `arc4random_port_rsx()` (returns the key state), `arc4random_port_set_rsx()`, `arc4random_port_wipe()` and `arc4random_port_wipeonfork()` were compiled into every build. Hidden visibility kept them out of the shared library's exports, but in `libarc4random.a` they were ordinary global symbols that any object in a statically linked program could call, or clash with. Code in the same process can already read its memory, so this is hardening, not an exploitable bug. The fix: they are compiled only with `-DARC4RANDOM_TEST_HOOKS`, which only the test builds pass. Test: `check_no_hooks` (red with GNU `nm` and `llvm-nm` before the fix). Found in the review of 2026-12-03. |
| 4 | port (`_getentropy_fail`) | medium (predictable output) | fixed | **With no entropy, PID 1 of a PID namespace still got numbers.** When `getentropy()` fails, the port's `_getentropy_fail()` only did `raise(SIGKILL)`. Linux drops a SIGKILL that the init process of a PID namespace (a container's first process, `unshare -p -f`, a sandbox) sends itself, so the call returned, and upstream's `_rs_stir()` went on to key ChaCha from its uninitialised seed buffer: stack leftovers. With ASLR off, three runs printed the same numbers. It needs both a failing `getentropy()` (no `getrandom(2)`: a kernel before 3.17, or a seccomp filter that refuses it) and PID 1. The fix: `abort()` after the `raise()`, which never returns (where SIGABRT is dropped too, the C library ends with a fault, which the kernel always delivers). Test: `entropy_fail_pid1`, which makes new user and PID namespaces and skips, with a note, where it cannot (red before the fix with glibc and musl, both builds; also red with `raise(SIGABRT)` in place of `abort()`). The existing `entropy_fail` passed throughout: its runner forks, so it never ran as PID 1. Found in the review of 2026-12-17. |
| 5 | port (`_rs_atfork_child`) | low (hardening) | fixed | **Without `MADV_WIPEONFORK`, every fork child kept its parent's key until its first draw.** On kernels before 4.14 the atfork child handler only marked the state for replacement, and `_rs_forkdetect()` zeroed it at the child's first call. Until then the child held the parent's ChaCha key and buffered keystream, from which the parent's next output can be computed, readable in the child's memory or its core dump. The handler now zeroes the state at once, as the kernel's wipe would; the check at the first call stays, for raw clones. Found while porting the same fix from obsdmalloc (its OBM FIX #26, 2026-12-22, red on Solaris). Test `fork_state_cleared` (red in the `_nowipe` build before). |
| 6 | build | low (hardening) | fixed | **The library was built without the CPU's branch protection.** OpenBSD builds its libc, arc4random included, with landing pads for indirect branches and checked return addresses. The build now adds the nearest that gcc and clang offer, where they accept it: `-fcf-protection=full` on x86_64, `-mbranch-protection=standard` on aarch64 (`make HARDEN=0` builds without). Processors without support ignore it. A program gets x86_64's shadow stack only if every library it loads is built for it, so this one could have kept it off. Test: `check_branch_protection` (`tests/check_branch.sh`). |
| — | tests only | — | fixed | A data race on the stop flag in `fork_threads` (`volatile` replaced with `atomic_int`), found by TSan. A file and memory leak on an error path of the fuzzer's replay, found by scan-build. `link_test` (2026-12-17) checked the functions' addresses, which in a program not built as PIE (Rocky Linux's default) are stubs in the program, so it failed there with the library working; it now checks where the calls bind (`dlsym(RTLD_NEXT)`). |

## Upstream code: reviewed, no vulnerability

These items were checked by hand, then confirmed by fuzzing against an independent model (see Methods).

- **Keystream accounting** (`rs_have`, `rs_count`, `_rs_random_buf`, `_rs_random_u32`): no out-of-bounds access, and no reuse of keystream. Every returned byte equals the specification's ChaCha20 keystream, and the state matches the model after every call.
- **Backtracking resistance**: returned keystream is zeroed at once. The key is replaced (`_rs_init` from fresh keystream) on every 1 KiB refill, and the seed is erased with `explicit_bzero`. Both are covered by tests.
- **Reseeding**: after `REKEY_BASE` plus a random fuzz (1–2 MiB) of output, the generator reseeds from `getentropy`. The fuzz is drawn from the new keystream, so the reseed point can't be predicted. `rs_count` arithmetic cannot underflow (`<=` checks before subtracting).
- **`arc4random_uniform`**: correct rejection sampling. `-upper_bound % upper_bound` is defined unsigned arithmetic equal to 2^32 mod bound. There is no modulo bias, and the loop ends with probability greater than 1/2 per try.
- **`chacha_private.h`**: correct 64-bit block counter carry; byte-wise little-endian loads and stores, so no unaligned access. gcc `-fanalyzer` reports a NULL dereference of `ctarget` (line 210). This is a **false positive**: `ctarget` is set whenever `bytes < 64` at the top of the same iteration, and it is only dereferenced when `bytes < 64`.
- **Integer sanitizer** (`-fsanitize=integer`): it reports the additions, rotations and negation in ChaCha and `arc4random_uniform`. These are deliberate, well-defined unsigned wraparound, not bugs.
- **Failures fail closed**. If `getentropy` fails, the process gets `SIGKILL`, and where a PID namespace's init drops that, `abort()` (#4): no weak fallback. If the state cannot be mapped, the process calls `_exit(1)`. This is upstream behaviour, kept on purpose: a library must not return predictable numbers. It is, though, a silent exit.
- **Informational**: after a reseed, the 4 keystream bytes used for the reseed interval stay on the stack (`rekey_fuzz`). They come from a keystream block that is thrown away and reveal nothing about any output.

## Port code: other points checked

- **Fork safety.** The kernel wipes the state in every child, including a raw `clone` (`MADV_WIPEONFORK`, the counterpart of OpenBSD's `MAP_INHERIT_ZERO`). The fallback (pid check plus atfork flag, which zeroes state as the kernel would) is tested in a separate build.
- **Fork while locked.** The child reinitialises the mutex, and the port takes no lock before fork, so it cannot deadlock against the program's own atfork handlers. In the child, state written mid-update by another thread is always discarded before use.
- **Thread cancellation.** No lock is left held: the only call made under the lock that could be a cancellation point is `getentropy`. musl 1.2.6 disables cancellation around `getrandom` (checked in its disassembly), and glibc 2.41 issues the syscall inline without a cancellation point. glibc before 2.36 was not checked here.
- **Exports.** Exactly the three public functions; the test hooks are hidden. `check_exports.sh` checks this with GNU `nm` and with `llvm-nm`.

## Residual risks (documented, not fixed)

- **Kernels older than 4.14, raw `clone`, and pid reuse.** In the fallback mode, a child created by a raw `clone` (which skips atfork handlers) is detected only by its pid. If the state's recorded pid belongs to an exited process and a new child happens to receive that pid, the child could repeat the old process's later output. This needs a pre-4.14 kernel, raw clone and pid reuse together. A new PID namespace does the same without pid reuse: a raw `clone` with `CLONE_NEWPID` made by a namespace's PID 1 gives a child that is PID 1 too.
- **Atfork registration failure.** If `pthread_atfork` fails (out of memory at load time), a child forked while another thread holds the lock can deadlock. This is a hang, not a predictable output.
- **Same as upstream.** The functions are not async-signal-safe: a call from a signal handler can deadlock. They must not be used in a `vfork()` or `CLONE_VM` child.
- **`getentropy` needs `getrandom(2)`** (Linux 3.17+). On older kernels every first call kills the process.

## Review of 2026-12-03 (aarch64)

The first run on aarch64 (an 8-core Chromebook, Linux, 4K pages, 48-bit addresses): `make gnu-test` and `make llvm-test` in Alpine (musl, gcc 15.2, clang) and Debian (glibc, gcc 16.2, clang 23 + lld) all passed. The code was reviewed again by hand. gcc 16 `-fanalyzer`, clang 23 `-Weverything` and clang 23's analyzer found nothing new: the same `ctarget` false positive and unterminated ChaCha constant as above, the `memset`/`memcpy` "insecure API" notes, and C++-only notes. One finding, #3 (hardening).

Also noted, not changed:

- **Key material left on the stack.** `chacha_encrypt_bytes()` keeps the key words in local variables (`j4`..`j11`) that it does not clear, so a later stack disclosure in the same thread could reveal a recent key, and with it the output until the next refill (at most 1 KiB, as the key changes on every refill). The same as upstream and as OpenBSD's own libc.
- **Snapshots and clones of a whole process or VM** (CRIU, VM snapshot restore) repeat the stream, since nothing tells the generator. The same as upstream. Linux 6.11+'s vDSO `getrandom()` handles VM forks; this library does not use it.
- **Not locked in memory.** The state is not `mlock`ed and can be swapped out, as on OpenBSD.

## Review of 2026-12-17 (PID namespaces)

One finding, #4: with no entropy, `_getentropy_fail()` returned in a PID namespace's init. It was reproduced on Debian 13 under WSL2 (glibc 2.41, Linux 6.18) by running a program whose `getentropy` fails as PID 1 (`unshare -r -p -f`), and the new test was red before the fix there and on Void Linux (musl 1.2.6, Linux 6.18). After the fix, as PID 1, the process dies of SIGSEGV on both (each C library's last resort once SIGABRT is dropped too).

Run after the fix, on x86_64:

- Void Linux, musl 1.2.6, gcc 14.2.1 and clang 21.1.8 + lld: `make gnu-test`, `make llvm-test`, `make sanitize CC=clang`, and `make fuzz CC=clang` for 20 s all passed. Void's gcc has no sanitizer runtimes (no `libasan`, `libubsan` or `libtsan`), and clang's TSan crashes at start on musl, the old code too, so `make tsan` cannot run there.
- Rocky Linux 10.3, glibc 2.39, Linux 6.12, gcc 14.4.1 and clang 22.1.8 + lld: `make gnu-test`, `make llvm-test`, and `make tsan` and `make sanitize` with each compiler (ASLR on) all passed, and `make fuzz CC=gcc` for 20 s. `link_test` had failed there with both compilers, the old code too: they build programs that are not PIE by default (see "tests only" above).
- Debian 13 under WSL2, glibc 2.41, gcc 14.2.0: `make gnu-test` and `make sanitize` passed; `make tsan` passed with ASLR off (`setarch -R`). With ASLR on, gcc 14's TSan stops at start under this kernel ("unexpected memory mapping"), the old code too. Under TSan `entropy_fail_pid1` skips: the runtime's thread makes `unshare(CLONE_NEWUSER)` fail with EINVAL. No clang there.
- Not run this time: Alpine, aarch64.

## Runs of 2026-12-27 (aarch64)

Tests only, no new review: the first recorded run of #4 and #5 on aarch64, at 914e49c on the same Chromebook as above (Linux 7.2, 4K pages), in Debian sid (glibc 2.44, gcc 16.2, clang 23.1.8 + lld) and Alpine 3.25 (musl 1.2.6, gcc 15.2, clang 23.1.6 + lld).

- `make gnu-test` and `make llvm-test` passed in both. `entropy_fail_pid1` (#4) skips in a chroot, where the kernel allows no new user namespaces, so it was run apart, outside a chroot: it passes in both builds, with both compilers, on both C libraries.
- The suite under ASan+UBSan (`make sanitize`) and under TSan (`make tsan`), with ASLR on, passed with both compilers on Debian and with clang on Alpine, where clang's TSan does run, unlike on Void. Alpine's gcc has no sanitizer runtimes.
- The differential fuzzer found nothing, 60 s for each run: the built-in driver under ASan+UBSan (gcc and clang on Debian, clang on Alpine) and under trapping UBSan (gcc on Alpine); libFuzzer with ASan+UBSan and with MemorySanitizer (clang, on both). On Alpine, libFuzzer ends with a LeakSanitizer report of 56 bytes from its own memory-watching thread (`fuzzer::StartRssThread`), which was suppressed by name.

## Methods

- **Manual review** of all compiled code.
- **Static analysis**:
  - clang 19 scan-build with the `security`, `alpha.security`, `alpha.core`, `alpha.unix`, `optin.portability` and `alpha.deadcode` checkers. Apart from #1's test-code leak, only `memset`/`memcpy` "insecure API" notes, which are noise.
  - gcc 14 `-fanalyzer`: one false positive (above).
  - clang `-Weverything` and gcc `-Wall -Wextra`: clean, apart from gcc 15's `-Wunterminated-string-initialization` on ChaCha's intentionally unterminated 16-byte constant in upstream.
- **Differential fuzzing** (`tests/fuzz_model.c`). Inputs are sequences of `arc4random_buf` (0 bytes to 3 MiB, crossing reseeds), `arc4random`, `arc4random_uniform` and fork-style state wipes. Each output and the full internal state are compared with a model whose ChaCha20 is written from RFC 8439. Mutation-checked: four planted accounting bugs were each caught within seconds. Two equivalent mutants survive: the counter carry, which needs 2^32 blocks while the key changes every 16, and `>=` vs `>` in the rejection test, which differs only with probability 2^-32.
  - libFuzzer with ASan+UBSan, 15 min (clang 19, glibc).
  - libFuzzer with MemorySanitizer, 15 min (clang 19, glibc).
  - The built-in driver with trapping UBSan on Alpine (musl 1.2.6), 10 min each, under gcc 15.2 and under clang 22 + lld.
  - After the fixes, 2 more minutes each on the final code.
- **Dynamic testing**: the unit suite under ASan+UBSan, and under TSan with both gcc and clang. `make gnu-test` and `make llvm-test` run on the host and in Alpine.
