# Security review

Date: 2026-11-29. Scope: everything that is compiled into the library.

- **Upstream OpenBSD code, unmodified**, in `upstream/`:
  - `arc4random.c` rev 1.58
  - `arc4random_uniform.c` rev 1.3
  - `chacha_private.h` rev 1.3
- **Port code**: `compat/arc4random.h`, `arc4random_port.c` and `include/arc4random.h`.

Result: **no vulnerabilities were found in the upstream code**. The port had one bug (#1), now fixed, and gained one hardening change (#2). Fixes are marked `A4 FIX (#n)` in the source, and each has a test that fails without it. Nothing was changed in `upstream/`, and nothing was sent to OpenBSD.

## Findings

| # | Where | Severity | Status | Finding |
|---|-------|----------|--------|---------|
| 1 | port (`_rs_atfork_child`) | low (crash) | fixed | **A fork child could crash on half-initialised state.** A thread forks while another thread is inside its first arc4random call. `_rs_allocate()` stores `rsx` and then `rs`, but neither the compiler nor the CPU (aarch64 is weakly ordered) guarantees that order. So the child can see `rs` set and `rsx` still NULL, and its first call then dereferences NULL. The fix: the atfork child handler discards a half-made state, and the child maps a new one. Test: `fork_torn_init`. |
| 2 | port (`_rs_allocate`) | low (hardening) | fixed | **The key state went into core dumps.** A core dump (a crash, or `gcore` of a live process) contained the current ChaCha key, from which every later output of that process can be computed. OpenBSD has no equivalent flag here. The fix is `madvise(MADV_DONTDUMP)` on the state mapping. Test: `not_in_core_dumps`, which checks the `dd` VmFlag. |
| — | tests only | — | fixed | A data race on the stop flag in `fork_threads` (`volatile` replaced with `atomic_int`), found by TSan. A file and memory leak on an error path of the fuzzer's replay, found by scan-build. |

## Upstream code: reviewed, no vulnerability

These items were checked by hand, then confirmed by fuzzing against an independent model (see Methods).

- **Keystream accounting** (`rs_have`, `rs_count`, `_rs_random_buf`, `_rs_random_u32`): no out-of-bounds access, and no reuse of keystream. Every returned byte equals the specification's ChaCha20 keystream, and the state matches the model after every call.
- **Backtracking resistance**: returned keystream is zeroed at once. The key is replaced (`_rs_init` from fresh keystream) on every 1 KiB refill, and the seed is erased with `explicit_bzero`. Both are covered by tests.
- **Reseeding**: after `REKEY_BASE` plus a random fuzz (1–2 MiB) of output, the generator reseeds from `getentropy`. The fuzz is drawn from the new keystream, so the reseed point can't be predicted. `rs_count` arithmetic cannot underflow (`<=` checks before subtracting).
- **`arc4random_uniform`**: correct rejection sampling. `-upper_bound % upper_bound` is defined unsigned arithmetic equal to 2^32 mod bound. There is no modulo bias, and the loop ends with probability greater than 1/2 per try.
- **`chacha_private.h`**: correct 64-bit block counter carry; byte-wise little-endian loads and stores, so no unaligned access. gcc `-fanalyzer` reports a NULL dereference of `ctarget` (line 210). This is a **false positive**: `ctarget` is set whenever `bytes < 64` at the top of the same iteration, and it is only dereferenced when `bytes < 64`.
- **Integer sanitizer** (`-fsanitize=integer`): it reports the additions, rotations and negation in ChaCha and `arc4random_uniform`. These are deliberate, well-defined unsigned wraparound, not bugs.
- **Failures fail closed**. If `getentropy` fails, the process gets `SIGKILL` (no weak fallback). If the state cannot be mapped, the process calls `_exit(1)`. This is upstream behaviour, kept on purpose: a library must not return predictable numbers. It is, though, a silent exit.
- **Informational**: after a reseed, the 4 keystream bytes used for the reseed interval stay on the stack (`rekey_fuzz`). They come from a keystream block that is thrown away and reveal nothing about any output.

## Port code: other points checked

- **Fork safety.** The kernel wipes the state in every child, including a raw `clone` (`MADV_WIPEONFORK`, the counterpart of OpenBSD's `MAP_INHERIT_ZERO`). The fallback (pid check plus atfork flag, which zeroes state as the kernel would) is tested in a separate build.
- **Fork while locked.** The child reinitialises the mutex, and the port takes no lock before fork, so it cannot deadlock against the program's own atfork handlers. In the child, state written mid-update by another thread is always discarded before use.
- **Thread cancellation.** No lock is left held: the only call made under the lock that could be a cancellation point is `getentropy`. musl 1.2.6 disables cancellation around `getrandom` (checked in its disassembly), and glibc 2.41 issues the syscall inline without a cancellation point. glibc before 2.36 was not checked here.
- **Exports.** Exactly the three public functions; the test hooks are hidden. `check_exports.sh` checks this with GNU `nm` and with `llvm-nm`.

## Residual risks (documented, not fixed)

- **Kernels older than 4.14, raw `clone`, and pid reuse.** In the fallback mode, a child created by a raw `clone` (which skips atfork handlers) is detected only by its pid. If the state's recorded pid belongs to an exited process and a new child happens to receive that pid, the child could repeat the old process's later output. This needs a pre-4.14 kernel, raw clone and pid reuse together.
- **Atfork registration failure.** If `pthread_atfork` fails (out of memory at load time), a child forked while another thread holds the lock can deadlock. This is a hang, not a predictable output.
- **Same as upstream.** The functions are not async-signal-safe: a call from a signal handler can deadlock. They must not be used in a `vfork()` or `CLONE_VM` child.
- **`getentropy` needs `getrandom(2)`** (Linux 3.17+). On older kernels every first call kills the process.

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
