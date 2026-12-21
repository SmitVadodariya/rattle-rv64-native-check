# K17 RV64 Stream draft handoff (no runtime result)

This branch only saves a draft. No workflow was created or launched for K17, and no second K16 run was launched. Original Rattle was not modified. Use only the isolated, secret-free SmitVadodariya/rattle-rv64-native-check repository for public hardware checks. No private artifacts, new provider permission, or paid resources are required.

## What is verified and what is not

- The 20 authenticated original K17 typed MIR/declaration blobs at [Rattle 029c6d2](https://github.com/SmitVadodariya/rattle/tree/029c6d2718808a0420bac2b84eb26351d5197d9c/universal/research/k17) reproduced all 28,597 bytes of the published K16+K17 C translation. Source generator, canonical pins, and combined C SHA-256: a388dcad7fbadfaa3eb0e144e7cb68bc84762a10c8bf832a4edf019fe5441b63, 84e8ff432b6e8070553e3ad360d04ea8cc3c99b114259bc29e61ec1f2bd67434, and 62909e8af9c66e1d4b9344f76f0ad98a43b7ebf2b9843ae3f838ecd55ca792a2.
- The saved LP64 transformer body and bridge passed an in-memory x86-64 C17 syntax check with -Wall -Wextra -Werror. The packaged CLI only checks the two canonical source inputs, extracts the K17 suffix, applies that same transformer and writes it. The CLI packaging has not been run; no link, QEMU or native result for K17 exists.
- The adapter retains all 17 original K17 callable bodies, including Printer::finish, pass_on, line split/keep/pending, lock/drop sequencing, and enter/leave. It replaces Wasm memory checks/offsets with an explicit private LP64 ABI: owned 4,096-byte input staging, original 1,024-byte Stream buffer and 128-byte Printer buffer, and the established real RV64 byte writer. Only known owned spans enter source pointer arithmetic or the Linux call. Empty dangling span (1,0) is allowed only for zero bytes.
- Private word-frame offsets are not production Rattle layout. This draft is single-owner/single-thread/non-reentrant and only supports ASCII, plain formatting and fitting Printer writes. Contended locks, futex/TLS, long Printer writes, general formatting, unchanged original 040 entry and compiler self-hosting are not supported. The bridge assumes caller-provided nonempty buffers are real readable C objects; it copies them to owned bounded storage before invoking MIR.
- K16 is separate. Its cross/QEMU result and both job links are in [the existing immutable receipt](https://github.com/SmitVadodariya/rattle-rv64-native-check/blob/0723adfbeb30a18d370f4e4a722560de8ed19168/evidence/50739304937.md). Hardware last observed queued. Check that same job; do not dispatch a duplicate.

## Resume

1. Run sha256sum -c SHA256SUMS. Read the [original K17 evidence](https://github.com/SmitVadodariya/rattle/blob/029c6d2718808a0420bac2b84eb26351d5197d9c/universal/research/k17/evidence/README.md) and [native phase capture](https://github.com/SmitVadodariya/rattle/blob/029c6d2718808a0420bac2b84eb26351d5197d9c/universal/research/k17/evidence/native-lifecycle.json). Fetch the two immutable public C sources and check their pins via the adapter. From this directory:

~~~~bash
base=https://raw.githubusercontent.com/SmitVadodariya/rattle/029c6d2718808a0420bac2b84eb26351d5197d9c/universal/research
curl --proto '=https' --proto-redir '=https' -fsS "$base/k16/evidence/generated-formatter-batch.c" -o original-k16.c
curl --proto '=https' --proto-redir '=https' -fsS "$base/k17/evidence/generated-stream.c" -o original-k17.c
python3 lower_rv64.py original-k16.c original-k17.c generated-lp64-stream.c
cc -std=c17 -O2 -Wall -Wextra -Werror -fsyntax-only generated-lp64-stream.c
~~~~

2. Add a C fixture and Python parent that keep stdout and stderr separate. Recreate the original source's seven ! stdin barriers with stderr markers and measure stdout deltas [0,11,0,5,0,1000,0,33], including EOF. Expected bytes: "alpha+beta\ngamma", 1,000 Ps, 29 Qs, then "tail". Exercise empty writes, real high pointer addresses, rollover at the original 1,024-byte capacity and intermediate state. Fixture stderr is for markers only; real stdout must come from original MIR and the Linux write ABI.
3. Add real /dev/full (ENOSPC leaves pending; leave(37) retains 37), nonblocking full-pipe EAGAIN with retry/no duplication after draining, and post-exit/oversize trap controls. Prior K14 interrupt and short-write results do not replace current-path evidence. A pipe write below PIPE_BUF needn't produce a short write; use a proven stream-socket setup or mark that control unverified.
4. Reuse the K16/decimal workflow's pinned x86-64/QEMU inputs and previous rattle_write_direct_lp64 implementation. Replace explicit per-line writer calls with rv64_stream_start once, rv64_stream_hole per original digit span and suffix, then rv64_stream_leave once. No alteration to arithmetic or iterator inputs. Compare all 65,585 lines / 704,099 bytes against original 040 SHA-256 9c0502312a633b6ea83298b8ae6c758a53929b46e190875bc587f10abbdae1da.
5. Only after a static link, QEMU parity and faults pass, run the same hash-verified ELF directly on the existing authorized RISE ubuntu-24.04-riscv runner. Keep workflows secret-free/read-only with checkout credentials disabled. Independently compare both artifacts and archive exact job IDs, machine evidence, SHA-256, and phase traces. Label exact limits instead of presenting it as unchanged 040 entry or a full compiler port.
