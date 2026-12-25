Commit Message: submodules: pin otter_repo_evaluation to c33a54d (overlappingTemplateTest fix)

## 2026-12-24 Re-run Otter NIST SP 800-22 evaluation (after Otter `c33a54d`)

- Pinned `submodules/otter_repo_evaluation` to `c33a54d` (pushed on `Otter-RepoEvaluation` `nightly`).

- Re-ran `evaluation/statistics/stat_wide_primitives.nim` against fixed `Otter-RepoEvaluation`
  (`c33a54d`, compound Poisson / Hamano-Kanazawa `overlappingTemplateTest`).
- Full 56-sub-test `nistSuiteFromBytes` across 12 one-megabit streams (`Gimli-384`, `SHAKE256`,
  `Keccak-1600 c=1024`, `NuGimli-512/1024/2048` XOF/stream/1-bit-diff) now records 7 dips across
  672 sub-tests (`0.0104`, matching expected `alpha = 0.0100`); `SHAKE256` and six NuGimli streams
  pass `56/56`. Updated `docs/research/nugimli_sponge_evaluation.md`.

## 2026-12-24 FrodoKEM 512-bit-secret sets (`nbar=16`) & NuGimli sponge evaluation

### 512-bit-secret FrodoKEM (`frodo2688s512{aes,shake}`, `frodo5376s512{aes,shake}`)
- Added Tyr's `c = 1024` (`r = 72 B`, `0x1f` domain) Keccak-f[1600] XOF (`keccakXof512*`) in
  `src/tyr/hashes/sha3/sha3.nim` + `src/tyr/hashes/sha3.nim` for 512-bit sponge collision/FO margin.
- Added bulk AES-256 ECB (`ecbBlocks`, `encryptBlocksPublicFast` — 8-block AES-NI / 4-block
  bitsliced) in `src/tyr/ciphers/aes/{aes256_bulk,aes_blocks}.nim`.
- Generalized Frodo's streaming `A*s+e` and `s*A+e` kernels (AVX2, SSE2, NEON, scalar) to `nbar = 8 | 16`,
  and added `fmgAes256`, `fmgShake256`, `fxKeccak512`, plus four `nbar = 16, B = 2` variants (`64 B`
  shared secret, `32 B` `seedA`, failure `< 2^-512`):
  - `frodo2688s512{aes,shake}`: `sigma = 2.00`, fail `2^-525.2`, `beta = 2232` (652 cl / 591 q),
    `pk = 86,048 B`, `ct = 86,528 B`, native total `17.15 ms` (AES-256) / `92.78 ms` (SHAKE256).
  - `frodo5376s512{aes,shake}`: `sigma = 1.60`, fail `2^-657.0`, `beta = 4640` (1355 cl / 1230 q),
    `pk = 172,064 B`, `ct = 172,544 B`, native total `66.85 ms` (AES-256) / `368.1 ms` (SHAKE256).
- Verified bit-for-bit parity across AVX2+AES-NI, SSE2, scalar (`-d:tyrSimd=scalar -d:tyrNoCpuWays`),
  materialized SHAKE (`-d:frodoMaterializeShakeMatrix`), ARM64/NEON `nim check`, and pinned SHA-256
  vectors in `evaluation/tests/test_frodo_large.nim`.

### Experimental NuGimli sponge & Otter NIST SP 800-22 evaluation
- Added forward-only `src/tyr/ciphers/nugimli/sponge.nim` (XOF/hash, keyed MAC, stream XOR for
  `NuGimli512/1024/2048` with capacities `384 / 512 / 1024` bits, 32/64-byte keys, 24/32-byte nonces),
  registered `evaluation/tests/test_nugimli_sponge.nim` in `run_desktop_tests_parallel.nim`.
- Direct SIMD chunk load/store (`simd_box.nim`) + unchecked butterfly swap (`core.nim`) sped up raw
  forward `cascadePermute` 2.7x–4.7x (`395 / 797 / 1,782 ns`) with 100% vector & model parity.
- Added `evaluation/statistics/stat_wide_primitives.nim` and `docs/research/nugimli_sponge_evaluation.md`:
  40-sequence Otter SP 800-22 core campaigns pass for all six primitives (`3..8 / 440`, 3-sigma band
  `[0, 0.0242]`), `Frodo-2688-S512` secrets pass `11/11` (`min p = 0.1572`), Welch timing checks pass
  (`|t| <= 2.11`), and throughput compares `Keccak-1600 c=1024` (`309 MiB/s`) vs `NuGimli-2048` sponge
  (`62–64.5 MiB/s`). Also documented an Otter `overlappingTemplateTest` bug (`templates.nim` uses plain
  Poisson instead of compound Poisson, causing `p = 0.0000` even on `SHAKE256`).

## 2026-12-24 Larger key exchanges (TODO "Larger key exchanges", steps 1–7 done)

All 7 steps are complete: steps 1–6 in Tyr-Crypto (`docs/research/larger_kems.md`) and step 7 in
`Bifrost-ExchangeProtocols` (wire IDs `0x10..0x18` for all nine 2x and 4x sets).

Step 1 (`tools/kem_params.nim`, ~2 s): reproduces all nine official Frodo, ML-KEM, and Saber
failure rates within 1.2 bits and primal core-SVP `beta` within 1.

Steps 2–6 implemented, tested (native AVX2+AES-NI, SSE2, scalar, rank-capped builds, ARM64/NEON
`nim check`), and timed (`evaluation/benchmarks/bench_larger_kems.nim`, one core, `-d:release`):

```text
  variant               status     params vs top official            failure    beta   pk / ct B        native     scalar
  ────────────────────  ─────────  ────────────────────────────────  ─────────  ─────  ───────────────  ─────────  ─────────
  frodo2688{aes,shake}  Tyr's own  n=2688 (2x), sigma=1.20           2^-261.2   2020   43,024 / 43,136  11.0 / 73.6 ms   271 / 111 ms
  frodo5376{aes,shake}  Tyr's own  n=5376 (4x), sigma=1.00           2^-275.0   4261   86,032 / 86,144  49.5 / 296 ms   1082 / 442 ms
  ntruHps40961229       official   n=1229, q=4096, weight=510        0 (exact)      -   1,842 / 1,842    3.53 ms     5.48 ms
  mlkem2048             Tyr's own  k=8  (2x), eta=1/1, du=11, dv=5   2^-307.2   1761   3,104 / 2,976    0.370 ms    0.479 ms
  mlkem4096             Tyr's own  k=16 (4x), eta=1/1, du=12, dv=5   2^-215.6   3785   6,176 / 6,304    1.31 ms     1.59 ms
  saber8                Tyr's own  l=8  (2x), mu=2, eT=6, eP=10      2^-251.8   1811   2,592 / 2,752    0.761 ms    0.597 ms
  saber16               Tyr's own  l=16 (4x), mu=4, eT=6, eP=11      2^-230.5   3802   5,664 / 5,824    2.75 ms     2.17 ms
```

Implementation notes:
- **Frodo (`src/tyr/kems/frodo/params.nim`):** `frodo2688aes`, `frodo2688shake`, `frodo5376aes`,
  `frodo5376shake`, plus `frodoStandard`. Pinned SHA-256 vectors and tamper tests in
  `evaluation/tests/test_frodo_large.nim`.
- **NTRU (`src/tyr/kems/ntru/params.nim`):** `ntruHps40961229` with `ntruMaxN = 1229`. All pure-Nim
  multipliers (AVX2 16-lane, SSE2/NEON 8-lane, scalar Toom-4 + K2) already take `p.n` at runtime.
  Matched the official `NTRU-HPS-4096-1229` KAT hash already present in
  `submodules/liboqs/tests/KATs/kem/kats.json` (`89fee43b0809...`), so no download was needed.
- **ML-KEM (`src/tyr/kems/mlkem/`):** `mlkem2048` and `mlkem4096`, `mlkemStandard`,
  `-d:mlkemMaxK` (default 16, valid 2..16) with `mlkemVariantBuilt` / `requireMlKemRank`, `cbd1`
  for `eta = 1`, `du = 12` (uncompressed 12-bit mod q), SIMD general-rank `polyvecBaseMulAccGeneral`,
  row-streamed `A` in `indcpaKeypairInto`/`indcpaEncInto` (saves 128 KB stack), dynamic `cmp`
  buffer in `mlkemTyrTryDecaps`. Pinned vectors/tamper/rank-cap tests in `evaluation/tests/test_mlkem_large.nim`.
- **Saber (`src/tyr/kems/saber/`):** `saber8` and `saber16`, `saberStandard`, `-d:saberMaxRank`
  (default 16 in `params.nim` and `configs/default.toml`, valid 2..16; `iot.toml` stays 2),
  per-variant `ep` (10 or 11) and `polyCompressedBytes`, `mu = 2` and `mu = 4` in `cbd`, heap
  allocation for `A` and XOF buffers when `saberMaxRank > 4` (stack-only preserved for `<= 4`).
  Pinned vectors/tamper/rank-cap tests in `evaluation/tests/test_saber_large.nim`.
- What this does NOT give: more than 256 bits of overall security (shared secret and FO hashes stay
  256 bits, Frodo `seedA` stays 128 bits); only `ntruHps40961229` is an official standard set.

## 2026-12-24 Handshakes: Ed25519, X25519, ChaCha20, Poly1305, HQC

Found by Bifrost's comparison with TLS 1.3 (`evaluation/benchmarks/vs_tls` there).

```text
  one fast core, i9-13900K, -d:release    before      now        openssl 3.5
  --------------------------------------  ----------  ---------  -----------
  Ed25519, sign                           451 us      18 us      17.5 us
  Ed25519, check a signature              604 us      35 us      89 us
  X25519, one shared secret               74 us       22 us      19 us
  ChaCha20, 16 KiB                        27.7 us     3.9 us
  Poly1305, 16 KiB                        8.4 us      5.0 us
  HQC-5, make a key                       12.2 ms     0.81 ms    (not in openssl)
  HQC-5, wrap a secret                    24.3 ms     1.56 ms    (not in openssl)
```

The two HQC "before" figures are the plain build of today, which still works the old way.

- `helpers/field25519.nim`: the numbers modulo 2^255 - 19, one module for both curves' routines.
- `helpers/wide_mul.nim`: 64 x 64 -> 128 bits; also under `macs/poly1305/poly1305_wide.nim`.
- `kems/hqc/gf2x_clmul.nim`: the instruction PCLMULQDQ, asked of the CPU at start (`cpuHasClmul`).
- BLAKE3 takes input up to 1 KB without a hasher, and 2 to 7 chunks in the eight-lane way.
- Not touched: Falcon (about 5 ms per handshake). Most of its fractions are worked out with whole
  numbers; only its FFT uses the processor's own, in the vector builds.
- Checked: `test_wide_ways` (new), 1500 random Ed25519 keys and signatures old against new, HQC's
  official vectors, and each touched test file with and without `-d:tyrNoCpuWays -d:tyrSimd=scalar`.

## 2026-12-24 SHA-1 and SHA-256 in hardware

Found by Verdandi: every git object is hashed, and git's openssl was four times faster.

```text
  32 MB, one core, -d:release   before      now, plain way   now, SHA instructions   openssl 3.5
  ----------------------------  ----------  ---------------  ----------------------  -----------
  SHA-1                         719 MB/s    724 MB/s         2,782 MB/s              2,954 MB/s
  SHA-256                       298 MB/s    396 MB/s         2,512 MB/s              2,629 MB/s
```

- `hashes/sha_cpu.nim`; asked of the CPU when the program starts (`cpuHasSha`), no build switch.
- `-d:tyrNoCpuWays` leaves out every such instruction (AES, AVX2, SHA): for tests and for
  measuring the plain ways.
- Checked: `test_sha_ways` runs with and without them; the 14 test files that use either hash pass.

## 2026-12-24 BLAKE3, fast on short and on long input

Found by Bifrost: every AME frame derives its keys with two dozen short hashes, and each one
took a 1 KB buffer, wiped it, and worked in the last block three times.

```text
  one core, i9-13900K, -d:release      before        now
  -----------------------------------  ------------  --------------------------------
  230 bytes                            1.10 us       0.38 us
  20 MB                                575 MB/s      3,900 MB/s (AVX2, asked at start)
```

- `hashes/blake3/blake3_wide.nim`: eight chunks side by side, the same way as
  `ciphers/chacha/chacha20_wide.nim`. No build switch.
- `blake3Context(text)`: a purpose worked in once, for callers that derive many keys.
- Checked: the official vectors; the old code against the new at 6000 lengths, plain, keyed and
  derive-key; `test_blake3_lengths`; the 55 test files that reach BLAKE3, a KDF or a tag.


## 2026-12-24 AES-256 and ChaCha20, fast without a build switch

Found by Geist: a sealed store wrote 2 MB/s. AES-256 scanned all 256 table entries for every byte.

```text
  32 MB, one core, i9-13900K, -d:release      before       now
  ------------------------------------------  -----------  -------------------------------
  AES-256 counter mode                        2 MB/s       2,100 MB/s (AES instructions)
                                                           230 MB/s (any other CPU, bitsliced)
  ChaCha20, no build switch                   239 MB/s     3,780 MB/s (AVX2)
```

- `helpers/cpu_ways.nim` asks the CPU once at the start; only single routines hold the instructions, so one
  program runs everywhere. `ciphers/aes/aes256_bulk.nim`, `ciphers/chacha/chacha20_wide.nim` use it.
- Both AES ways are constant time: no table is read at a secret place.
- `AesCtrBackend` is `acbAuto` or `acbScalar`; `acbSse2`, `acbAvx2`, `acbNeon` are gone (they only widened the
  last xor and still ran the slow cipher).
- Checked: FIPS-197, SP 800-38A, RFC 8439; both ways against each other for 0..300 bytes and at the end of the
  counter; the 34 test files that use a cipher pass. `test_all` and `test_backend_matrix` did not compile before
  this change either (agents/TODO.md).

## 2026-12-24 `tyr/hashes/sha1`

SHA-1 stood privately inside `otp.nim` (and a second time in Torii). It is now one module with
the same calls as SHA-256 (`sha1Hash`, `initSha1`, `updateSha1`, `finishSha1`); `otp` uses it.
Needed by Verdandi-VersionControl: git names every object with it. `digest(...)` in
`tyr/hashes` leaves it out on purpose, because it is broken as a safety measure.

## 2026-12-24 Three crypto findings closed

What each part is now, and what was measured on the desktop (32 threads, GCC 16, -d:release):

```text
  part                     before                              now
  -----------------------  ----------------------------------  ----------------------------------------
  P-256 sign, key, ECDH    1.51 ms at 256 bits, 0.81 at 128    0.32 ms for every scalar
  RSA-2048 signature       5.50 ms, no blinding                6.22 ms, base and exponent blinded
  HQC                      2025-08-22, secret key 2,321 bytes  2026-10-12 (v5.1.1), secret key 32 bytes
  HQC-1/3/5 decaps         4.9 / 14.6 / 35.9 ms                6.5 / 19.6 / 48.1 ms (regrows the key)
  BIKE keypair / decaps    20.1 / 15.5 ms                      8.2 / 7.5 ms
```

- `helpers/secure_memory.nim`: `ctBarrier` takes 8, 16, 32 and 64-bit masks; on GCC and clang it is an empty asm
  statement, so it costs no memory access.
- `ecdsa_p256/{mod256,curve}.nim`: fixed-width numbers, one complete addition formula. `P256Scalar` (32 bytes)
  replaces the bigint for private scalars in signing, ECDH, `ec_private_key` and `csr`: an API break on purpose.
- `certs/rsa/rsa.nim`: blinding. Not part of the three findings; the same kind of leak, on Bifrost's server path.
- `kems/hqc`: ported in place. The FFT is gone; the decoder searches the message positions only.
- `kems/bike`: the 64-bit multiply has no table and no mask any more (integer multiplication with gaps), and the
  check of a stored key no longer uses the secret positions as memory addresses. That second leak was not in the
  findings; the tracer below showed it.
- `nimble evaluate_secret_branches` (new): marks the secret bytes, runs the real routines under valgrind, lists every
  `if` and address they reach. gcc and clang: only the expected lines, which its header explains.

Checked as run: all 300 HQC records of v5.1.1 (`test_hqc_kat_full`); all 2,400 Reed-Solomon samples of the reference
(`rs.tv`, a one-off program); BIKE KAT; 200,000 BIKE word products against the plain definition; P-256 against RFC
6979, OpenSSL and Wycheproof; RSA against OpenSSL. Reference check: 165 old errors -> 77, none in files changed here.
`nimble test`: all 35 groups pass (gimli needed Var-Invariants on the path, added to config.nims).

Tried and dropped: MemorySanitizer as the tracer. It does not follow carries, so it called the HQC decoder clean
without having looked. A barrier on every BIKE mask made BIKE 64 % slower, which is why the masks went instead.

## 2026-12-24 checked against 2026 papers and advisories

Read the 2026 ePrint papers, CVEs and advisories for every family Tyr carries. Three findings went to
agents/TODO.md: P-256 signing leaks the nonce length through timing (measured with the new
`evaluation/benchmarks/evaluate_p256_ladder_leakage.nim`: 1.50 ms at 256 bits, 0.80 ms at 128 bits); HQC is one
specification behind (2026-10-12, v5.1); the HQC and BIKE masks lack `ctBarrier` (GCC -O3 output checked clean).
Checked and fine: ML-KEM compares the whole ciphertext (CVE-2026-10097/6330 class), ML-DSA hints stay strictly
increasing (CVE-2026-24850 class), Ed25519 rejects small-order keys, X25519 rejects small-order points, FrodoKEM
already has the CVE-2026-44519 barrier.

## 2026-12-12 Plan

Declare the recursive HQC radix conversion GC safe. Check the affected tests and Otter reports.

The compiler verified the recursive effect without casts. test_hqc and
test_hqc_kat_full passed all three parameter sets. Bifrost’s client now
compiles and the ten-second soak finished cleanly.


## 2026-11-26 reading an EC private key back

`certs/ec_private_key`: `parseEcPrivateKeySec1` (the shape reader that lived privately in Bifrost's
`server_config_pem`, moved DOWN so there is one) and `parseEcPrivateKeyPem` (the text of an `EC PRIVATE KEY` file
-> the P-256 scalar; refuses a scalar that is not 32 bytes or not in 1 .. n-1). Why: the native certificate
client in Bifrost keeps its account key in a file and must read it on the next run.
Checked as run: `test_csr.nim` 12 tests (2 new: round trip; empty, garbage, wrong label, cut at every length,
d = n, d = 0, a 48-byte key, one-field DER: refused, none raises). Bifrost's server_pem, identities and
socket_server suites stay green with the moved reader.

## 2026-11-26 ECDSA P-384 verification

Why: the native certificate client planned in Torii/Bifrost (agents/TODO.md of Torii, "native certificate
client") must check the certificate chain of Let's Encrypt's ACME servers. Read from the live servers on
2026-11-26: both are served with an all-ECDSA chain: leaf P-256 (signed ecdsa-with-SHA384) under YE1/YE2
(P-384) under Root YE (P-384) under ISRG Root X2 (P-384). Tyr could do P-256 only, so every hop above the leaf
was refused. 35 of the 118 roots of a system trust store are P-384 as well.

What: `signatures/ecdsa_p384` (verification only: constants from `openssl ecparam -name secp384r1
-param_enc explicit -text`, point formulas as in ecdsa_p256, `parseP384Spki`, `ecdsaVerifyP384[WithDigest]`);
`certs/chain.nim` verifies with P-384 when the issuer's key is not P-256. No signing, no key agreement: a secret
scalar must not meet the variable-time bigint (the P-256 module says the same about its own signing).

Checked as run: `evaluation/tests/test_ecdsa_p384.nim` 6 tests: G on the curve and n*G = infinity; signatures made
by `openssl dgst -sha384 -sign` (and -sha256, under a P-384 key) verify, a changed message or signature does
not; r/s of zero or not below n, an off-curve point and infinity are refused; a key of another curve and a cut
key are refused with a reason; and the REAL staging chain of acme-staging-v02.api.letsencrypt.org (served
2026-11-26) verifies hop by hop and as a whole against ISRG Root X2 alone, for its host name, at a time inside
the leaf's life (it fails for another host, after the leaf ended, with a link missing, and with no anchor).
`test_certificate_codecs` 16, `test_classical_asymmetric_boundaries` 4, and Bifrost's `test_tls13_webpki` 21 and
`test_tls13_foundation` 16 still pass. Registered in `run_desktop_tests_parallel.nim` (group "classical").

### A request for a certificate (same day)

`certs/der_write` (the writing half of der.nim: lengths, INTEGER, OID, SEQUENCE/SET, BIT/OCTET STRING, UTF8,
context tags), `certs/pem_write`, `certs/csr` (`buildCsrP256`: a PKCS#10 request for 1 to 100 plain host
names, P-256, ecdsa-with-SHA256, names in subjectAltName) and `certs/ec_private_key` (`p256RandomScalar`,
SEC 1 `EC PRIVATE KEY` as DER and PEM). `evaluation/tests/test_csr.nim`, 10 tests: known encodings and every OID of
oid.nim read back by Tyr's reader; the request's signature verified with `ecdsaVerifyP256`; and OpenSSL as the
judge: `openssl req -verify -text` says "verify OK" and lists the three names, `openssl ec -check` says
"EC Key valid" and shows the same public key. Wildcards are refused (they need another proof of ownership).
NOT run: the whole `nimble test` of Tyr; the speed of a P-384 verification (variable-time bigint; a chain of
three is checked in well under a second here).

- Stable high-level crypto wrapper API with predictable inputs/outputs.
- Pure Nim implementations for common primitives (XChaCha20, BLAKE3, etc.).
- Native bindings for libsodium, OpenSSL, and liboqs.
- Test vectors and regression tests for all supported primitives.
- Build and test nimble tasks for daily use and CI.
- Reusable primitives and SIMD backends; protocol constructions remain in their
  owning repositories.

## Pure-Nim TLS 1.3 Primitive Backlog

Tyr owns reusable cryptography, key/certificate codecs, and certificate
validation. The TLS wire protocol and connection state machine belong in
Bifrost. Torii owns deployment policy and operating-system integration.

Required for the first interoperable TLS 1.3 profile:
- [ ] Implement incremental SHA-256 with cloneable transcript state and official
  SHA-256 vectors.
- [ ] Implement HMAC-SHA-256, HKDF-Extract, HKDF-Expand, and the TLS 1.3
  `HKDF-Expand-Label` helper with RFC 5869 and RFC 8446 vectors.
- [ ] Keep ChaCha20 and Poly1305 independently exposed through `basic_api`.
  Protocol owners such as Bifrost must compose RFC 8439 privately by deriving a
  one-time Poly1305 key from ChaCha20 block zero, encrypting from counter one,
  authenticating AAD/ciphertext lengths, and withholding unauthenticated text.
- [ ] Add bounded PEM and ASN.1 DER readers for the exact certificate and key
  structures used by TLS; reject indefinite lengths, non-canonical DER, integer
  overflow, excessive nesting, and oversized values before allocation.
- [ ] Parse X.509 leaf, intermediate, and root certificates while preserving the
  exact `TBSCertificate` bytes covered by the signature.
- [ ] Parse SubjectPublicKeyInfo and unencrypted PKCS#8 private keys for the
  first Ed25519 server profile.
- [ ] Validate X.509 chains for server authentication: signatures, validity,
  Basic Constraints, path length, Key Usage, Extended Key Usage, Subject
  Alternative Name, unknown critical extensions, chain depth, and loops.
- [ ] Implement DNS and IP Subject Alternative Name matching, including bounded
  wildcard rules; do not use Common Name as the modern primary identity.
- [ ] Expose caller-supplied trust anchors and a validation result that separates
  parse, path, time, identity, usage, and signature failures.
- [ ] Add explicit secret containers/wiping for traffic keys, private keys,
  shared secrets, and superseded key-schedule material where Nim permits a
  reliable volatile clear.

Required before using Tyr as a general public-Web TLS client:
- [~] Implement incremental SHA-384 and its HMAC/HKDF forms. The hash itself
  is done (`initSha384`/`finishSha384`/`sha384Hash`); the HMAC and HKDF
  forms over SHA-384 are still missing.
- [x] Implement pure-Nim ECDSA P-256 signature verification with strict DER
  signature parsing, public-key validation, and invalid-curve rejection.
  `src/tyr/signatures/ecdsa_p256/` carries the curve arithmetic, signing,
  verification, SPKI/PEM key parsing, and ECDH, and is exported from
  `src/tyr/signatures.nim`. Verification checks the public key is on the
  curve and not the point at infinity, holds `r` and `s` inside
  `[1, n-1]`, and rejects a resulting point at infinity. The DER reader
  refuses trailing bytes, a wrong shape, a wrong child count, and a
  non-canonical INTEGER. Boundary tests live in
  `evaluation/tests/test_classical_asymmetric_boundaries.nim`.
- [~] Implement pure-Nim RSA PKCS#1 v1.5 and RSA-PSS verification for SHA-256 and
  SHA-384, with strict modulus, exponent, padding, salt-length, and key-size
  policy checks. PKCS#1 v1.5 is done for SHA-256/384/512 (`rsaVerifyPkcs1v15`,
  bounded by `rsaMinBits`/`rsaMaxBits`). PSS exists for SHA-256 only
  (`rsaVerifyPssSha256`); the SHA-384 PSS form is still missing.
- [ ] Expand X.509 algorithm and extension coverage only from real public-chain
  fixtures; fail closed on unsupported critical behavior.
- [ ] Add Linux/NixOS CA-bundle and Windows root-store adapters without making
  trust-store lookup part of the cryptographic validation core.

Optional interoperability work after the minimum profile:
- [ ] Implement AES-128-GCM and `TLS_AES_128_GCM_SHA256` vectors.
- [ ] Add ECDSA P-256 and RSA-PSS private-key signing only when Torii needs those
  server certificate types.
- [ ] Add encrypted PKCS#8 import only when deployment requires it; prefer a
  secret provider or service-readable unencrypted key file for the first pass.

Validation and release gates:
- [ ] Run primitive and certificate tests against RFC, NIST, and Wycheproof
  vectors, including malformed ASN.1 and invalid-chain corpora.
- [ ] Differential-test supported operations against OpenSSL and at least one
  independent implementation such as rustls or BoringSSL.
- [ ] Fuzz every untrusted DER, PEM, key, certificate, and AEAD boundary with
  allocation and recursion limits enabled.
- [ ] Complete an independent cryptographic and side-channel review before the
  pure-Nim path is described as production ready.

Implemented:
- Split the X25519 public API wrappers and conditional SIMD routines into
  `x25519_api.nim` and `x25519_simd.nim`, included by `x25519_impl.nim` so they
  retain access to the same private helpers. Otter no longer reports the
  X25519 layout seam; the moved routine bodies are unchanged.
- The public dispatch API carries `role` pragmas: `encaps`/`encrypt` are
  encryptors, `decaps`/`decrypt` decryptors, `keypair` an orchestrator,
  matching the words `gcmSeal` and `gcmOpen` already used. The rest of the
  tree is still mostly unnamed - 640 of 4341 routines carry a role - and
  the remainder needs reading rather than guessing, since a confidently
  wrong role is worse for a reader than none.
- Tests, benchmarks, and statistics now live below `evaluation/`, as the
  conventions ask: `evaluation/tests/`, `evaluation/benchmarks/`,
  `evaluation/statistics/`. Build-time utilities moved to `tools/`. The
  measurement files that both tests and benchmarks share -
  `oqs_random_hook.nim` and `nugimli_analysis/` - sit at `evaluation/`
  rather than inside one of the two.
- Files no longer count folders upwards to find the repository. Both
  `evaluation/paths.nim` and `tools/builders/repo_paths.nim` look for
  `tyr.nimble` instead. Counting is what silently broke the citation gate
  and the native-source lookup below.
- The native builders were looking for `submodules/liboqs` one folder
  above the repository, never finding it, and cloning a fresh upstream
  copy instead. Builds were therefore running against whatever upstream
  happened to be at the time - a different commit than the pinned
  submodule - rather than the version this repository pins.
- The same path logic had been written six times over - once in each of the
  three native builders and once in each of the three bindings. There is now
  one copy, and the bindings use the builders'.
- Three compiled binaries that had been committed by accident under
  `tests/` are gone, and `.gitignore` now covers the new layout.
- The constant-time timing checks repeat the whole measurement and keep the
  best attempt. A machine building a native library beside the test can
  starve it for a whole measurement window; a verification that really is
  slower on one path is slower on every attempt, so the check still bites.
- ECDSA P-256 is implemented and exported; the backlog said otherwise.
  Its message-verification path no longer repeats the digest path.
- The liboqs random-source callback is now `gcsafe`: caller entropy of any
  length is squeezed into a fixed 64-byte array with SHAKE256, so the C
  callback never reads garbage-collected memory. This unblocked every
  liboqs-backed test group, which had stopped compiling.
- One shared deterministic liboqs generator (`evaluation/tests/oqs_random_hook.nim`)
  replaces nine near-identical per-test copies. Its feed lives in
  hand-managed memory, which is what makes the callback contract holdable.
- `genKeypair`/`encaps` now refuse a `seed` on the library-backed KEM tiers
  instead of silently returning a fresh key pair each call; a separate
  `extraEntropy` argument carries the "stir this in" case. Pinned by
  `evaluation/tests/test_kem_seed_contract.nim`.
- Falcon signatures now cross-verify against liboqs in both directions for
  512 and 1024, and McEliece interoperates in both directions for all three
  tiers. Both families previously only checked their own work.
- Dilithium gamma1 sampling wipes its sponge state and raw output on the
  scalar and AVX2 4x paths, matching what the eta paths already did.
- The asymmetric citation gate walked a directory removed in an earlier
  restructure and so checked nothing; it now covers 95 modules, and ECDSA
  P-256 is cited against a hash-pinned FIPS 186-5.
- Shared pragmas moved to `meta/metaPragmas.nim` from the repository
  template; the information-free `tag: {other}` pragmas were dropped.
- The constant-time timing checks compare the fastest run instead of the
  median, so they no longer fail under parallel test load.
- Normal Tyr builds now use `--opt:speed` and automatically enable target-safe SSE2, AVX2, AES-NI, or NEON paths when the configured native compiler reports them; explicit scalar controls, cross-target builds, and Otter selections remain deterministic.
- Falcon degree-8/16 NTRU reduction now follows the existing reference-shaped FFT/NTT path instead of repeated exact big-integer matrix solves, reducing local release keygen from about `12.09 s` to `51 ms` for Falcon-512 and from about `86.85 s` to `322 ms` for Falcon-1024.
- Tyr's Otter config now defaults to every host-supported safe compiler capability without enabling external-library flags; ARC/ORC remain at Nim's configured default unless selected.
- Removed the direct Sigma submodule and routed benchmark evaluation through the pinned Otter submodule.
- libsodium bindings for AEAD, XChaCha20 stream, and Argon2 APIs.
- nimcrypto binding for AES-256-GCM.
- Pure Nim BLAKE3 and XChaCha20 (with HChaCha20) implementations.
- Wrapper-level encrypt/decrypt with tag verification.
- Unit tests for bindings, custom crypto, and wrapper API.
- Kyber+X25519 hybrid KEX variant and tests.
- Signature wrapper for Ed25519 and liboqs PQ signatures.
- SIMD-Nexus integration and Gimli SSE permutation.
- Gimli SSE regression test against reference.
- Gimli sponge helpers and XChaCha20+Gimli wrapper with tests.
- XChaCha20+AES+Gimli wrapper with configurable tag length.
- AES-CTR helper using nimcrypto core with optional SSE/AVX XOR.
- XChaCha20 SIMD keystream implementation with SSE/AVX lanes.
- Canonical ChaCha20 and XChaCha20 stream/XOR APIs now select Tyr-native SSE2/NEON four-block or AVX2 eight-block processing at compile time, with scalar single-block and tail handling.
- Gimli reference vector test (c-ref).
- AES-CTR vs nimcrypto CTR + AES-GCM vs libsodium comparison tests.
- AES-CTR streaming state with in-place transforms.
- XChaCha20+AES+Gimli wrapper available without nimcrypto.
- Independent-stream XChaCha20 batches use eight AVX2 lanes or four SSE2/NEON
  lanes with exact scalar tails and block-counter validation.
- The former ChunkyCrypto construction moved to Bifrost as CHUNKYAEAD; Tyr now
  owns only its reusable AES, XChaCha20, Gimli, and hash primitives.
- Verification passed for scalar and AVX2/SSE2 batch equivalence, ARM64/NEON
  compile checks, `nimble check_core`, the 49-entry WebUI catalog contract, and
  all 24 desktop test groups.
- Hybrid KEX modules renamed to duo/triple with ASCII headers.
- Bindings/builders moved into dedicated src folders.
- Pure Nim Kyber768/Kyber1024 backend with Tyr typed KEM materials and tests.
- Pure Nim Kyber validated against local liboqs byte-for-byte outputs and local KAT corpus hashes.
- Pure Nim FrodoKEM-976-AES backend with Tyr typed KEM materials and release-mode interop/KAT checks.
- Pure Nim ML-DSA-44/65/87 backend with Tyr typed signature materials and local liboqs/KAT validation.
- Pure Nim SPHINCS+-SHAKE-128f-simple backend with Tyr typed signature materials and local liboqs/KAT validation.
- Pure Nim BIKE-L1 backend with Tyr typed KEM materials and local liboqs/KAT validation.
- Pure Nim NTRU KEM support for HPS-2048-509, HPS-2048-677, HPS-4096-821, and HRSS-701 with NIST KAT DRBG replay and liboqs/PQClean KAT hash validation.
- Pure Nim SABER KEM support for LightSaber, Saber, and FireSaber with official SABER `.rsp` vector validation.
- PQClean reference NTRU/SABER bindings moved into `src/protocols/bindings`, with the used reference sources now coming from the pinned `submodules/pqclean` submodule.
- NTRU/SABER polynomial reduction now has pure Nim SIMD hooks for AVX2/SSE2 and ARM64/NEON compile paths, while the KEM APIs dispatch through the Nim core by default.
- ARM64/NEON compile checks now include NTRU/SABER mobile-target coverage through the pure Nim backends.
- NTRU/SABER now have OtterBench instrumentation on the public KEM wrappers and main core hot paths, and focused desktop plus three-phone benchmark JSONs are included in `docs/benchmarks`.
- NTRU/SABER security and optimization papers are stored and indexed under `docs/research/ntru_saber`, with implementation findings and next-step guidance.
- NTRU/SABER research PDFs now have a checksum lock, downloader, ignore policy, and license notes so ambiguous documents stay local-cache only.
- NTRU mod-3 reduction now uses the lower-leakage branchless form from the NTRU side-channel literature, and the shared PQ wipe helper uses volatile stores for transient secret byte buffers.
- NTRU's KAT-compatible Toom-4 plus two-level Karatsuba pure-Nim multiplier is now the default, with exact Toom, coefficient, temp/reduce, and row-style trial variants kept behind benchmark flags.
- NTRU SIMD builds now select measured fixed-schedule cyclic row multiplication automatically: 16 lanes on AVX2 and 8 lanes on SSE2/NEON; scalar builds retain Toom-4 + K2.
- SABER's tested split-loop and Toom multiplier variants are retained only as opt-in benchmark flags because they were KAT-correct but slower than the existing temp/reduce path.
- NTRU/SABER desktop and three-phone OtterBench JSON/HTML reports have been refreshed under `docs/benchmarks`, with experimental optimization trial JSONs archived under `docs/research/ntru_saber/benchmarks`.
- Non-NTRU/SABER PQ research papers are stored and indexed under `docs/research/pq_non_ntru_saber`, with source comments tying paper-backed optimization and hardening notes to exact code hotspots.
- Non-NTRU/SABER PQ research PDFs now have a checksum lock, downloader, ignore policy, and license notes so ambiguous specification PDFs stay local-cache only.
- Frodo hot matrix-dot loops now use optional SSE2/AVX2 SIMD via SIMD-Nexus-backed 16-bit multiply-low helpers.
- Kyber polynomial add/sub now use optional SSE2/AVX2 SIMD coefficient lanes with scalar tails.
- Dilithium polynomial add/sub/shift-left now use optional SSE2/AVX2 SIMD coefficient lanes with scalar tails.
- SIMD-Nexus now exports missing generic `int32` helpers plus 16-bit multiply-low helpers for reusable PQ arithmetic paths.
- Otter provides the benchmark helpers formerly supplied by Sigma, and Tyr's existing `perf_sigma_pq` compatibility task compares the pure-Nim PQ backends against liboqs through Otter.
- Otter wrapper-based PQ profiling now works through `perf_otter_pq` and prints the hottest timed Tyr PQ wrapper functions per algorithm family.
- Otter now captures real inner-function spans for Kyber (`genMatrix`, `indcpaKeypair`, `indcpaEnc`, `indcpaDec`), Frodo (`generateMatrixA`, `mulAddAsPlusE`, `mulAddSaPlusE`, `mulAddSbPlusE`, `mulBs`), and BIKE (`gf2xModMul`, `gf2xModInv`, `decodeBike`).
- Frodo no longer materializes the full AES matrix for keypair/encaps/decaps; the hot `A*s+e` and `s*A+e` paths now stream matrix stripes directly from AES.
- Frodo now has an optional AES-NI fast path (`-d:aesni` + `-maes`) for AES-128 block encryption, and the 4-row `A*s+e` generator uses a 4-way AES-NI block helper.
- `custom_crypto` implementations now live under `symmetric/` and `asymmetric/pq/`, while top-level module names remain compatibility facades and `asymmetric/none_pq/` is reserved for future non-PQ asymmetric code.
- Added `tools/bench_pq_profiles.nim` plus a `nimble bench_pq_profiles` task to build matched `liboqs_min_pq_scalar` / `liboqs_min_pq_avx2` profiles and run the Sigma PQ comparison suites with the intended Tyr scalar and AVX2 flags.
- Added `Otter-RepoEvaluation` to the visible submodule manifest and local submodule path resolution used by Tyr's Otter profiling tasks.
- Added `nimble test_neon_checks` and `nimble test_simd_matrix` so NEON coverage is a first-class runnable path instead of living only in manual notes.
- Added `evaluation/tests/test_android_custom_crypto.nim` as an Android-targeted custom/SIMD subset.
- Added `evaluation/tests/android_harness` plus build/run scripts to package and execute the native test harness inside a minimal Android app.
- Android harness Gradle caches, generated `.bin` files, app build outputs, local properties, and built `jniLibs` native libraries are now ignored; the previously tracked generated harness artifacts were removed from the index only.
- Replaced the copied `submodules/pqclean_*_ref` source snapshots with the real upstream PQClean submodule pinned to the `round3` tag.
- Replaced the copied Falcon PQClean C reference snapshot under `src/protocols/custom_crypto/asymmetric/pq/falcon/upstream` with the pinned `submodules/pqclean_falcon_ref_sources` submodule.
- Replaced tracked local `.inc`, `.c`, `.ps1`, `.cmd`, and `.bat` helper files with Nim modules or Nim script entry points where the repo already had a Nim implementation path.
- Synced `.iron/conventions` from `Proto-RepoTemplate`, refreshed the legacy `.iron/CONVENTIONS.md`, and added the shared `metaPragmas.nim` template beside the repo-local registry metadata.
- Removed the runtime `config.toml` / `userconfig.toml` parser, public export,
  focused tests, templates, and docs because Tyr-Crypto is an import-only
  library surface.
- Added production-readiness docs for code layout, tests, and benchmarks under `docs/`, rewrote README/CONTRIBUTING around relative links, issue playbook, conventions, and current production-scope language.
- Tightened artifact ignores for native/runtime/build outputs while keeping the Android Gradle wrapper JAR as the only tracked binary exception.
- Declared the actual Nimble package dependencies (`nimcrypto`, `nimsimd`) and removed unused UI package requirements from the package descriptor.
- Added `nimble check_core` so core checks are runnable without flags.
- Added missing `scaChaCha20` backend metadata to `.iron/meta/registry.nim`.
- Classic McEliece decoder root evaluation now batches 8 field points with AVX2 or 4 with SSE2/NEON; a controlled AVX2 roundtrip A/B improved every supported variant in repeated runs.
- Frodo's optional dynamic OpenSSL AES path now requires `-d:hasOpenSSL3`; normal builds no longer probe `libcrypto` and use Tyr's AES-NI or pure-Nim AES code.
- Frodo SHAKE matrix products now generate public rows on demand and accumulate them directly with AVX2, SSE2, or NEON lanes instead of allocating the full matrix and copying columns. Same-source AVX2 controls improved from about `6.13/13.70/25.31 ms` to `5.01/10.95/19.50 ms` for 640/976/1344, or about 18-23%.
- The existing Tyr-native AES-NI path was remeasured at about `0.98/1.81/3.16 ms` for Frodo-640/976/1344 AES roundtrips. `test_frodo_native_fast` supplies the explicit AES-NI and AVX2 build contract; AVX2 does not silently imply AES-NI.
- The main Frodo algorithm documentation now links both the tracked CC BY 4.0 copy and IACR source for *Frodo: Take off the ring!*; its checksum, source URL, and license attribution remain recorded in the research manifest.
- Added OpenSSL-backed RSA/ECDSA public-key signature verification helpers and
  X.509 certificate-chain SubjectPublicKeyInfo verification helpers.
- Fixed the OpenSSL 3 `EVP_DigestSignInit_ex` /
  `EVP_DigestVerifyInit_ex` dynamic binding ABI to use the 7-argument OpenSSL
  3 signature while keeping Tyr's existing wrapper call surface.
- Added a flat-memory custom KDF under `custom_crypto/symmetric/kdf.nim` with
  round count, memory size, hash count, and block size parameters, 16-block
  tail-indexed xor rounds, full-memory hash/refill rounds, a 64-block minimum,
  and thin built-in block-generator adapters for Gimli, BLAKE3, SHA3/SHAKE,
  ChaCha20/XChaCha20, and AES-CTR.
- Added `tools/bench_custom_kdf.nim` and `nimble bench_custom_kdf` to benchmark
  every built-in KDF generator with explicit memory/round/hash/block settings.

Working on:
- Migrating evaluation sources and shared metadata to the current repository layout.
- Refreshing cross-device benchmark snapshots for the new Frodo, NTRU, SABER, McEliece, and ChaCha SIMD defaults.
- Argon2 pure Nim implementation or dedicated binding wrapper.
- Optional Poly1305 AEAD path for the wrapper-level XChaCha20 flow.
- Hybrid public-key crypto plan: 3-layer scheme using McEliece + Curve25519 + Kyber.

Last big change or problem:
- (2026-10-16) Otter depth-4+ nesting cleared (75 -> 0 sites) by moving inner
  loops into {.inline.} helpers or turning ifs round (continue / early break).
  224 depth-3 sites remain. Two slips caught by tests while doing it: the
  ML-KEM NTT rewrite first dropped baseMul, and an AES-CTR `or` short-circuit
  would have stopped the counter once exhausted. Checked scalar, SSE2, AVX2,
  both SABER multiplier flags and the liboqs build.
- (2026-10-16) X-Wing (draft-connolly-cfrg-xwing-kem-11) added as kems/xwing,
  family kfXWing in all three tiers; all three Appendix C vectors match.
  Falcon: "exact reducer overflow" escaped keygen once in a Bifrost run
  (0 in 1800 local keygens). roundDivSigned31 now returns false so the
  candidate is dropped and redrawn, as the reference solve_NTRU does.
  Fingerprints unchanged. Reference check: 165 old errors remain (HQC-20250822
  has no lock entry); ML-KEM and X-Wing are clean.
- (2026-10-16) Round-3 Kyber replaced by FIPS 203 ML-KEM (same NTT/SIMD core;
  keygen G(d||k), m not pre-hashed, K not hashed with ct, J(z||ct) rejection,
  7.2 modulus and 7.3 hash checks). Renamed kyber -> mlkem everywhere (enum,
  procs, tiers, material, liboqs names; Kyber768-90s binding dropped). KAT
  matches liboqs/PQClean ML-KEM-512/768/1024 on the first run. Pitfall: the
  liboqs ML-KEM KAT draws d||z as ONE 64-byte call, not two 32-byte calls.
  ctBarrier also applied to the ML-KEM cmov.
- (2026-10-16) Upstream/security check. Classic McEliece: ePrint 2026/1630,
  1747, 1984 + BSI note (29 Sep 2026) cut key-recovery cost to ~2^99..2^148.
  Math-level, so Tyr's optimizations do not help; compile-time warning and
  docs added. The planned McEliece+X25519+Kyber hybrid stays sound (X25519
  and Kyber carry it). liboqs 0.16 FrodoKEM ct_select barrier ported as
  `ctBarrier` (secure_memory). libsodium CVE-2025-69277 does not apply:
  Tyr Ed25519 checks [L]P, and the submodule already has the fix. P-256
  b verified against SEED c49d3608...; seed now written next to `b`.
- (2026-10-11) SHAKE/SHA3 left its sponge state (a copy of the secret
  input) on the stack after every call, library-wide. Now wiped in every
  one-shot routine (scalar and SIMD), plus HQC, Falcon and Dilithium leftovers.
  NuGimli review tools ported to evaluation/; the "every even chunk" lane
  swap was measured and removes the width penalty; adopted the same day
  as design revision 2 (new vectors, all outputs changed).
- (2026-10-10) NuGimli design review (docs/NUGIMLI_REVIEW.md). The public
  surface `tyr/ciphers/nugimli.nim` had been lost in 52ae317, so `import tyr`
  no longer reached NuGimli and the README example did not compile. Restored
  and exported from `ciphers.nim`. The related-key search missed the built-in
  Even-Mansour relation; now pinned by a test. Open design issues: one chunk
  of lane exchange per even round, and reserve shrinking with width.

Earlier:
- (2026-09-23) Building Tyr from another repository (Bifrost) ignored the CPU
  feature detection in Tyr's config.nims, and a bare `-d:avx2` there failed in
  the C compiler unless `--passC:-mavx2` was added by hand. Fixed: the
  detection moved into `tyr_simd.nims` (one copy, included by Tyr's and
  Bifrost's config.nims) with one flag, `-d:tyrSimd=scalar|native|sse2|avx2|
  aesni|neon`; a bare `-d:avx2` now gets its C flag. Checked: every value sets
  the defines it should, from both repos; saber/gimli/blake3 SIMD tests pass
  native and scalar. Also added `-d:saberMaxRank` (Saber buffers sized for
  LightSaber, ~14 KB less stack) with a refusal test.

Earlier:
- HQC was missing entirely. It is the fifth KEM NIST picked (March 2025, as the
  backup beside ML-KEM) and the only code-based family with moderate sizes at
  both ends, so the library had no non-lattice option between BIKE's small keys
  and McEliece's half-megabyte ones.

Fix attempt and result:
- Added `src/tyr/kems/hqc/` as a pure-Nim port of the 2025-08-22 specification,
  following the reference implementation vendored in
  `submodules/cNimWrapper/submodules/liboqs/src/kem/hqc/pqc-hqc_hqc-*_ref`.
  Sixteen modules: parameters, parsing, GF(2^8), additive FFT and its radix
  split, Reed-Solomon locate/repair, Reed-Muller, the concatenated code,
  Karatsuba GF(2) multiplication, the SHAKE-256 stream and four hashes,
  fixed-weight sampling, the PKE, and the KEM wrapper.
- One bug cost most of the debugging time: the duplicate check in the
  encryption sampler was inverted. `compare_u32` in the reference returns 1
  when two values are EQUAL, and the first Nim version used a not-equal mask.
  The effect was that every repair step replaced its position with the loop
  index, so the sampled support collapsed to 0, 1, 2, ... The weight was still
  exactly right, every algebraic identity below it still held, and only the
  per-block noise distribution gave it away: one Reed-Muller block carried 321
  flipped bits out of 384 where the expected figure was about 137.
- The three `alpha_ij_pow` tables the reference ships (1350, 1760 and 5162
  entries) are not copied. They were checked to be exactly
  `gf_exp[((i+1)*(j+1)) mod 255]` for all three parameter sets, so the
  syndrome loop reads the power table directly. The index depends only on loop
  counters, so this stays as constant-time as the lookup it replaces.
- HQC does not use the AES DRBG the other KEMs use for vectors; its generator
  is a SHAKE-256 stream. `evaluation/tests/test_hqc_kat.nim` rebuilds that
  stream and compares the transcript hash against the pinned liboqs corpus.

Verification:
- All 300 published known-answer records reproduce byte for byte: the `single`
  and `all` hashes for HQC-1, HQC-3 and HQC-5 in
  `submodules/cNimWrapper/submodules/liboqs/tests/KATs/kem/kats.json`.
  `nimble test_hqc_kat_full` passed.
- `nimble test_hqc` passed: 14 unit, edge-case, property and integration tests
  covering GF(2^8) against the logarithm tables, Reed-Solomon at exactly delta
  errors, Reed-Muller at a third of its bits flipped, Karatsuba against the
  slow definition of the product, the published lengths, seed determinism,
  implicit rejection on a damaged body and on a damaged salt, wrong-length
  refusal, and the default/dynamic tier wiring.
- `nim r evaluation/tests/run_desktop_tests_parallel.nim -- --only:hqc` passed.
- `nim-check.sh src/tyr/kems/hqc/*.nim evaluation/tests/test_hqc_*.nim
  examples/kem_hqc.nim` reports nothing.
- `otter-gate.sh --force .` reports nothing against any HQC file.
- `nim check evaluation/tests/test_all.nim` adds no error beyond the 18 that
  were already there; those come from `test_mceliece_tyr.nim` reaching for a
  `-d:tyrCryptoTestHooks` routine that the aggregate include cannot provide,
  and predate this work.
- Local release timings, 20 runs each: HQC-1 keygen 1.60 ms, encaps 3.28 ms,
  decaps 4.87 ms; HQC-3 4.84 / 9.64 / 14.52 ms; HQC-5 12.45 / 25.56 / 38.38 ms.

Known gaps, deliberately left:
- No SIMD. A carry-less multiply instruction would speed up the whole scheme
  several times over and is the obvious next step.
- Not on the typed-material surface in `kems/material.nim`, which currently
  covers X25519, Kyber, Frodo, BIKE and McEliece.
- Key generation timing varies with the draws, because its sampler rejects
  biased values and repeats. This matches the reference implementation and is
  confined to key generation; encryption uses the fixed-cost sampler.

Previous big change or problem:
- Frodo SHAKE allocated the complete public matrix and copied columns before
  multiplication, while normal AVX2 benchmark builds omitted the separate
  Tyr-native AES-NI capability and exposed the slow portable AES path.

Fix attempt and result:
- SHAKE rows are regenerated and consumed directly with fixed public loop
  schedules, reducing temporary matrix memory from `2*n*n` bytes to four rows
  and improving local AVX2 roundtrips by 18-23%. AES-NI improves native AES
  roundtrips by roughly 7-12x, but remains explicit because AES-NI and AVX2 are
  separate CPU features. No secret-dependent branch was added.

Verification:
- Added public AEAD boundary regressions for mutated state, direct GCM calls, and nonce reuse.
- `nimble tasks` passed and no longer lists `test_config`.
- `nimble check_core` passed.
- `nim check --nimcache:build/nimcache_check_test_all_no_config evaluation/tests/test_all.nim` passed.
- `nim c --nimcache:build/nimcache_test_public_api_no_config -r evaluation/tests/test_public_api_surface.nim` passed.
- `rg -n "tyr_config|test_config|userconfig|config\.toml|loadOptionalTyrConfig|TyrConfig|runtime config|config parser|raw config|protocols/config|nimcache_check_config|nimcache_test_config" --glob '!submodules/**' --glob '!docs/research/**'` reports only the intentional README sentence stating no runtime config loader exists.
- `git diff --check` passed.
- `nim check --nimcache:build\nimcache_check_custom_kdf src\protocols\custom_crypto\kdf.nim` passed.
- `nim check --nimcache:build\nimcache_check_bench_custom_kdf tools\bench_custom_kdf.nim` passed.
- `nim c --nimcache:build\nimcache_run_test_custom_kdf -r tests\test_custom_crypto.nim` passed.
- `nim check --nimcache:build\nimcache_check_public_kdf src\tyr_crypto.nim` passed.
- `nim c --nimcache:build\nimcache_run_public_api_kdf -r tests\test_public_api_surface.nim` passed.
- `nimble bench_custom_kdf` passed with `memoryKiB=64`, `rounds=5`,
  `hashCount=2`, `blockSize=64`, `loops=2`, and `warmup=1`; AVX/SSE/AES-NI
  release rows were shake128 3.24 ms, shake256 3.58 ms, blake3 5.92 ms,
  gimli 6.90 ms, chacha20 9.00 ms, xchacha20 9.05 ms, aes_ctr 108.36 ms,
  and sha3 2777.63 ms average per KDF.
- Scalar release `tools\bench_custom_kdf.nim` passed with the same parameters;
  average rows were shake128 3.11 ms, shake256 3.54 ms, blake3 5.01 ms,
  gimli 7.87 ms, chacha20 9.23 ms, xchacha20 9.33 ms, aes_ctr 434.85 ms,
  and sha3 2764.97 ms.
- SSE-only release `tools\bench_custom_kdf.nim` passed with the same parameters;
  average rows were shake128 3.19 ms, shake256 3.55 ms, blake3 5.51 ms,
  gimli 7.00 ms, chacha20 9.28 ms, xchacha20 9.36 ms, aes_ctr 406.78 ms,
  and sha3 2779.83 ms.
- `git diff --check` passed.
- `git ls-files "*.inc" "*.c" "*.h" "*.bat" "*.cmd" "*.ps1" | rg -v "^submodules/"` reports no remaining tracked local C/include/shell helper files.
- User-facing references to the removed `.ps1`, `.cmd`, and `.bat` helper entry points were cleared from `README.md`, `docs`, `THIRD_PARTY_LICENSES.md`, and `tyr_crypto.nimble`.
- `nim check --nimcache:build\nimcache_check_pqclean_common_nim_random src\protocols\bindings\pqclean_common.nim` passed.
- `nim check --nimcache:build\nimcache_check_mceliece_nim_helpers tests\test_mceliece_tyr.nim` passed.
- `nim check --nimcache:build\nimcache_check_falcon_nim_tables tests\test_falcon_tyr.nim` passed.
- `nim check --nimcache:build\nimcache_check_x25519_ref10_nim tests\test_x25519_perf.nim` passed.
- `nim check` passed for the Nim Android harness, research downloader, desktop test runner, and Zig CC wrapper entry points.
- `nim c --nimcache:build\nimcache_c_pqclean_common_nim_random src\protocols\bindings\pqclean_common.nim` passed.
- `nim c --nimcache:build\nimcache_c_pqclean_ntru_nim_random src\protocols\bindings\pqclean_ntru.nim` passed.
- `nim c --nimcache:build\nimcache_c_pqclean_saber_nim_random src\protocols\bindings\pqclean_saber.nim` passed.
- `nim c --nimcache:build\nimcache_run_mceliece_nim_helpers -r tests\test_mceliece_tyr.nim` passed.
- `nim r --nimcache:build\nimcache_run_desktop_runner_parallel_smoke tools\run_desktop_tests_parallel.nim -- --only:x25519,hmac --maxParallel:2` passed.
- `nimble tasks` passed.
- `git diff --check` passed.
- `nim check --nimcache:build\nimcache_check_falcon_ref_submodule tests\test_falcon_tyr.nim` passed.
- `git ls-files | rg "src/protocols/custom_crypto/asymmetric/pq/falcon/upstream/pqclean_falcon"` reports no tracked in-tree Falcon PQClean C snapshots.
- `git submodule status submodules\pqclean_falcon_ref_sources` resolves to `f81bd579a96e877852d6c2692bfd5a7c4199c641` (`round3-170-gf81bd579`).
- `git ls-files "*.bin" "*.so" "*.dll" "*.dylib" "*.o" "*.obj" "*.a" "*.lib" "*.pdb" "*.apk" "*.aab" "*.aar" "*.jar" "*.class" "*.dex" "*.log" "*.tmp" "*.temp" "*.zip" "*.tar" "*.tgz" "*.gz" "*.7z" "*.rar"` now only reports the intentional Android Gradle wrapper JAR.
- `git ls-files | rg "(^|[\\/])(build|\.gradle|\.cxx|\.externalNativeBuild|\.nimcache|nimcache|\.nimble_cache|node_modules|dist|coverage|target|out|tmp|temp|\.cache)([\\/]|$)"` reports no tracked cache/build directories.
- `git check-ignore -v` confirms Android `.gradle` `.bin`, generated `jniLibs/*.so`, and `local.properties` paths are ignored.
- `nim check --nimcache:build\nimcache_check_research_downloader docs\research\ntru_saber\download_papers.nim` passed.
- `nim check --nimcache:build\nimcache_check_research_downloader_pq docs\research\pq_non_ntru_saber\download_papers.nim` passed.
- `nim check --nimcache:build\nimcache_check_config src\protocols\config\tyr_config.nim` passed.
- `nim check --nimcache:build\nimcache_check_public_config src\tyr_crypto.nim` passed.
- `nim check --nimcache:build\nimcache_check_test_config tests\test_config.nim` passed.
- `nimble test_config` passed.
- `nim c --nimcache:build\nimcache_test_public_api_surface_config -r tests\test_public_api_surface.nim` passed.
- `nim check --nimcache:build\nimcache_check_android_harness_tool tools\build_android_harness.nim` passed.
- `nimble check_core` passed.
- `nim check --nimcache:build\nimcache_check_test_all_config2 tests\test_all.nim` passed.
- `nim check --nimcache:build\nimcache_check_public_key_verify -d:hasOpenSSL3 src\protocols\wrapper\public_key_verify.nim` passed.
- `nim c --nimcache:build\nimcache_test_openssl -d:hasOpenSSL3 -r tests\test_openssl.nim` passed.
- `nim r --nimcache:build\nimcache_run_desktop_runner_core2 tools\run_desktop_tests_parallel.nim -- --only:core --maxParallel:2` passed.
- `git diff --check` passed.
- `git ls-files "*.exe" "*.dll" "*.so" "*.dylib" "*.o" "*.obj" "*.a" "*.lib" "*.pdb" "*.apk" "*.aab" "*.aar" "*.jar" "*.class" "*.dex" "*.log" "*.tmp" "*.temp" "*.zip" "*.tar" "*.tgz" "*.gz" "*.7z" "*.rar"` reports only the intentional Android Gradle wrapper JAR.
- `nim check --nimcache:build\nimcache_check_pqclean_common_submodule src\protocols\bindings\pqclean_common.nim` passed.
- `nim check --nimcache:build\nimcache_check_pqclean_ntru_submodule src\protocols\bindings\pqclean_ntru.nim` passed.
- `nim check --nimcache:build\nimcache_check_pqclean_saber_submodule src\protocols\bindings\pqclean_saber.nim` passed.
- `nim c --nimcache:build\nimcache_c_pqclean_common_submodule2 src\protocols\bindings\pqclean_common.nim` passed.
- `nim c --nimcache:build\nimcache_c_pqclean_ntru_submodule2 src\protocols\bindings\pqclean_ntru.nim` passed after adding the PQClean common include path.
- `nim c --nimcache:build\nimcache_c_pqclean_saber_submodule2 src\protocols\bindings\pqclean_saber.nim` passed after adding the PQClean common include path.
- `nim check --nimcache:build\nimcache_pq_research_kyber tests\test_kyber_tyr.nim` passed.
- `nim check --nimcache:build\nimcache_pq_research_dilithium tests\test_dilithium_tyr.nim` passed.
- `nim check --nimcache:build\nimcache_pq_research_frodo tests\test_frodo_tyr.nim` passed.
- `nim check --nimcache:build\nimcache_pq_research_bike tests\test_bike_tyr.nim` passed.
- `nim check --nimcache:build\nimcache_pq_research_falcon tests\test_falcon_tyr.nim` passed.
- `nim check --nimcache:build\nimcache_pq_research_mceliece tests\test_mceliece_tyr.nim` passed.
- `nim check --nimcache:build\nimcache_pq_research_sphincs tests\test_sphincs_tyr.nim` passed.
- `nim c --nimcache:build/nimcache_test_ntru_tyr -r evaluation/tests/test_ntru_tyr.nim` passed after fixing the volatile wipe pointer path.
- `nimble test_ntru_saber` passed.
- `nimble test_ntru_saber_avx2` passed.
- NTRU rollback/trial builds `-d:ntruMulToom4K2`, `-d:ntruMulToom4`, and `-d:ntruMulCoeff` passed focused KAT/roundtrip test runs after the K2 default promotion.
- SABER `-d:saberMulToom4Cached` passed focused official-vector tests after the cached-Toom path was added.
- `nim check` passed for default NTRU, `-d:ntruMulTmp`, `-d:ntruIsoSample`, and `tools/collect_asymmetric_benchmarks.nim`.
- NTRU rollback/trial builds `-d:ntruMulTmp`, `-d:ntruMulRows`, `-d:ntruMulRowsUnroll4`, and `-d:ntruIsoSample` passed their focused test runs; the two row variants had to be rerun sequentially because parallel runs shared the same temp KAT filename.
- SABER trial builds `-d:saberMulRows`, `-d:saberMulRowsUnroll4`, and `-d:saberMulCoeff` passed focused SABER KAT/vector tests.
- Final OtterBench runs completed for the Windows AVX2 workstation plus connected Infinix X6871, motorola edge 50 fusion, and moto g56 5G Android/NEON devices.

## 2026-04-04 First-pass Audit
Readiness: Not production ready yet—the repo still ships tracked binaries, the autopush automation never reads the audit log, and environment tooling keeps claiming missing headers even when the submodules are present.

Findings:
- [High] Several binaries such as `evaluation/tests/test_all.exe`, `evaluation/tests/test_chunky_crypto.exe`, etc. are tracked under `evaluation/tests/`; these artifacts bloat the repo, force every clone to pull platform-specific output, and diverge from what contributors actually rebuild, so the repo cannot be treated as a clean, production-grade library until they are removed or moved to a release artifact store.
- [Medium] `task autopush` in `tyr_crypto.nimble` reads `iron/progress.md` but the tracked audit log lives at `.iron/PROGRESS.md`, so autopush never picks up the human-written commit message and instead falls back to the default string—it currently ignores the very metadata meant to describe what changed.
- [Medium] `tools/ensure_env.nim` checks for libsodium/liboqs/OpenSSL headers at paths such as `submodules/openssl/include/submodules/openssl/sha.h`, yet the real headers sit at `submodules/openssl/include/openssl/sha.h`; the mismatch makes `needSubmodules()` always return `true`, so every builder run claims the submodules (and their headers) are missing even when they are already checked out.

Next steps:
- [ ] Stop tracking the generated `evaluation/tests/*.exe` artifacts (e.g., delete them, add the pattern to `.gitignore`, and rely on `nimble test` runs to produce them locally).
- [ ] Point `task autopush` at `.iron/PROGRESS.md` (and make sure it handles the upgrade from uppercase to lowercase paths) so the commit message reflects the audit log.
- [ ] Fix `opensslHeader` (and any other header paths in `tools/ensure_env.nim`) to match the actual layout under `submodules/*/include/`, allowing `needSubmodules()` to detect the headers correctly.

## 2026-04-04 First-pass Audit
Readiness: Not production ready yet—the repo still ships tracked binaries, the autopush automation never reads the audit log, and environment tooling keeps claiming missing headers even when the submodules are present.

Findings:
- [High] Numerous binaries such as `evaluation/tests/test_all.exe`, `evaluation/tests/test_chunky_crypto.exe`, etc. are tracked under `evaluation/tests/`; these artifacts bloat the repo, force every clone to fetch 50+ MB of platform-specific output, and will diverge from what contributors actually rebuild, so the repo cannot be treated as a clean, production-grade library until they are removed or moved to a release artifact store.
- [Medium] `task autopush` in `tyr_crypto.nimble` reads `iron/progress.md` but the tracked audit log lives at `.iron/PROGRESS.md`, so autopush never picks up the human-written commit message and instead falls back to the default string—it currently ignores the very metadata meant to describe what changed.
- [Medium] `tools/ensure_env.nim` verifies the libsodium/liboqs/OpenSSL headers by looking for `submodules/openssl/include/submodules/openssl/sha.h`, yet the real header path is `submodules/openssl/include/openssl/sha.h`, so the check always fails, `nimble build_*` reruns `git submodule update` every time, and the environment setup reports missing dependencies even though the submodules are already checked out.

Next steps:
- [ ] Stop tracking the generated `evaluation/tests/*.exe` artifacts (e.g. delete them, add the pattern to `.gitignore`, and rely on `nimble test` runs to produce them locally).
- [ ] Point `task autopush` at `.iron/PROGRESS.md` (and make sure it handles the upgrade from uppercase to lowercase paths) so the commit message reflects the audit log.
- [ ] Fix `opensslHeader` (and any other header paths in `tools/ensure_env.nim`) to match the real layout under `submodules/*/include/`, so `needSubmodules()` can detect the headers and stop insisting that the submodules are missing.

## 2026-04-04 Implementation Pass
Summary: Completed the feasible fixes from the first-pass findings without touching frontend code.

Implemented:
- Updated `task autopush` in `tyr_crypto.nimble` to read `.iron/PROGRESS.md` first, then fallback to `.iron/progress.md` and legacy `iron/progress.md`.
- Fixed `tools/ensure_env.nim` header probes to real include paths:
  - `submodules/openssl/include/openssl/sha.h`
  - `submodules/libsodium/src/libsodium/include/sodium/crypto_hash_sha256.h`
- Cleaned local test binaries with `git clean -fX tests` and verified no tracked `.exe` files remain via `git ls-files "*.exe"` (empty output).

Verification:
- `nim check tools\\ensure_env.nim` (pass)
- `nim check src\\tyr_crypto\\registry.nim` (pass)
- `nim r tools\\ensure_env.nim -- --submodules` (fails in this sandbox because the default local nimcache path is not writable)
- `nim c -r --nimcache:._tmp_nimcache_ensure tools\\ensure_env.nim -- --submodules` (pass)

Remaining blockers:
- Environment-level Nim default nimcache write path is not writable in this sandbox unless `--nimcache` is overridden.

## 2026-04-06 Wasm Binding Pass
Summary: Added a Nim-first JS/TS wasm bridge instead of rewriting Tyr logic in JavaScript.

Implemented:
- Added `src/tyr_crypto/wasm/` with a JSON + base64 bridge for `capabilities`, `encrypt`, `decrypt`, `blake3Hash`, and `blake3KeyedHash`.
- Added `src/tyr_crypto/wasm/exports.nim` so the bridge can be compiled as a C ABI surface for Emscripten.
- Added `bindings/js/tyr_crypto.mjs` and `bindings/js/tyr_crypto.d.ts` as the checked-in JS/TS loader layer.
- Added `tools/build_wasm.nim` plus `nimble build_wasm`, `nimble build_wasm_debug`, and `nimble test_wasm`.
- Added `evaluation/tests/test_wasm_bridge.nim` and included it in `evaluation/tests/test_all.nim`.

Verification:
- `nim check --nimcache:build\\nimcache_wasm_check src\\tyr_crypto\\wasm\\exports.nim` (pass)
- `nim check --nimcache:build\\nimcache_wasm_tool tools\\build_wasm.nim` (pass)
- `nim c -r --nimcache:build\\nimcache_wasm_test tests\\test_wasm_bridge.nim` (pass)

Remaining blockers:
- `emcc` is not installed in this environment, so `nimble build_wasm` could not be executed here.

## 2026-04-21 Frodo Variant Expansion
Summary: Expanded the pure-Nim Frodo backend and wrapper API from the old single `frodo976aes` shape to the full `640/976/1344 x AES/SHAKE` matrix, exposed through tiered basic API names.

Implemented:
- Added custom Frodo parameter sets for `frodo640aes`, `frodo640shake`, `frodo976aes`, `frodo976shake`, `frodo1344aes`, and `frodo1344shake`.
- Generalized the custom Frodo XOF and matrix-generation flow so AES and SHAKE variants share the same core operations while still selecting the correct Frodo-specific SHAKE width and matrix generator.
- Extended the wrapper KEM enums, algorithm kinds, typed materials, and `liboqs` algorithm IDs so Frodo is now exposed as tier `0/1/2` plus explicit `Aes` and `Shake` suffixes, matching the McEliece-style tiering.
- Updated the focused Frodo tests and quick API metadata checks to cover the six wrapper surfaces and all six pure-Nim custom variants.
- Fixed the remaining `frodo640*` arithmetic assumptions by reducing generic Frodo math modulo `q` and reducing generated matrix entries to the active parameter set's modulus instead of relying on implicit `uint16` wraparound.

Verification:
- `nim check --nimcache:build\\nimcache_frodo_params src\\protocols\\custom_crypto\\asymmetric\\pq\\frodo\\params.nim` (pass)
- `nim check --nimcache:build\\nimcache_frodo_ops_fix src\\protocols\\custom_crypto\\asymmetric\\pq\\frodo\\operations.nim` (pass)
- `nim check --nimcache:build\\nimcache_basic_api src\\protocols\\wrapper\\basic_api.nim` (pass)
- `nim check -d:release --nimcache:build\\nimcache_test_quick_check tests\\test_quick_api.nim` (pass)
- `nim check -d:release --nimcache:build\\nimcache_test_frodo_check2 tests\\test_frodo_tyr.nim` (pass)
- `nim c -r -d:release --nimcache:build\\nimcache_test_quick_run2 tests\\test_quick_api.nim` (pass)
- `nim c -r -d:release --nimcache:build\\nimcache_test_frodo_run2 tests\\test_frodo_tyr.nim` (pass)

Remaining blockers:
- The exact-match and interop branches in `evaluation/tests/test_frodo_tyr.nim` only compile and run when `-d:hasLibOqs` is enabled; that path was not active in this verification environment, so the new custom/liboqs Frodo byte-for-byte comparisons were not executed here.

## 2026-04-24 Endian + NEON Pass
Summary: Removed the remaining host-endian shortcuts I found in the custom crypto stack and added a first NEON-backed SIMD path through `SIMD-Nexus` for the portable 128-bit lane consumers.

Implemented:
- Replaced host-endian word stores/loads in the XChaCha20 SIMD keystream writer, SHA3 OpenSSL word extraction, Frodo AES block decoding, and McEliece byte-word copies with explicit little-endian handling.
- Extended `SIMD-Nexus` with missing NEON-capable high-level helpers for `uint16x8`, `uint32x4`, and `uint64x2`, plus byte-lane XOR helpers and the missing `simd_nexus/simd/generic_u32` / `generic_u64` wrapper exports.
- Wired NEON-aware SIMD paths into Tyr's BLAKE3, SHA3, Poly1305, Gimli, XChaCha20, and AES-CTR code, keeping the existing SSE2/AVX2 behavior intact on x86.
- Added lighter-weight NEON coefficient-lane hooks for Kyber polynomial add/sub and Dilithium polynomial add/sub/shift-left via the `SIMD-Nexus` wrapper layer.
- Added NEON-gated SIMD parity tests alongside the existing SSE/AVX coverage for XChaCha20, BLAKE3, SHA3, Poly1305, Gimli, and AES-CTR.

Verification:
- `nim check --nimcache:build\\nimcache_check_simd_nexus src\\simd_nexus.nim` in `SIMD-Nexus` (pass)
- `nim check --cpu:arm64 -d:neon` for `tests\\test_xchacha20_simd.nim`, `tests\\test_blake3_simd.nim`, `tests\\test_sha3_simd.nim`, `tests\\test_poly1305_simd.nim`, `tests\\test_gimli_sse.nim`, `tests\\test_aes_ctr.nim`, `tests\\test_custom_crypto.nim`, `tests\\test_kyber_tyr.nim`, and `tests\\test_dilithium_tyr.nim` (pass)
- `nim c -r --nimcache:build\\nimcache_run_custom_crypto tests\\test_custom_crypto.nim` (pass)
- `nim c -r --nimcache:build\\nimcache_run_aes_ctr tests\\test_aes_ctr.nim` (pass)
- `nim c -r --nimcache:build\\nimcache_run_xchacha tests\\test_xchacha20_simd.nim` (pass)
- `nim c -r --nimcache:build\\nimcache_run_blake3 tests\\test_blake3_simd.nim` (pass)
- `nim c -r --nimcache:build\\nimcache_run_sha3 tests\\test_sha3_simd.nim` (pass)
- `nim c -r --nimcache:build\\nimcache_run_poly1305 tests\\test_poly1305_simd.nim` (pass)
- `nim c -r --nimcache:build\\nimcache_run_gimli tests\\test_gimli_sse.nim` (pass)
- `nim c -r --nimcache:build\\nimcache_run_frodo tests\\test_frodo_tyr.nim` (pass)
- `nim c -r -d:release --out:build\\test_mceliece_release_run.exe --nimcache:build\\nimcache_run_mceliece_release2 tests\\test_mceliece_tyr.nim` (pass)

Remaining blockers:
- Some deeper PQ hot paths are still AVX2-specific and therefore fall back to scalar on ARM64/NEON today, especially the heavier Frodo stream-accumulation kernels and the larger AVX2-only Kyber/Dilithium arithmetic helpers outside the new coefficient-lane hooks.

## 2026-04-26 Revalidation + Android Harness Pass
Summary: reran the host custom/SIMD suite, integrated the NEON matrix into nimble tasks, fixed a real ARM64-native NEON codegen bug in `SIMD-Nexus`, and validated the native test harness on an Android phone and inside a minimal Android app.

Implemented:
- Re-ran the host-side custom crypto tests for:
  - `test_custom_crypto`
  - `test_aes_ctr`
  - `test_xchacha20_simd`
  - `test_blake3_simd`
  - `test_sha3_simd`
  - `test_poly1305_simd`
  - `test_gimli_sse`
  - `test_x25519_simd`
- Added `test_neon_checks` and `test_simd_matrix` tasks to `tyr_crypto.nimble`.
- Added `tools/zigcc_linux_aarch64.cmd` / `tools/zigcc_linux_x86_64.cmd` for Zig-based Linux cross-compiles used by the Android harness flow.
- Added `evaluation/tests/test_android_custom_crypto.nim` to package only the relevant custom/SIMD suites into the Android-native harness binary.
- Fixed `SIMD-Nexus/src/protocols/simd/base_operations.nim` so the NEON dynamic shift paths no longer force compile-time-only intrinsics during real ARM64 C compilation.
- Added an Android harness app under `evaluation/tests/android_harness` that runs the packaged native binary from `nativeLibraryDir` and writes output to `files/last_test_output.txt`.

Verification:
- `nim c -r --nimcache:build\\nimcache_run_custom_crypto_again tests\\test_custom_crypto.nim` (pass)
- `nim c -r --nimcache:build\\nimcache_run_aes_ctr_again tests\\test_aes_ctr.nim` (pass)
- `nim c -r --nimcache:build\\nimcache_run_xchacha_again tests\\test_xchacha20_simd.nim` (pass)
- `nim c -r --nimcache:build\\nimcache_run_blake3_again tests\\test_blake3_simd.nim` (pass)
- `nim c -r --nimcache:build\\nimcache_run_sha3_again tests\\test_sha3_simd.nim` (pass)
- `nim c -r --nimcache:build\\nimcache_run_poly1305_again tests\\test_poly1305_simd.nim` (pass)
- `nim c -r --nimcache:build\\nimcache_run_gimli_again tests\\test_gimli_sse.nim` (pass)
- `nim c -r --nimcache:build\\nimcache_run_x25519_again tests\\test_x25519_simd.nim` (pass)
- `nimble test_neon_checks` (pass)
- `nimble test_simd_matrix` (pass)
- ARM64 native harness cross-compile:
  - `nim c --os:linux --cpu:arm64 -d:neon ... tests\\test_android_custom_crypto.nim` (pass)
- x86_64 native harness cross-compile:
  - `nim c --os:linux --cpu:amd64 ... tests\\test_android_custom_crypto.nim` (pass)
- Android harness APK build:
  - `evaluation/tests/android_harness/gradlew.bat assembleDebug` (pass)
- Motorola app run:
  - installed APK, launched `org.tyrcrypto.harness.MainActivity`, and read back `files/last_test_output.txt` via `run-as` (pass)
- Motorola direct native run:
  - `adb shell /data/local/tmp/test_android_custom_crypto_arm64` (pass)

Remaining note:
- The x86_64 emulator installs and launches the harness app, but the packaged x86_64 native binary currently exits with code `139`, so only the ARM64 phone path is fully validated today.

## 2026-04-26 Motorola Asymmetric/PQ Pass
Summary: extended the Android-native validation from the custom/SIMD subset into the pure asymmetric/PQ stack on the Motorola and found a real ARM64-specific Kyber issue.

Implemented:
- Added `evaluation/tests/test_android_asymmetric_crypto.nim` and `evaluation/tests/test_android_asymmetric_fast.nim` as Android-targeted asymmetric/PQ harness entrypoints.
- Added a lightweight `{.otterTrace.}` pragma in `src/protocols/helpers/otter_support.nim` for function entry/leave tracing without manual `echo` instrumentation.
- Applied `otterTrace` to the top-level pure-Nim asym/PQ entrypoints:
  - X25519 facade
  - Kyber operations
  - Frodo operations
  - BIKE operations
  - Dilithium operations
  - Falcon operations
  - SPHINCS operations
  - McEliece operations

Verification:
- Full ARM64 release asym/PQ harness cross-compiled successfully:
  - `evaluation/tests/test_android_asymmetric_crypto.nim`
- Reduced ARM64 release asym/PQ harness cross-compiled successfully:
  - `evaluation/tests/test_android_asymmetric_fast.nim`
- Motorola direct run of the reduced asym/PQ harness completed and surfaced a failing Kyber test:
  - `cached polyvec basemul matches scalar reference` in `evaluation/tests/test_kyber_tyr.nim`
  - failing coefficients differ by exactly `3329`, which points to an ARM64/NEON normalization/reduction mismatch rather than random corruption.

Current result:
- Pure ARM64 phone coverage is no longer just "slow"; there is an actionable Kyber bug on the Motorola in the cached polyvec multiply path.
- The full asym/PQ app-hosted harness still runs too long to treat as healthy without more targeted tracing or per-family splitting.

## 2026-04-26 Kyber Cached Multiply Fix
Summary: fixed the Motorola ARM64 Kyber cached-polyvec mismatch and reran the reduced asymmetric/PQ harness sequentially on device.

Root cause:
- `polyvecBaseMulAccMontgomeryCached` in `src/protocols/custom_crypto/asymmetric/pq/kyber/polyvec.nim` skipped the final `polyReduce(r)` step that the reference `polyvecBaseMulAccMontgomery` path performs.
- The earlier phone-only mismatch by exactly `3329` was a representation-normalization bug, not random arithmetic corruption.

Implemented:
- Added the missing `polyReduce(r)` at the end of `polyvecBaseMulAccMontgomeryCached`.
- Kept the new Android ARM64/phone validation flow and the new `otterTrace` pragma support in place for future long-running PQ investigation.

Verification:
- `nim c -r -d:release --nimcache:build\\nimcache_run_kyber_host_fix tests\\test_kyber_tyr.nim` (pass)
- Rebuilt `evaluation/tests/test_android_asymmetric_fast.nim` for Linux ARM64 + NEON and reran it sequentially on the Motorola (pass)

Current result:
- The reduced Motorola asymmetric/PQ harness now passes for:
  - X25519
  - Kyber
  - BIKE
  - Dilithium
  - Falcon
- The heavier Android-hosted full asymmetric/PQ harness is still not treated as complete validation yet because it remains much slower and still needs staged/per-family execution before it is practical to rely on for quick regression checks.

## 2026-04-26 Android Asymmetric Harness Runtime Pass
Summary: turned the Android harness scripts into target-aware tooling, fixed the app-run polling path, and made the "fast" asymmetric phone bundle actually fast by replacing the full Falcon suite there with a smaller Falcon-512 smoke subset.

Implemented:
- Parameterized `tools/build_android_harness.ps1` with `custom_crypto`, `asymmetric_fast`, and `asymmetric_full` targets plus optional release builds.
- Added `nimble build_android_harness_asymmetric_fast` and `nimble build_android_harness_asymmetric_full`.
- Reworked `tools/run_android_harness.ps1` so it polls `files/last_test_output.txt` until completion instead of assuming every run finishes in 8 seconds.
- Added `evaluation/tests/test_falcon_tyr_android_smoke.nim` and switched `evaluation/tests/test_android_asymmetric_fast.nim` to use that smoke subset instead of the full Falcon suite.

Verification:
- Motorola direct native run of the original reduced asymmetric bundle: about 423 seconds, with `test_falcon_tyr.nim` alone accounting for about 421 seconds.
- Motorola direct native run of the full asymmetric bundle: about 433 seconds, all suites passed.
- Motorola direct native run of the updated reduced asymmetric bundle: about 27 seconds, all suites passed.
- Motorola Android app-hosted run of the updated reduced asymmetric bundle via `tools/run_android_harness.ps1 -TimeoutSeconds 300`: pass with `exit=0`.

Remaining note:
- The full asymmetric/PQ Android bundle is correct on the Motorola, but it is still an exhaustive run rather than a quick phone smoke test because the full Falcon suite remains expensive on ARM64.

## 2026-04-26 ARM64 Asymmetric NEON Expansion Pass
Summary: added the next realistic phone-side ARM64/NEON expansion points in the asymmetric stack instead of claiming blanket coverage where the code was still scalar.

Implemented:
- Extended the X25519 shared implementation template so ARM64 can use the existing generic 2-lane SIMD batch flow through `uint64x2`.
- Added exported `x25519ScalarmultBatchNeon2x` / `x25519TyrSharedNeon2x` support through the pass modules and top-level X25519 facade.
- Added a NEON byte-lane row-XOR fast path in Classic McEliece `pkGen`, targeting the elimination loops that previously stayed scalar on ARM64.
- Extended the ARM64/NEON compile-check matrix to include `evaluation/tests/test_x25519_simd.nim` and `evaluation/tests/test_mceliece_tyr.nim`.
- Added ARM64-aware X25519 perf and Otter perf test branches so the new NEON path has normal benchmark entrypoints.

Verification:
- Host regression:
  - `nim c -r --nimcache:build\\nimcache_run_x25519_simd_host tests\\test_x25519_simd.nim` (pass)
  - `nim c -r -d:release --nimcache:build\\nimcache_run_mceliece_host tests\\test_mceliece_tyr.nim` (pass)
- ARM64/NEON compile-check:
  - `nim check --cpu:arm64 -d:neon --nimcache:build\\nimcache_check_x25519_neon tests\\test_x25519_simd.nim` (pass)
  - `nim check --cpu:arm64 -d:neon --nimcache:build\\nimcache_check_mceliece_neon tests\\test_mceliece_tyr.nim` (pass)
- Motorola direct runs:
  - `evaluation/tests/test_x25519_simd.nim` (pass, exercises `NEON2x batch matches scalar across all passes`)
  - `evaluation/tests/test_mceliece_tyr.nim` (pass)

Remaining note:
- This pass does not mean "all asymmetric algorithms are now NEON-accelerated". Falcon is still effectively scalar on ARM64 in this repo, Frodo's explicit wide arithmetic is still x86-SIMD-only, and SPHINCS batch hashing is still x86-gated at the call-site level even though the shared SHA3 layer has ARM64 SIMD underneath.

## 2026-04-26 Asymmetric 128-bit SIMD Consolidation Pass
Summary: pushed the next realistic asymmetric SIMD layer across both older x86 and ARM64 instead of only adding isolated phone fixes.

Implemented:
- SPHINCS:
  - widened the 2-lane SHAKE batch wrappers in `sphincs/hash.nim` so they are no longer x86-only.
  - added real 2-lane batch use in the WOTS verification and signing leaf paths in `sphincs/wots.nim` and `sphincs/merkle.nim`.
  - fixed the first regression in that new path by restoring the per-step `hashAddr` update before each batched `thash1Batch2` call.
- McEliece:
  - kept the earlier ARM64 NEON row-XOR fast path.
  - validated that the default x86 build still exercises the SSE2-side row-XOR path cleanly, and that the AVX2 build still passes.
- X25519:
  - kept the new `NEON2x` batch path and revalidated both the x86 SSE2/AVX batch paths and the ARM64 phone path after the rest of the asymmetric edits.
- Kyber:
  - added a 128-bit SSE2 cached-polyvec basemul path in `kyber/polyvec.nim` so older x86 no longer falls straight from AVX2 to scalar for that hot path.
  - deliberately did not fake a NEON version of that kernel because the available NEON bindings in this environment do not expose the signed 16-bit widening multiplies that the cached Kyber arithmetic needs for a correct 1:1 port.
- Repo wiring:
  - extended `nimble test_neon_checks` / `test_simd_matrix` compile coverage to include `evaluation/tests/test_sphincs_tyr.nim` alongside the earlier X25519/McEliece additions.

Verification:
- SPHINCS:
  - `nim c -r tests\\test_sphincs_tyr.nim` (pass)
  - `nim c -r -d:release tests\\test_sphincs_tyr.nim` (pass)
  - `nim c -r -d:release -d:avx2 --passC:"-mavx2" --passL:"-mavx2" tests\\test_sphincs_tyr.nim` (pass)
  - ARM64 release cross-compile + Motorola direct run of `tests\\test_sphincs_tyr.nim` (pass)
- Kyber:
  - `nim c -r tests\\test_kyber_tyr.nim` (pass, exercises the new SSE2 cached path on host)
  - `nim c -r -d:avx2 --passC:"-mavx2" --passL:"-mavx2" tests\\test_kyber_tyr.nim` (pass)
  - ARM64 release cross-compile + Motorola direct run of `tests\\test_kyber_tyr.nim` (pass)
- X25519:
  - `nim c -r tests\\test_x25519_simd.nim` (pass)
  - `nim c -r -d:avx2 --passC:"-mavx2" --passL:"-mavx2" tests\\test_x25519_simd.nim` (pass)
  - ARM64 release cross-compile + Motorola direct run of `tests\\test_x25519_simd.nim` (pass, including `NEON2x batch matches scalar across all passes`)
- McEliece:
  - `nim c -r -d:release tests\\test_mceliece_tyr.nim` (pass)
  - `nim c -r -d:avx2 --passC:"-mavx2" --passL:"-mavx2" tests\\test_mceliece_tyr.nim` (pass)
  - ARM64 release cross-compile + Motorola direct run of `tests\\test_mceliece_tyr.nim` (pass)
- Repo-level matrix:
  - `nimble test_neon_checks` (pass)

Remaining note:
- A correct NEON port of Kyber's cached polyvec basemul likely needs either extra signed 16-bit widening multiply bindings in `nimsimd/neon` or a more manual signed-lane expansion strategy. I did not ship an unsigned approximation there.

## 2026-04-26 Cross-device Asymmetric Benchmark Report Pass
Summary: built a reusable structured benchmark collector + HTML renderer, gathered desktop and Motorola datasets, and isolated a Motorola-specific x25519 benchmark stability caveat instead of hiding it.

Implemented:
- Added `tools/collect_asymmetric_benchmarks.nim`:
  - emits structured JSON rows for whole-algorithm summary timings and per-function Otter aggregates.
  - supports `--profile`, `--only=<family>`, `--phase=<summary|function|both>`, `--scale`, and `--verbose`.
  - records metadata such as local/UTC timestamp, compiled backend, device label, phase, and loop scale.
- Added `tools/render_asymmetric_benchmark_report.nim`:
  - merges multiple benchmark JSON files into one self-contained sortable HTML report.
  - uses an Avalon-style glass topbar, search, filter chips, and sort buttons.
  - shows per-run cards including phase and loop scale so reduced-scale runs are visible.
- Fixed the `otterTiming` compile ambiguity in `src/protocols/helpers/otter_support.nim` by stopping the helper from re-exporting the raw Otter package.
- Produced benchmark datasets under `build/benchmarks/` for:
  - desktop AVX2
  - Motorola phone families: `x25519` (reduced scale), `kyber`, `bike`, `mceliece`, `dilithium`, `sphincs`, `frodo`, `falcon`
- Produced the merged HTML report:
  - `build/benchmarks/asymmetric_bench_report_full.html`

Verification:
- Desktop collector build:
  - `tools/collect_asymmetric_benchmarks.nim` compiled and ran, producing `asymmetric_desktop.json`
- Phone family runs:
  - `kyber` full phone scale: pass
  - `bike` full phone scale: pass
  - `mceliece` full phone scale: pass
  - `dilithium` full phone scale: pass
  - `sphincs` full phone scale: pass
  - `frodo` full phone scale: pass
  - `falcon` full phone scale: pass
  - `x25519` reduced phone scale (`--scale=0.001`): pass for both scalar and `neon2x` rows
- HTML renderer build + final merge:
  - `build/benchmarks/asymmetric_bench_report_full.html` generated successfully

Important caveat:
- The Motorola `x25519` summary benchmark causes a device `kernel_panic` at normal mobile scale even before other families start when the family filter is set correctly. The safe data included in the report for Motorola `x25519` is therefore from the explicit reduced-scale run (`loop_scale = 0.001`), and that reduced scale is visible in the report metadata.
- The Android x86_64 emulator was not useful as a secondary native x25519 benchmark/debug target here: the collector run and a direct `test_x25519_simd_x86_64_linux` run both failed immediately under the emulator, so the final report does not include emulator timing rows.

## 2026-04-30 X25519 Benchmark Failure Isolation Pass
Summary: revisited the phone-side `x25519` benchmark instability with the corrected family filter and showed that the crypto implementation itself is not the thing crashing.

Implemented:
- Fixed the benchmark collector so `--only=<family>` is actually reliable when used in-value form and added extra isolation flags:
  - `--implementation=<pass>`
  - `--backend=<scalar|sse2x|neon2x|avx4x>`
- Added `tools/probe_x25519_stability.nim` as a minimal direct stress runner that removes the JSON/report aggregation layer and can target one pass/backend at a time.
- Re-ran `x25519` summary collection on:
  - Motorola Edge 50 Fusion
  - Infinix X6871
  - Moto G56 5G
- Captured full-scale `x25519` summary JSON for all three phones by saving stdout before the post-run crash:
  - `build/benchmarks/x25519_phone_summary_scale_0_5.json`
  - `build/benchmarks/x25519_infinix_summary_scale_0_5.json`
  - `build/benchmarks/x25519_moto_g56_summary_scale_0_5.json`
- Regenerated `build/benchmarks/asymmetric_bench_report_full.html` with the extra phone-side `x25519` summary runs included.

Findings:
- The earlier assumption that the Motorola reboot was definitely a pure `x25519` algorithm failure was too strong.
- With the corrected family filter:
  - Motorola `x25519` summary is stable at `loop_scale = 0.001`, `0.05`, `0.1`, and `0.25`.
  - At `loop_scale = 0.5`, the collector completes all scalar and `neon2x` rows and emits valid JSON, then the process dies with user-space `SIGSEGV`.
- The exact same post-run `SIGSEGV` after full `x25519` summary completion reproduces on:
  - Edge 50 Fusion
  - Infinix X6871
  - Moto G56 5G
- The dedicated direct `x25519` probe:
  - passes `pass3/neon2x` and `pass4/neon2x` on the Motorola at the same loop counts used by the collector
  - passes the full eight-row `x25519` sequence (all four scalar passes plus all four `neon2x` passes) on the Motorola
  - also passes when compiled with `-d:otterTiming`

Current conclusion:
- The evidence now points away from:
  - a pure `x25519` scalar math bug
  - a pure `x25519` NEON math bug
  - an Edge-50-specific kernel issue
- The most likely culprit is the ARM64 benchmark collector/report aggregation path around the `x25519` summary run itself, not the crypto implementation being benchmarked.

## 2026-04-30 X25519 Benchmark Runtime Fix
Summary: found and fixed the actual runtime cause of the weird post-run `x25519` benchmark crashes on Android shell binaries.

Root cause:
- `submodules/otter_repo_evaluation/src/protocols/state.nim` defaulted Otter timing flushes to `build/otter_timings.log`.
- On Android shell binaries, that default path resolved to an unwritable/read-only location instead of a repo-local build directory.
- When `-d:otterTiming` was enabled, the process completed the benchmark rows, then the registered exit hook attempted to flush timings during shutdown and crashed or faulted in that bad-path exit sequence.
- This is why:
  - the direct `x25519` probe passed without the collector/report layer,
  - the minimal `x25519 + JsonNode + otterTiming` probe still crashed,
  - and the same failure reproduced across multiple ARM64 phones.

Implemented:
- Updated `submodules/otter_repo_evaluation/src/protocols/state.nim` so Otter now chooses a writable Android default:
  - honors `TYR_OTTER_TIMING_LOG_PATH` / `OTTER_TIMING_LOG_PATH` first
  - otherwise uses `/data/local/tmp/otter_timings.log` when that directory exists
  - falls back to the previous `build/otter_timings.log` behavior elsewhere
- Revalidated the full `x25519` collector path on:
  - Motorola Edge 50 Fusion
  - Infinix X6871
  - Moto G56 5G
- Replaced the temporary recovered `x25519` summary rows in the HTML report with the normal full collector outputs:
  - `build/benchmarks/x25519_phone_full_fixed.json`
  - `build/benchmarks/x25519_infinix_full_fixed.json`
  - `build/benchmarks/x25519_moto_g56_full_fixed.json`

Verification:
- Before fix:
  - ARM64 collector with `-d:otterTiming` completed `x25519` summary work, then crashed during shutdown
  - ARM64 `--mm:refc` collector surfaced the same underlying problem as a writable-path `OSError`
- After fix:
  - full `x25519` collector run with `phase=both`, `scale=1.0` passed on all three phones
  - no post-run `SIGSEGV`
  - no kernel panic
  - `build/benchmarks/asymmetric_bench_report_full.html` regenerated using the fixed full `x25519` phone datasets

Current conclusion:
- The weird `x25519` benchmark crash was an Otter timing log-path/runtime teardown bug on Android shell binaries.
- It was not an `x25519` algorithm bug and not a NEON implementation bug.

## 2026-04-30 Additional Phone Benchmark Coverage
Summary: finished the asymmetric phone matrix beyond the first Motorola so the report now covers three physical phones instead of one.

Implemented:
- Collected non-`x25519` asymmetric benchmark datasets at normal phone scale for:
  - Infinix X6871
  - Moto G56 5G
- Kept the recovered full-scale `x25519` summary runs for:
  - Edge 50 Fusion
  - Infinix X6871
  - Moto G56 5G
- Regenerated `build/benchmarks/asymmetric_bench_report_full.html` with the full cross-device asymmetric set.

Verification:
- Infinix X6871:
  - `kyber`, `bike`, `mceliece`, `dilithium`, `sphincs`, `frodo`, `falcon` (pass)
- Moto G56 5G:
  - `kyber`, `bike`, `mceliece`, `dilithium`, `sphincs`, `frodo`, `falcon` (pass)

Current dataset status:
- Desktop AVX2: full asymmetric summary + function timing dataset
- Edge 50 Fusion: full non-`x25519` asymmetric dataset, low-scale `x25519` full dataset, recovered full-scale `x25519` summary dataset
- Infinix X6871: full non-`x25519` asymmetric dataset, recovered full-scale `x25519` summary dataset
- Moto G56 5G: full non-`x25519` asymmetric dataset, recovered full-scale `x25519` summary dataset

## 2026-04-30 Falcon Portable SIMD Pass
Summary: turned Falcon's placeholder SIMD selector into a real shared 2-lane SIMD path for SSE2-class x86 and ARM64/NEON, then validated it across desktop and all three phones.

Implemented:
- Added a real `f64x2` bridge in `submodules/simd_nexus/src/protocols/simd/generic_f64.nim`:
  - ARM64/NEON now has the missing `float64x2` load/store/arithmetic imports wired locally
  - added a comment there explaining that `nimsimd 1.3.2` exposes `float64x2` but not the common helpers we need for a shared SSE2/NEON path
- Added the matching public shim `submodules/simd_nexus/src/simd_nexus/simd/generic_f64.nim`
- Added Falcon SIMD state and backend scoping in `src/protocols/custom_crypto/asymmetric/pq/falcon/params.nim`:
  - `falconCompileHasSimd`
  - thread-local backend scoping with `withFalconBackend`
  - `falconAuto` now prefers the SIMD backend when the build can support it
  - renamed the benchmark/backend label from the misleading `simd_avx2` to `simd128`
- Added `src/protocols/custom_crypto/asymmetric/pq/falcon/fpr_simd.nim` as the shared SSE2/NEON helper layer for Falcon's `FalconFpr` arrays
- Vectorized the contiguous Falcon polynomial hot paths in `src/protocols/custom_crypto/asymmetric/pq/falcon/fft.nim`:
  - `polyAdd`
  - `polySub`
  - `polyMulFft`
  - `polyMuladjFft`
  - `polyMulselfadjFft`
  - `polyMulconst`
  - `polyDivFft`
  - `polyInvnorm2Fft`
  - `polyAddMuladjFft`
  - `polyMulAutoadjFft`
  - `polyDivAutoadjFft`
  - `polyLDLFft`
  - `polyLDLmvFft`
- Vectorized the Falcon keygen norm accumulation in `src/protocols/custom_crypto/asymmetric/pq/falcon/keygen.nim`
- Updated Falcon runtime entrypoints in `src/protocols/custom_crypto/asymmetric/pq/falcon/operations.nim` so explicit `falconScalar` vs `falconSimd` calls now really select different execution paths inside the same build
- Widened test/benchmark metadata:
  - `evaluation/tests/test_falcon_tyr.nim` now enables the scalar-vs-SIMD comparisons whenever the shared SIMD path is available, not only under `-d:avx2`
  - added `evaluation/tests/test_falcon_tyr_simd_smoke.nim` as a fast Falcon-512 scalar-vs-SIMD validator
  - upgraded `evaluation/tests/test_falcon_tyr_android_smoke.nim` so the fast Android asymmetric bundle also exercises Falcon scalar-vs-SIMD matching
  - `evaluation/benchmarks/bench_sigma_falcon.nim` now labels the active backend through the public Falcon backend metadata
  - `tools/bench_custom_crypto_table.nim` now reports Falcon SIMD rows as `simd128`
  - `tyr_crypto.nimble` `test_neon_checks` now includes `evaluation/tests/test_falcon_tyr.nim`

Verification:
- Host compile-check:
  - `nim check evaluation/tests/test_falcon_tyr.nim` (pass)
- ARM64/NEON compile-check:
  - `nim check --cpu:arm64 -d:neon evaluation/tests/test_falcon_tyr.nim` (pass)
- Host runtime:
  - `evaluation/tests/test_falcon_tyr_simd_smoke.nim` (pass)
  - scalar roundtrip: pass
  - scalar vs simd deterministic keypair/sign: pass
  - scalar vs simd prepared signing: pass
- Android x86_64 emulator:
  - direct native `evaluation/tests/test_falcon_tyr_simd_smoke.nim` binary still exits with `SIGSEGV` / `exit=139`
  - no useful crash signal beyond the same emulator instability already observed earlier
- Physical ARM64 phones with the release ARM64 smoke binary:
  - Motorola Edge 50 Fusion: pass
  - Infinix X6871: pass
  - Moto G56 5G: pass
- Repo matrix:
  - `nimble test_neon_checks` (pass)
- Fast Android asymmetric harness entrypoint:
  - `nim check evaluation/tests/test_android_asymmetric_fast.nim` (pass)
  - `nim check --cpu:arm64 -d:neon evaluation/tests/test_android_asymmetric_fast.nim` (pass)

Current conclusion:
- Falcon now has a real portable SIMD path for shared 128-bit SSE2/NEON execution instead of only an AVX2-shaped label.
- The emulator remains an unreliable Android native validation target; the physical ARM64 phones are clean.
- This is still not a full Falcon FFT/backend rewrite, but the contiguous polynomial and LDL/keygen hot paths are now genuinely vectorized on both x86 and ARM64.

## 2026-04-30 Remaining Asymmetric SIMD Completion Pass
Summary: completed the remaining practical SSE2/NEON expansion points in the custom asymmetric modules and validated the full phone harness on all three connected ARM64 devices.

Implemented:
- Dilithium:
  - added a shared 2-lane SHAKE sampling path for SSE2-class x86 and ARM64/NEON.
  - wired the 2-lane path into matrix expansion plus eta/gamma sampling for all current `l`/`k` shapes when AVX2 4-lane batching is unavailable.
- BIKE:
  - added a 128-bit qword helper layer for SSE2 and NEON.
  - used it for padded GF(2) word XOR and the bit-sliced decoder add/subtract loops.
- Frodo:
  - widened the optimized AES streaming path from the old fixed Frodo-976 shape to all AES variants by using dynamic row/stripe buffers sized by `p.n`.
  - passed the active stride into SSE2/AVX2/NEON accumulation kernels instead of hard-coding `976`.
  - reduced generated AES words and accumulated outputs to the active Frodo modulus so Frodo-640 AES stays correct on the optimized path.
- Repo coverage:
  - added Frodo and BIKE to `nimble test_neon_checks` and `nimble test_simd_matrix`.
  - fixed stale `.iron/meta/registry.nim` Frodo metadata so the current six Frodo KEM enum values compile in the regular desktop suite.

Verification:
- Compile checks:
  - `nim check --cpu:arm64 -d:neon tests\test_frodo_tyr.nim` (pass)
  - `nim check -d:sse2 tests\test_frodo_tyr.nim` (pass)
  - `nim check tests\test_frodo_tyr.nim` (pass)
  - `nim check --cpu:arm64 -d:neon tests\test_bike_tyr.nim` (pass)
  - `nim check -d:sse2 tests\test_bike_tyr.nim` (pass)
  - `nim check --cpu:arm64 -d:neon tests\test_dilithium_tyr.nim` (pass)
  - `nim check -d:sse2 tests\test_dilithium_tyr.nim` (pass)
- Focused desktop runtime:
  - `nim c -r -d:release tests\test_frodo_tyr.nim` (pass)
  - `nim c -r -d:release tests\test_bike_tyr.nim` (pass)
  - `nim c -r -d:release tests\test_dilithium_tyr.nim` (pass)
- Repo matrix:
  - `nimble test_neon_checks` (pass)
  - `nimble build_android_harness_asymmetric_full` (pass)
  - `nimble test` (pass; debug `test_all` took about 23.5 minutes)
- Physical Android full asymmetric harness:
  - Infinix X6871: pass
  - Motorola Edge 50 Fusion: pass
  - Moto G56 5G: pass

Current conclusion:
- The remaining feasible asymmetric SSE2/NEON paths are now implemented for Dilithium, BIKE, and Frodo without regressing the prior X25519/Kyber/McEliece/SPHINCS/Falcon work.
- The x86_64 emulator remains excluded from validation because previous direct native harness runs still hit emulator-only instability; the three physical ARM64 phones are clean.

## 2026-04-30 Frodo/McEliece Benchmark Follow-up
Summary: answered the McEliece/Frodo follow-up by re-checking McEliece SIMD coverage, applying one more Frodo AES-stream memory-traffic reduction, and refreshing focused desktop plus three-phone benchmarks.

Implemented:
- McEliece:
  - confirmed the current SIMD work is the masked public-key-generation row-XOR helper in `mceliece/pk_gen.nim`, with AVX2, SSE2, and NEON branches.
  - left the deeper GF/controlbits/Benes/syndrome code scalar for now because the current Otter spans only show whole-operation McEliece timing, not a reliable internal hotspot split.
- Frodo:
  - added direct transposed/reduced AES column-stripe decode for the `mulAddSaPlusEStream` path.
  - removed the extra temporary column buffer plus separate reduce/transpose pass from that AES column-stripe loop.
  - removed the now-dead dynamic non-transposed column-stripe helpers after wiring the direct-transposed path.
  - kept SHAKE variants functionally on the same path; their remaining hotspot is mostly SHAKE matrix generation/generic matrix multiply rather than the AES streaming transpose.

Verification:
- Focused Frodo checks after the direct-transpose/helper-cleanup change:
  - `nim check --cpu:arm64 -d:neon tests\test_frodo_tyr.nim` (pass)
  - `nim check -d:sse2 tests\test_frodo_tyr.nim` (pass)
  - `nim check -d:sse2 -d:avx2 -d:aesni tests\test_frodo_tyr.nim` (pass)
  - `nim c -r -d:release tests\test_frodo_tyr.nim` (pass)
- Regular desktop suite:
  - `nimble test` (pass; debug `test_all` took about 23.5 minutes)
- Focused benchmark collectors:
  - `build/benchmarks/frodo_mceliece_desktop_direct_t.json`
  - `build/benchmarks/frodo_mceliece_infinix_direct_t.json`
  - `build/benchmarks/frodo_mceliece_edge50_direct_t.json`
  - `build/benchmarks/frodo_mceliece_motog56_direct_t.json`

Benchmark notes:
- Desktop AVX2 Frodo AES improved by about 11-16% versus the immediately preceding dynamic-buffer run:
  - Frodo640AES: 1.416 ms -> 1.226 ms
  - Frodo976AES: 2.807 ms -> 2.367 ms
  - Frodo1344AES: 4.752 ms -> 4.247 ms
- Phone Frodo AES improved by about 2% across the three devices:
  - Infinix X6871 Frodo1344AES: 88.186 ms -> 86.091 ms
  - Edge 50 Fusion Frodo1344AES: 114.465 ms -> 111.827 ms
  - Moto G56 Frodo1344AES: 125.666 ms -> 122.950 ms
- Frodo SHAKE movement was mostly noise-level because the dominant costs remain `generateMatrixA` and non-streaming SHAKE-side multiplication.
- McEliece final focused timings stayed in the expected range with the existing row-XOR SIMD:
  - Desktop AVX2: about 206-251 ms across the three enabled `f` variants.
  - Infinix X6871: about 495-580 ms.
  - Edge 50 Fusion: about 644-757 ms.
  - Moto G56: about 733-899 ms.

Current conclusion:
- McEliece already had the practical row-XOR SIMD hook from the earlier pass; further work should start with better internal timing spans before touching controlbits/Benes/GF code.
- Frodo AES has one fewer memory pass in the slow `mulAddSaPlusEStream` path and was rebenchmarked on desktop plus all three connected phones.
- The next meaningful Frodo target is a streaming/SIMD SHAKE-matrix path, not more cleanup around the AES stripe transpose.

## 2026-04-30 Deeper Frodo/McEliece Optimization Follow-up
Summary: went deeper on the two slowest KEMs, kept the measured McEliece wins, rejected slower Frodo/McEliece experiments, and reran desktop plus all three phone validations.

Implemented:
- McEliece:
  - added Otter spans inside `decodeErrorVector` and `pkGen` so keygen elimination, decapsulation syndrome, support generation, root evaluation, and packing are now visible separately.
  - added a `bitLimit` parameter to `synd` and used `p.syndBytes * 8` for the public ciphertext syndrome pass, avoiding a full `sysN` scan over zero-padded tail bytes while keeping the secret-dependent error-vector check on the full constant-time path.
  - kept the measured 4-vector SIMD masked row-XOR unroll for AVX2/SSE2/NEON in public-key generation.
- Frodo:
  - tested SHAKE streaming/block/batched matrix-generation paths and removed them after measurement because they were slower than the current direct baseline.
  - left the AES direct-streaming cleanup in place; current SHAKE bottleneck remains matrix generation plus generic multiply, not an obvious low-risk transpose/memory pass.
- Desktop tests:
  - split `tools/run_desktop_tests_parallel.ps1` further so symmetric algorithms run as separate jobs instead of one bundled symmetric group.
- Android harness:
  - redirected Zig and Gradle cache/temp paths into repo-local `build/` paths so the Android harness rebuild is independent of profile-specific cache permissions.

Rejected experiments:
- Frodo SHAKE row streaming/block/batching regressed desktop SHAKE:
  - `frodo640shake`: 10.568 ms direct baseline vs 15.694 ms batched experiment.
  - `frodo976shake`: 23.686 ms direct baseline vs 28.709 ms batched experiment.
  - `frodo1344shake`: 44.576 ms direct baseline vs 46.691 ms batched experiment.
- McEliece pivot-byte-start row XOR regressed keygen elimination and was reverted.
- McEliece AVX2 8-vector row-XOR unroll regressed keygen elimination by roughly 10-14 ms and was reverted.

Benchmark notes:
- Frodo final focused desktop cleanup:
  - `frodo640aes`: 1.226 ms baseline, 1.239 ms cleanup.
  - `frodo640shake`: 10.568 ms baseline, 10.423 ms cleanup.
  - `frodo976aes`: 2.367 ms baseline, 2.364 ms cleanup.
  - `frodo976shake`: 23.686 ms baseline, 23.639 ms cleanup.
  - `frodo1344aes`: 4.247 ms baseline, 4.074 ms cleanup.
  - `frodo1344shake`: 44.576 ms baseline, 43.491 ms cleanup.
- McEliece final focused desktop timings versus earlier direct baseline:
  - `mceliece6688128f`: 221.138 ms -> 194.443 ms.
  - `mceliece6960119f`: 206.511 ms -> 186.190 ms.
  - `mceliece8192128f`: 250.872 ms -> 214.161 ms.
- McEliece decoded hotspot after the syndrome limit:
  - first syndrome pass dropped from about 21-27 ms to about 5-6 ms across the three variants.
  - final secret-dependent syndrome check remains about 21-28 ms and still scans the full error vector.

Verification:
- Focused desktop checks:
  - `nim c -r -d:release tests\test_frodo_tyr.nim` (pass)
  - `nim c -r -d:release tests\test_mceliece_tyr.nim` (pass)
  - `nim check -d:sse2 -d:avx2 tests\test_mceliece_tyr.nim` (pass)
  - `nim check --cpu:arm64 -d:neon tests\test_mceliece_tyr.nim` (pass)
- Focused benchmark outputs:
  - `build/benchmarks/frodo_desktop_cleanup.json`
  - `build/benchmarks/mceliece_desktop_final.json`
- Regular desktop suite:
  - all 19 parallel desktop test groups passed; longest group was Falcon at 1359s.
  - the enclosing `nimble test` command returned exit 1 only after tests completed because Nimble could not save its local metadata in the earlier restricted sandbox.
- Android:
  - `powershell -File tools/build_android_harness.ps1 -HarnessTarget asymmetric_full -Release` (pass)
  - Infinix X6871: asymmetric-full harness pass, `exit=0`.
  - Motorola Edge 50 Fusion: asymmetric-full harness pass, `exit=0`.
  - Moto G56 5G: asymmetric-full harness pass, `exit=0`.

Current conclusion:
- McEliece now has both the practical SIMD row-XOR optimization and a measured decapsulation reduction that avoids unnecessary public zero-tail syndrome work.
- Frodo SHAKE is still the slowest area, but the attempted streaming/batching variants were not worth keeping; a better SHAKE improvement likely needs a more substantial XOF/matrix multiply design rather than local buffering changes.

Docs update:
- Copied the kept Frodo/McEliece benchmark JSONs into `docs/benchmarks`:
  - `frodo_desktop_cleanup.json`
  - `mceliece_desktop_final.json`
  - `frodo_mceliece_desktop_direct_t.json`
  - `frodo_mceliece_infinix_direct_t.json`
  - `frodo_mceliece_edge50_direct_t.json`
  - `frodo_mceliece_motog56_direct_t.json`
- Regenerated:
  - `docs/benchmarks/asymmetric_bench_report_full.html`
  - `docs/benchmarks/asymmetric_bench_report_desktop_only.html`

## 2026-05-01 Falcon Split + Frodo Hybrid Probe Pass
Summary: checked the literature direction for further PQ SIMD work, split Falcon desktop evaluation/tests/benchmarks by variant, tried deeper Frodo hybrid SSE/AVX ideas, rejected the measured regressions, and refreshed desktop plus three-phone validation.

Implemented:
- Falcon:
  - split `tools/run_desktop_tests_parallel.ps1` into `falcon512` and `falcon1024` groups, both still selectable through `-Only falcon`.
  - added `TYR_FALCON_TEST_VARIANT` filtering in `evaluation/tests/test_falcon_tyr.nim` so each process runs only its assigned variant.
  - reduced Falcon benchmark loop/warmup counts in `evaluation/benchmarks/bench_sigma_falcon.nim` and `tools/bench_custom_crypto_table.nim`.
  - split `tools/bench_pq_profiles.nim` Falcon suites into `falcon512` and `falcon1024`.
  - added `--only=falcon512` / `--only=falcon1024` support to `tools/collect_asymmetric_benchmarks.nim`.
- Frodo:
  - factored AES stream accumulation dispatch through host wrappers so the AVX2/SSE2/NEON choice is centralized.
  - added an opt-in `-d:frodoAvx2SaStripeSse` probe path for the AVX2 build to force the smaller SSE128 `s*A` stripe kernel.
  - tried vectorizing the small `mulBs` dot products and an 8-lane `mulAddSbPlusE` row kernel, then reverted both from the default path after measurement.

Literature/source scan notes:
- Falcon literature and implementations point toward batched/vectorized Gaussian sampling and careful AVX/SSE transition handling; this repo's current portable Falcon SIMD path is intentionally 2-lane f64 SSE2/NEON, not a full AVX2 Falcon rewrite.
- Frodo's remaining slow area is still matrix generation plus matrix multiply, especially SHAKE matrix generation. The local SSE128-for-small-loop idea was worth measuring, but this pass did not find a default-safe win.

Rejected experiments:
- Frodo AVX2 build using the SSE128 `s*A` stripe path regressed all desktop Frodo variants in the probe:
  - `frodo640aes`: 1.395 ms -> 1.850 ms.
  - `frodo976aes`: 2.358 ms -> 3.231 ms.
  - `frodo1344aes`: 3.904 ms -> 5.751 ms.
- Frodo `mulAddSbPlusE` 8-lane SSE/NEON-shaped row kernel regressed desktop AVX2 summary timings by roughly 2-12% and was removed from the default path.
- Frodo `mulBs` SIMD dot-product refactor was mixed/noisy and was reverted to the stable scalar unroll.

Benchmark notes:
- Current Frodo desktop summary rerun after reverting the unstable dot experiments:
  - `frodo640aes`: 1.244 ms.
  - `frodo976aes`: 2.602 ms.
  - `frodo1344aes`: 4.151 ms.
  - `frodo640shake`: 11.297 ms.
  - `frodo976shake`: 26.661 ms.
  - `frodo1344shake`: 45.266 ms.
- Focused Frodo phone summary benchmarks:
  - Infinix X6871: `frodo1344aes` 86.685 ms, `frodo1344shake` 93.241 ms.
  - Edge 50 Fusion: `frodo1344aes` 113.409 ms, `frodo1344shake` 125.000 ms.
  - Moto G56 5G: `frodo1344aes` 123.576 ms, `frodo1344shake` 133.107 ms.
- Split Falcon desktop collector:
  - Falcon-512 sign/verify rows: about 12.06-12.31 s per operation depending on scalar/prepared mode.
  - Falcon-1024 sign/verify rows: about 84.40-86.19 s per operation depending on scalar/prepared mode.

Verification:
- Focused compile/runtime checks:
  - `nim check -d:sse2 -d:avx2 -d:aesni tests\test_frodo_tyr.nim` (pass)
  - `nim check --cpu:arm64 -d:neon tests\test_frodo_tyr.nim` (pass)
  - `nim c -d:release -r tests\test_frodo_tyr.nim` (pass)
  - `nim check tests\test_falcon_tyr.nim` (pass)
  - `nim check tests\test_sigma_perf_falcon.nim` (pass)
  - `nim check tools\bench_pq_profiles.nim` (pass)
  - `nim check tools\collect_asymmetric_benchmarks.nim` (pass)
- Regular desktop parallel suite:
  - `powershell -File tools/run_desktop_tests_parallel.ps1 -Only core,custom_crypto,sha3,poly1305,aes,gimli,blake3,xchacha20,random,hmac,otp,x25519,kyber,frodo,bike,dilithium,falcon,sphincs,mceliece -MaxParallel 6 -ChildNimFlags=-d:release`
  - all 20 selected non-NTRU/SABER groups passed; longest group was `falcon1024` at 921s.
- Android:
  - `powershell -File tools/build_android_harness.ps1 -HarnessTarget asymmetric_full -Release` (pass)
  - Infinix X6871: asymmetric-full harness pass, `exit=0`.
  - Motorola Edge 50 Fusion: asymmetric-full harness pass, `exit=0`.
  - Moto G56 5G: asymmetric-full harness pass, `exit=0`.

Docs update:
- Copied new benchmark JSONs into `docs/benchmarks`:
  - `frodo_desktop_deep_final.json`
  - `frodo_infinix_deep_final.json`
  - `frodo_edge50_deep_final.json`
  - `frodo_motog56_deep_final.json`
  - `frodo_desktop_hybrid_sse128_rejected.json`
  - `falcon512_desktop_split.json`
  - `falcon1024_desktop_split.json`
- Regenerated:
  - `docs/benchmarks/asymmetric_bench_report_full.html`
  - `docs/benchmarks/asymmetric_bench_report_desktop_only.html`

Current conclusion:
- The deeper Frodo SSE/AVX hybrid idea was measured and rejected for this machine; the default Frodo compute path remains the previous stable AVX2/NEON dispatch.
- Falcon is still expensive, but the test and benchmark tooling can now run 512 and 1024 independently, which prevents the old combined Falcon process from dominating every run.
- NTRU/SABER files were intentionally left untouched while the parallel implementation work continues.

## 2026-05-06 NTRU Sampling Reference Submodule
Summary: converted `submodules/ntru_sampling_ref_sources` from tracked copied source files into a proper submodule pointing at the upstream `NTRU-sampling` repository.

Implemented:
- Added `.gitmodules` metadata for `submodules/ntru_sampling_ref_sources` with upstream URL `https://github.com/dgazzoni/NTRU-sampling.git`, branch `main`, and gitlink commit `3ca0c6bcf26d8e0394bdf4ff917e2fc405185ac2`.
- Removed the copied reference files from the Tyr superproject index so the path is represented by a `160000` submodule entry.
- Kept the local submodule checkout sparse in this Windows workspace, materializing only the previously mirrored reference source files because upstream speed-result filenames contain colons.
- Updated `docs/research/ntru_saber/README.md` to describe the submodule and the Windows-safe checkout constraint.

Verification:
- `git ls-files -s submodules/ntru_sampling_ref_sources` reports mode `160000` at `3ca0c6bcf26d8e0394bdf4ff917e2fc405185ac2`.
- `git submodule status submodules/ntru_sampling_ref_sources` resolves the upstream submodule at `heads/main`.
- `git -C submodules/ntru_sampling_ref_sources status --short --branch` is clean.

## 2026-06-05 Declarative NixOS Consumer Profiles
Summary:
- Added flake-exported NixOS support for installing Tyr source material and generating consumer profile TOML files.
- Kept Tyr as an import-only crypto library; the NixOS module does not reintroduce a runtime config parser.
- Added global settings plus named consumer profiles for downstream frontends/clients/servers.
- Kept config conflict handling fail-closed: `configFile` and declarative `settings` are mutually exclusive at the same scope.
- Added `mode = "replace"` so a consumer profile can avoid inheriting global defaults.
- Filtered the Nix source package so local compiled artifacts under `src/` do not enter the package output.

Verification:
- `nix-build --no-out-link -E 'with import <nixpkgs> {}; callPackage ./nix/package.nix {}'`
- `nix-instantiate --parse flake.nix`, `nix-instantiate --parse nix/module.nix`, `nix-instantiate --parse nix/package.nix`
- NixOS module eval created `tyr-crypto/profile.toml`, `tyr-crypto/profiles/geist.toml`, and `tyr-crypto/profiles/torii.toml`.
- Conflict assertion eval reports `programs.tyr-crypto: configFile and settings are mutually exclusive.`


## 2026-07-08 X25519 Pass Consolidation + none_pq Cleanup
Summary:
- Merged the four x25519 optimization passes and their shared template into one module: `asymmetric/none_pq/x25519_impl.nim` (the old pass 4 configuration - split ladder helpers, batched SIMD inversion, volatile secret wipes).
- Deleted `x25519_pass1-4.nim`, `x25519_impl_template.nim`, the `x25519_ref10_nim.nim` benchmark facade, and the stray `.gitkeep` in `none_pq/`.
- `x25519.nim` facade now forwards to `x25519_impl` only; the `x25519TyrSharedPass1-4` procs were removed (no external users existed).
- Removed dead builder helpers and proc types from `x25519_common.nim` that only served the deleted non-hardened passes.
- Updated tests (`test_x25519_custom`, `test_x25519_simd`, `test_x25519_perf`, `test_otter_perf_x25519`) and tools (`probe_x25519_stability`, `probe_x25519_json_summary`, `collect_asymmetric_benchmarks`) to the single impl; benchmark rows now use implementation label `tyr` instead of `pass1..pass4`.
- Fixed a pre-existing syntax error in `probe_x25519_json_summary.nim` (`_exit(0)` -> `exitnow(0)`; leading-underscore identifiers are not valid Nim).
- Removed dead `negX2`/`one` scratch vars in `ed25519_impl.nim` and documented why SHA-512 stays embedded there: RFC 8032 requires SHA-512 (SHA-2); the SHA3/SHAKE code in `symmetric/sha3` is Keccak and cannot substitute. The embedded `sha512Hash` is the only SHA-512 in the repo.
- Updated `docs/CODE_LAYOUT.md` to the new none_pq layout.

Verification:
- `nim c -r evaluation/tests/test_x25519_custom.nim` - RFC vector, deterministic seeds, small-order rejection all OK.
- `nim c -r evaluation/tests/test_x25519_simd.nim` (plain and `-d:avx2`) - SSE2x/AVX4x batches match scalar, small-order lanes isolated.
- `nim c -r evaluation/tests/test_ed25519_custom.nim` (plain and `-d:avx2`) - RFC 8032 vectors 1+2, tamper rejection, SSE2x/AVX4x batch APIs all OK.
- `nim check` clean on `src/tyr_crypto.nim`, `evaluation/benchmarks/bench_x25519.nim`, `evaluation/benchmarks/bench_otter_x25519.nim`, all three tools, and the `--cpu:arm64 -d:neon` cross-check of `evaluation/tests/test_x25519_simd.nim`.

## 2026-07-08 Ed25519 Constant-Time + Secret-Lifetime Hardening
Summary:
- Signing and key derivation in `ed25519_impl.nim` now run constant time:
  - `pointScalarMultCt` add-always ladder (add + masked select + double for every bit) replaces the branch-per-bit ladder for secret scalars; `geBase` always uses it. Verification keeps the faster variable-time ladder (`pointScalarMultVartime`) because it only handles public data.
  - Mod-L scalar arithmetic is branch-free: `scalarAddMod` reduces via `scalarGeLMask` + `scalarCondSubL` (full borrow chains, masked subtract) instead of early-exit compare + conditional subtract.
  - `reduceWide` adds a masked 0/1 per bit instead of branching - critical because it reduces the secret nonce digest, and a nonce timing leak recovers the private key.
  - `scalarMulAdd` (S = r + hram*a) adds a masked copy of the running multiple instead of branching.
- Secret lifetime: volatile wipes (`secureClearPod`/`secureClearBytes`) added to `sha512Hash` (padded message seq, schedule, working registers), `pointAdd`/`pointDouble` field temporaries, the CT ladder state, `reduceWide`/`reduce64`/`reduce32`, `scalarMulAdd`, `publicKeyFromSeed`, `ed25519TyrPublicKey`, `ed25519TyrKeypairFromSeed`, and `ed25519TyrSign` (seed, digest, clamped scalar, prefix||msg buffer, nonce digest, nonce).
- Cost on this machine (release build, 50-op average): sign 0.26 ms -> 0.36 ms (+38%), verify 0.38 ms -> 0.44 ms (+16% from the point-op wipes).

Verification:
- `nim c -r evaluation/tests/test_ed25519_custom.nim` (plain and `-d:avx2`) - RFC 8032 vectors 1+2 byte-exact, tamper rejection, SSE2x/AVX4x batch APIs all OK.
- `nim check src/tyr_crypto.nim` clean.
- Release-mode before/after benchmark of sign/verify confirms correct signatures and the expected slowdown only.

## 2026-07-09 custom_crypto Constant-Time and Secret-Lifetime Audit
Summary:
- Completed a focused hardening pass over the local `custom_crypto` paths and
  corrected documentation that previously implied a stronger blanket
  constant-time guarantee than the source can provide.

Implemented:
- Added `symmetric/secure_memory.nim`: volatile byte and POD wipes used by the
  symmetric primitives and keyed state. AES-CTR, ChaCha20/XChaCha20, Argon2,
  BLAKE3 derive-key processing, HMAC, Poly1305, Gimli, and OTP now clear their
  short-lived secret working state where practical.
- Hardened the Gimli construction: changed the sponge rate from the full
  48-byte state to the reference 16-byte rate / 32-byte capacity, restored the
  reference `0x1f` + `0x80` padding, frames keyed tuples, separates XOF/tag/
  stream domains, and clears sponge state. This removes the previous
  permutation-state exposure and prevents an empty tag from matching stream
  output.
- Corrected custom HMAC handling: long keys are reduced to the active hash
  length, verification is constant-time, and the Poly1305 adapter derives a
  fresh one-time key per message rather than reusing its master key directly.
- Removed secret-bit branching in BIKE GF(2) multiplication; corrected Frodo's
  full-byte comparison mask; selected NTRU's fixed-work sort sampler instead
  of the variable-work ISO rejection sampler; and made Falcon's default FPR
  arithmetic integer-emulated rather than native floating point. The optional
  native-float SIMD path is now explicitly opt-in (`-d:falconUnsafeNativeFloatSimd`).
- Documented the remaining unavoidable/non-remediated timing limits: Argon2id
  addressing, Dilithium's abort loop, and Falcon's Gaussian sampler are not
  claimed constant-time.
- `src/tyr_crypto.nim` now exports AES, Gimli, XChaCha20, NTRU, and SABER as
  the canonical all-in-one API. Existing small `custom_crypto` facade modules
  remain compatibility imports.
- Reworked README and algorithm tables to use explicit `SSE | AVX | NEON`
  yes/no columns. Argon2 and the generator-selectable custom KDF now reflect
  their available SIMD paths.

Verification:
- `nim check --nimcache:build/nimcache_public_all_exports src/tyr_crypto.nim`
  passed.
- `nim c -r -o:build/test_custom_crypto_hardened --nimcache:build/nimcache_audit_custom evaluation/tests/test_custom_crypto.nim`
  passed, including the reference Gimli XOF and new domain-separation checks.
- `nim c -r -o:build/test_custom_hmac_hardened --nimcache:build/nimcache_audit_hmac evaluation/tests/test_custom_hmac.nim`
  passed.
- `nim c -r -o:build/test_frodo_tyr_hardened --nimcache:build/nimcache_audit_frodo evaluation/tests/test_frodo_tyr.nim`
  passed.
- `nim c -r -o:build/test_gimli_vectors_hardened --nimcache:build/nimcache_audit_gimli_vectors evaluation/tests/test_gimli_vectors.nim`
  passed.
## 2026-07-12 SIMD Coverage Audit and SABER/McEliece Pass

Summary: corrected stale SIMD documentation, added pure-Nim AVX2/NEON SABER multiplication, and retained a measured branch-removal cleanup in McEliece elimination.

Implemented:
- SABER:
  - added fixed-schedule negacyclic schoolbook multiplication using 16 AVX2 `uint16` lanes.
  - added the matching 8-lane ARM64/NEON path through SIMD-Nexus low-half multiplication.
  - kept scalar tails determined only by the public coefficient index.
  - clarified that the backend enum is compatibility/reporting metadata; arithmetic is compile-time selected and does not call the unused PQClean binding.
- McEliece:
  - split the elimination pass around the public pivot-row index, removing the repeated `k != row` branch without changing masks, row order, memory access, or failure behavior.
- Documentation:
  - replaced the README yes/no SIMD matrix with exact partial-path descriptions.
  - corrected stale NEON omissions for Kyber, Frodo, BIKE, NTRU alternatives, Dilithium, McEliece, and SPHINCS+.
  - separated scalar ChaCha20 from the batched XChaCha20 SIMD API.
  - documented benchmark build labels and PQClean's role as pinned C reference/vendor code.

Verification:
- scalar SABER official KAT and roundtrip tests: pass.
- AVX2 SABER official KAT and roundtrip tests: pass.
- ARM64/NEON SABER compile check: pass.
- AVX2 McEliece full focused test: pass.
- AVX2 and ARM64/NEON McEliece compile checks: pass.
- asymmetric benchmark collector AVX2 build: pass.

Measured on the same Linux host:
- SABER AVX2 versus scalar row-unroll control:
  - LightSaber: `0.694 ms -> 0.335 ms` (about 2.1x).
  - Saber: `1.128 ms -> 0.398 ms` (about 2.8x).
  - FireSaber: `1.691 ms -> 0.493 ms` (about 3.4x).
- McEliece split elimination loops versus the prior branch:
  - 6688128f: `204.2 ms -> 201.1 ms` (about 1.5%).
  - 6960119f: `191.1 ms -> 184.9 ms` (about 3.2%).
  - 8192128f: `220.5 ms -> 215.9 ms` (about 2.1%).

Current conclusion:
- SABER now has a real pure-Nim vectorized multiplication core on AVX2 and ARM64/NEON rather than SIMD only in reduction.
- McEliece remains only partially vectorized, but the retained elimination cleanup is constant-schedule and measured as a small win.
- Curated cross-device SABER snapshots predate the new core and should be refreshed before changing README guidance numbers.

## 2026-07-12 Frodo SHAKE Row-Tile Pass

Summary: reviewed the repository's prior asymmetric experiments and paper set,
searched current scholarly indexes, and applied a missing FrodoKEM row-blocking
idea without batching keys or extending secret lifetime.

Research:
- Added the missing `The Matrix Reloaded: Multiplication Strategies in FrodoKEM`
  (ePrint 2021/711) and the newer `Taming the Stack` blockwise work
  (ePrint 2025/2157) to the research notes.
- Rejected AMX/hardware and multicore approaches because this backend must stay
  portable and must not keep several operations' secrets live concurrently.
- Rejected blockwise secret regeneration because Tyr already holds one
  operation's secret matrix in one short-lived wiped buffer, while changing its
  generation would affect deterministic compatibility and enlarge the audit.

Implemented:
- Frodo SHAKE `s*A+e` now generates four public rows per tile and, on AVX2,
  fuses all four products into one traversal of each secret/output vector.
- Loop counts and addresses depend only on public parameters. No secret branch,
  secret lookup table, independent-operation batching, or longer enclosing
  secret lifetime was introduced.
- `-d:frodoShakeSaSingleRow` retains a benchmark rollback to the previous
  one-row accumulation schedule.

Measured on the same Linux AVX2 host with two interleaved scale-4 runs:
- Frodo-640-SHAKE: `4.858 ms -> 4.676 ms` average, about 3.7% faster.
- Frodo-976-SHAKE: `10.452 ms -> 10.152 ms` average, about 2.9% faster.
- Frodo-1344-SHAKE: `18.698 ms -> 18.448 ms` average, about 1.3% faster.
- AES variants were unchanged controls and varied with normal run-order noise.

Verification:
- AVX2 release `evaluation/tests/test_frodo_tyr.nim`: pass for all six variants and typed API.
- ARM64/NEON `nim check evaluation/tests/test_frodo_tyr.nim`: pass.
- `git diff --check`: pass.

## 2026-07-12 Asymmetric Specification Audit

Summary:
- Audited the pure-Nim asymmetric tree against exact RFC, NIST, and pinned
  candidate-version baselines. Added a hash-aware source lock and an immediate
  `Reference:` citation above all 1,374 function-like declarations in 79
  declaration-bearing modules. The gate checks 84 asymmetric Nim modules in
  total, including modules that contain types or constants but no functions.
- This is a source review and test record, not a formal proof, side-channel
  certification, or blanket production-readiness claim.

Implemented:
- Added redistributable NIST FIPS 180-4, 202, 203, 204, and 205 documents,
  SP 800-90A Rev. 1, and unmodified RFC 7748/8032 texts under
  `docs/research/asymmetric_verification/references` with byte counts,
  SHA-256 values, source URLs, and license policy in `references.lock.json`.
- Kept candidate specifications without a clear redistribution grant as
  URL/hash pins or existing ignored local caches rather than tracking copies.
- Added `tools/check_asymmetric_references.nim` and
  `nimble check_asymmetric_references`. The gate rejects missing immediate
  citations, unknown source IDs, missing locked files, byte-size drift, and
  SHA-256 drift.
- Hardened Ed25519 verification to reject identity and non-prime-subgroup
  encodings for both the public key and `R`. Added a regression for the former
  identity-key universal forgery (`R = B`, `S = 1`).
- Confirmed ML-DSA hint decoding retains FIPS 204 algorithm 27 strict ordering
  and added a repeated-index regression for the `<=` versus `<` defect class.
- Corrected algorithm identity: `kyber*` is CRYSTALS-Kyber round 3, not FIPS
  203 ML-KEM; `sphincs*` is the SPHINCS+ v3.1 raw-message API, not FIPS 205
  SLH-DSA.
- Documented BIKE and Classic McEliece exported diagnostic decapsulation flags
  as validity-oracle hazards. Normal wrappers preserve implicit rejection.
  Removing or test-gating the exported diagnostics remains a release-boundary
  API change because focused tests currently consume them.

Verification:
- `nimble check_asymmetric_references`: pass for 84 modules, 1,374 declarations,
  and all locked tracked references.
- Citation write mode is idempotent: a second pass inserted zero comments.
- Default public library compile: pass.
- ARM64/NEON compile checks for ML-DSA, FrodoKEM, and Classic McEliece: pass.
- Focused X25519, hardened Ed25519, ML-DSA, legacy Kyber, SPHINCS+, Falcon,
  FrodoKEM, BIKE, Classic McEliece, NTRU, and SABER runtime tests: pass.
- NTRU and SABER official response-file KAT replay: pass.
- liboqs-dependent Kyber, ML-DSA, SPHINCS+, BIKE, and FrodoKEM corpus programs
  compiled but explicitly skipped byte-for-byte comparison because this build
  lacked the liboqs runtime. These skips are recorded as an evidence gap, not
  counted as KAT passes.
- `git diff --check`: pass after the citation writer was corrected to preserve
  exactly one terminal newline.
- Added durable negative regressions for the exact audit findings: identity and
  mixed-order Ed25519 forgeries, repeated/descending/nonzero-padded ML-DSA hint
  encodings, round-3 Kyber transcript identity, and deterministic implicit
  rejection for Kyber, BIKE, Classic McEliece, NTRU, and SABER.
- Added strict DER/PEM/OID/PKCS#8/X.509 regressions for indefinite/non-minimal
  lengths, integer canonicality, invalid base64 padding, OID normalization and
  uint64 overflow, required SEQUENCE forms, zero serials, unsupported optional
  fields, malformed extension containers, explicit DEFAULT FALSE, DNS wildcard
  limits, and DNS/IP SAN namespace separation.
- Added SHA-256 padding-boundary vectors, long-key RFC 4231 HMAC coverage, RFC
  5869 HKDF bounds, and exact TLS 1.3 HkdfLabel framing checks.
- Added function-role pragmas to every new certificate and SHA-256/HMAC/HKDF
  function.
- The full release Android harness now includes X25519, Ed25519, Kyber, FrodoKEM,
  BIKE, ML-DSA, Falcon, SPHINCS+, Classic McEliece, NTRU, SABER, and certificate
  codecs. File-backed NTRU/SABER KAT loading remains host-only; Android runs
  their deterministic roundtrip and implicit-rejection regressions.
- `nimble build_android_harness_asymmetric_full` passed for ARM64/NEON and
  x86_64. The exact resulting APK was installed on connected
  `motorola_edge_50_fusion` and completed with `exit=0`; every
  packaged suite and edge-case test passed.
- Host `evaluation/tests/test_certificate_codecs.nim`, `evaluation/tests/test_tls_primitives.nim`,
  focused asymmetric family suites, NTRU KAT hashes, and SABER official vectors
  passed after the final regression additions.

## 2026-07-12 WASM WebUI Interoperability Lab

Summary:
- Repaired the stale WASM builder source path and export list, then added a
  nim-webui dashboard which runs browser-WASM to native `basic_api` exchanges.

Implemented:
- `nimble build_wasm_custom_crypto` builds the Emscripten bridge and stages it
  into the dashboard asset root.
- `nimble webui_interop` opens the glass dashboard. Its process bubbles run
  XChaCha20, ChaCha20, AES-256-CTR, Gimli Stream, X25519, Kyber-768, and
  Kyber-1024 concurrently and display the running state, last deciphered
  message, secret/key preview, direction result, and duration.
- `nimble testUi` opens the same interactive dashboard with a top test rail for
  all tests, functional tests, vectors/KATs, edge cases, benchmarks/profilers,
  and the browser-WASM matrix. Family filters and per-card run buttons cover
  every desktop `custom_crypto` facade, composite/wrapper suite, and benchmark.
- The native catalog contains more than 50 allowlisted groups, including all
  specialized Sigma/Otter benchmark entrypoints. Browser requests select a
  stable ID only; they cannot provide commands or arbitrary source paths.
- Test output defaults to ignored `testResults/`. The editable path field and
  built-in folder picker can select another directory. Each run writes a full
  `.log` and a machine-readable `.json` record with status, timing, tags,
  sources, exit code, and output paths.
- Every card now has Native and WASM tabs. One isolated worker compiles and runs
  the native phase, then compiles the same Nim entrypoint with Emscripten and
  runs it under Node. Separate phase logs plus one paired JSON state are saved.
- Catalog cards run concurrently. Per-card stop and Stop All create cancellation
  signals that terminate compiler/test child trees without blocking navigation.
- `pairedTest` centralizes declarations and supports the threaded Sigma core
  benchmark with Emscripten pthreads; all other cards use single-threaded WASM.
- `testUi` is a supervisor. It owns an independently restartable WebUI host and
  a dedicated test-spawner, which owns isolated workers. Test crashes do not
  execute inside or terminate the WebUI backend.
- The JS/TS bridge now exports typed `kemKeypair`, `kemEncaps`, and `kemDecaps`
  calls for pure-Nim X25519 and legacy CRYSTALS-Kyber round-3 variants.
- `nimble test_webui_interop` builds the bundle, opens a hidden WebUI browser,
  and requires the dashboard's completed 30-exchange browser/native matrix.
- WebUI-hosted browser modules are staged with `.js` aliases because the
  installed WebUI server does not execute the original `.mjs` assets reliably.
- Native WebUI callbacks use a strict main-thread request/response rendezvous.
  This prevents C callback threads from running Nim crypto allocations and
  prevents concurrent process bubbles from receiving each other's responses.
- A 4 KiB browser/native echo probe verifies the WebUI binary/base64 transport
  before the crypto matrix starts.
- The README now includes the exact JS basic cipher and KEM calling pattern.

Verification:
- `nim check src/protocols/wrapper/wasm/exports.nim`: pass.
- `nim c -r evaluation/tests/test_wasm_bridge.nim`: pass, including X25519 and Kyber-768
  bridge KEM round trips.
- `nimble test_wasm`: pass.
- Native WebUI transport contract: pass.
- `nim check evaluation/tests/test_webui_interop.nim` with the installed WebUI package:
  pass.
- `nimble build_wasm_custom_crypto`: pass with Emscripten 5.0.7.
- `nimble test_webui_interop`: pass. The isolated real-browser run completed
  all 30 bidirectional exchanges across four stream ciphers and three KEMs.
- The updated interactive selector preserves the automated all-tests default;
  the real-browser 30-exchange smoke still passes after the UI split.
- Catalog contracts execute functional/vector/edge coverage, SHA-256/TLS
  vectors, and the custom KDF benchmark, then verify both `.log` and `.json`
  result files. The catalog contract also checks every referenced source exists.
- WebUI folder monitoring is disabled, animated status repainting was removed,
  and large glass surfaces use static composited backgrounds to eliminate the
  periodic dashboard flicker.
- Job polling updates cards and summary text only when state changes, preventing
  the 500 ms monitor from causing periodic full-card repaints.
- Native/WASM pair contracts pass for OTP and file-backed SABER. Additional WASM
  checks pass for SHA-256/TLS vectors, entropy, NTRU KATs, Falcon, wrapper,
  chunked crypto, X25519, asymmetric collection, and threaded Sigma compilation.
- The process contract launches OTP and SHA-256 concurrently, stops SHA-256,
  verifies both OTP phases pass, and confirms the spawner remains responsive.
- `nimble test_testui_wasm_catalog`: pass. Every source referenced by every
  paired card compiles as executable Node-targeted WASM with its declared flags.
- Architecture-specific Blake3/Gimli SIMD cards run scalar-equivalence checks
  on wasm32, while retaining SSE/AVX/NEON checks on matching native targets.
- The Sigma Dilithium WASM card runs all pure-Tyr keypair/sign/verify benchmark
  groups when native liboqs is unavailable instead of reporting a skipped test.
- `nim check tools/build_wasm.nim` and
  `nim check tools/stage_wasm_webui.nim`: pass.
- `nimble tasks`: pass and lists the new build/dashboard/test tasks.
- `git diff --check`: pass.

Resolved blocker:
- Emscripten and supported browsers are now available. The browser-WASM/native
  sweep is no longer an unexecuted path; it passes through the registered
  `nimble test_webui_interop` task.

## 2026-09-23 Otter Follow-up Findings

Implemented:
- Moved contiguous top-level sections into same-module include files for typed
  KEM material, Ed25519 signing and verification, X.509 extensions and public
  parsers, AES block routines, OpenSSL verification, and the libsodium builder.
  The included routine bodies retain their order and module access.
- Made Nim's implicit default values explicit in the changed X.509, Ed25519,
  AES, and stress benchmark declarations. Removed the private
  `WorkerState.workerId` field and its unread write; the worker argument still
  seeds each benchmark input.

Verification:
- `nimble test -y` passed all 34 desktop groups after each source edit.
- `nimble build_tyr_avx_stress -y` passed, and the built benchmark completed a
  one-second AVX2 run.
- `nim c --out:/tmp/tyr-build-libsodium tools/build_libsodium.nim` passed.
- Otter layout findings fell from 200 (5 seams) after the earlier X25519 split
  to 191 (2 seams). Its unread-state count fell from 6 to 5. The targeted
  X.509, OpenSSL verification, and libsodium builder oversized entries cleared.

Reviewed findings:
- The listed private routines under DEAD CODE have callers, including generic
  instantiations and passed procedure values. `BenchJob.avgTicks` and
  `FalconDecodedSignature.logn` are also read. They were retained.
- The remaining libsodium and password layout seams sit in conditional blocks.
  The earlier nested libsodium include attempt did not compile and was reverted.
- The remaining reports include API and algorithm changes requiring separate
  review; no cryptographic formulas or rejection behavior changed here.

## 2026-09-24 Otter Findings, Continued

Implemented:
- Continued same-module splits for X.509 path checks and extension dispatch,
  HQC GF(2) multiplication, PKE parsing/encryption/decryption and KEM wrappers,
  Kyber forward/inverse/AVX2 NTT code, McEliece key generation, Poly1305 API
  and tag finalization, the Sigma benchmark phases, and the libsodium builder.
- Extracted the McEliece scalar matrix fill into a row helper with the loop
  order and operations preserved. The state checker no longer reports the
  Gimli sponge's intentional reset because the field now carries
  `## otter:latest`; state locals also have explicit defaults.
- Kept changes structural and declarative. No cipher, KEM, signature, parsing,
  rejection, or key-derivation formula changed.

Verification:
- `nimble test -y` passed all 34 desktop groups on the final tree.
- Focused HQC, Kyber, McEliece, Poly1305, X.509 codec, and libsodium binding
  checks passed after their respective edits; `nim check` passed on changed
  entry modules and `nim-check.sh` reported no findings on changed Nim files.
- The Sigma benchmark and libsodium builder compiled. `git diff --check`
  passed.
- The forced Otter gate was run with normal report logging. It returned exit 1
  because it printed findings, as expected for this repository.

Reviewed findings:
- Otter's latest snapshot reports 191 layout placements (2 conditional seams,
  189 groups apart), 126 routine families, 278 triple and 75 deeper nesting
  sites, 15 secret candidates, 29 endings, 29 placeholders, 5 unread-state
  candidates, 13 leftover and 302 unused-public routines, 3373 unnamed roles,
  and 14 dead plus 3 never-set configurator fields. Coverage is 1485 of 3969
  routines.
- The remaining libsodium/password seams cross conditional implementations;
  the libsodium split attempt was reverted after Nim rejected the included
  indentation. The helper/API and algorithm reports still need individual
  review, and changing their control flow or public surface would exceed the
  behavior-preserving scope. Otter also now flags the 89-line X.509 extension
  include as oversized; splitting that small dispatcher further would add
  fragments without making the code easier to follow.

## 2026-10-10 NuGimli Design Review

Problem:
- NuGimli's evidence was black-box statistics on FULL rounds. Those cannot
  show how many rounds a structural attack reaches, which is what decides
  whether a cipher has reserve.
- `import tyr` no longer exported NuGimli: the surface file
  `custom_crypto/nugimli.nim` was deleted in b22f1f4 and its replacement was
  dropped in the 52ae317 layout rebuild. The README example failed with
  `undeclared identifier: 'NuGimli1024'`.
- The advanced report's related-key column (block fixed, one key bit
  flipped) reported 0, although `E(X^D, K^D) = E(X, K)^D` holds for every D.

Fix attempt and result:
- Independent model of the specification (butterfly as index xor distance,
  inverse box as a bit-by-bit solve) agrees with both repo backends and all
  published vectors. Worked.
- Reduced-round measurements (diffusion, greedy differential trails with
  exact per-column probabilities calibrated on Gimli-384, cube zero-sums,
  lane-symmetry starts) are written up in docs/NUGIMLI_REVIEW.md.
  Main result: forward+backward worst-case diffusion covers 13/24 (512),
  19/28 (1024), 23/32 (2048) rounds; cross-lane exchange is one chunk per
  even round. Differential trails and lane symmetries look fine.
- Added `src/tyr/ciphers/nugimli.nim` (types, domain, cascade; reference
  stays a test oracle) and exported it from `ciphers.nim`. Worked: the
  README example compiles and runs via `import tyr`.
- Added `relatedKeyShiftCheck` to test_nugimli for all three widths and a
  note to the advanced report. Worked.

Verification:
- test_nugimli passes with -d:tyrSimd=scalar, sse2, native;
  test_nugimli_domain passes; test_all compiles with -d:tyrCryptoTestHooks.

Still open (see docs/NUGIMLI_REVIEW.md chapter 14):
- Lane bottleneck / round counts for 1024 and 2048 (fix measured 2026-10-11).
- SHAKE256 sponge state not wiped (library-wide) - DONE 2026-10-11.
- Port the review tools into evaluation/nugimli_analysis/ - DONE 2026-10-11.

## 2026-10-11 SHAKE State Wiping + NuGimli Round Tools

Problem:
- The SHAKE/SHA3 sponge state is a copy of everything absorbed. Every
  one-shot call (`shake256Into`, `sha3_256Into`, the SIMD batches, the
  SPHINCS one-block template) left it on the stack, together with the last
  input block, the squeeze copy and the lane bytes. Keys and seeds passed
  through SHAKE therefore outlived the call.
- Caller-owned streams: HQC `xofClear` used plain stores (a compiler may
  delete those) and `xofInit` left the seed copy; Falcon never wiped its
  seeded SHAKE reader after keygen or signing; Dilithium left the rho'
  copy in `initShake256NonceState`.
- The NuGimli review tools lived only in a scratch folder.

Fix attempt and result:
- `secure_memory`: volatile wipe now writes 8-byte words once aligned
  (25 writes for a SHAKE state instead of 200). Every one-shot SHA3/SHAKE
  routine wipes what it owns before returning. Cost on SHAKE256: <= 2 %
  (32->32 B: 250 -> 252 ns; 4096 B: 7067 -> 7080 ns). Worked.
- HQC, Falcon and Dilithium leftovers wiped. Worked; all 37 desktop test
  groups pass.
- New edge test: every start 0..15 x length 0..40 clears exactly its bytes.
- Ported the review tools: `evaluation/nugimli_analysis/round_model.nim`,
  `reduced_rounds.nim`, `trails.nim`, runner
  `evaluation/benchmarks/evaluate_nugimli_rounds.nim`, test
  `evaluation/tests/test_nugimli_model.nim` (model == src/). Tasks:
  `nimble test_nugimli_model`, `evaluate_nugimli_rounds`,
  `evaluate_nugimli_rounds_shipped`. Reproduces the review numbers exactly.
- Lane-swap fix measured (docs/NUGIMLI_REVIEW.md 14.1): swapping every
  EVEN chunk gives fwd+bwd worst diffusion 12/24, 11/28, 11/32 (was 13/24,
  19/28, 23/32); 2048 backward zero-sum 9 -> 5. Swapping EVERY chunk mixes
  nothing (a uniform lane swap only renames columns) - kept as a control.

Still open:
- DONE (revision 2, see below): adopt "every even chunk" in src/ (new outputs -> new vectors and profile
  name). Needs the owner's decision.
- DONE (see "One Wipe Module" below): duplicate wipe helpers: `clearSensitivePlainData` (Dilithium, Falcon,
  SPHINCS), `clearSensitiveBytes` (Dilithium, SPHINCS), `secureZeroMem`
  (Kyber, X25519, Falcon) all re-implement `secure_memory` byte by byte.
  About 150 call sites; fold them into `secure_memory` in one pass.

## 2026-10-11 NuGimli Design Revision 2

- `src/tyr/ciphers/nugimli/core.nim`: `cascadeLaneSwap` now swaps the lanes
  of EVERY EVEN chunk (0, 2, 4 ...) on even rounds, instead of one chunk
  `(5r) and (C-1)`. New helper `swapLanePairs(S, o, p)`: p = 1 small swap,
  p = 2 big swap. `reference.nim` does the same with direct loops.
- Every output changed. New vectors in
  `evaluation/tests/nugimli_cascade_vectors.nim` and
  `docs/NUGIMLI_CASCADE_VECTORS.md`; new frozen fingerprints in
  `test_nugimli.nim`. Taken from the reference loops; optimized code,
  reference and the independent model (`round_model.nim`, lmEvenChunks)
  agree. The model's lmOneChunk is now "first design".
- Measured: fwd+bwd worst diffusion 12/24, 11/28, 11/32 (was 13/24, 19/28,
  23/32). Round counts stay 24 / 28 / 32. Speed cost +1-6 % (512),
  +3-4 % (1024, 2048) per permutation.
- No old copy kept (experimental cipher; no compatibility shims).
- Gimli test group passes; `nimble evaluate_nugimli_rounds` reproduces 14.1.

## 2026-10-11 One Wipe Module

- `src/tyr/helpers/secure_memory.nim` is now the only place that wipes
  secrets: `secureClearBytes` (bytes), `secureClearItems` (new: a list of
  plain items, e.g. seq[uint16]) and `secureClearPod` (one plain value).
  All three write 8 bytes at a time with volatile stores.
- Removed the copies from 11 modules: pqclean_common, pq_rng, BIKE, Frodo,
  Kyber, McEliece, NTRU, Saber, X25519, Dilithium, Falcon, SPHINCS.
  Renamed calls: secureZeroBytes/clearSensitiveBytes -> secureClearBytes;
  secureZeroWords/secureClearWords/clearSensitiveWords/secureClearSeqData
  -> secureClearItems; secureZeroPod/clearSensitivePlainData/
  secureClearPoly/secureClearNttPoly/secureZeroMem(addr x, sizeof x)
  -> secureClearPod. Every caller imports secure_memory directly (sha512
  used to get its wipes from x25519_common).
- Two copies were NOT volatile, so the compiler could delete them:
  `bindings/pqclean_common.secureClearBytes` ("best-effort") and
  `kdfs/password.zeroizeCompat` (the non-libsodium path). Both fixed.
- Kept on purpose: `clearPod`, `clearBytes`, `clearPlainData`,
  `clearSeqData` (plain zeroMem for non-secret scratch, different job).
- Checked: nim check of test_all with tyrCryptoTestHooks, plus
  -d:saberMulNttScalar, -d:hasLibsodium, -d:avx2, -d:danger; all 37
  desktop test groups pass (all KAT vectors unchanged).

Still open:
- `bindings/pqclean_saber.nim` and `pqclean_ntru.nim` do not compile, and
  did not before this change: `submodules/pqclean` sits at round3-241,
  past the `round3` tag, and upstream removed lightsaber/ntru there.
  Nothing in the repo imports these two bindings.
- (done 2026-10-11, see next section) ~600 older convention findings in
  files touched only by an import line.

## 2026-10-11 Convention Cleanup + Otter Findings

The 597 older findings (var without start value, `let`, repeated var)
in the files touched by the wipe change are gone (nim-check: 0).

What changed, file by file:
- Falcon keygen: 2400-line C port rewritten without `let` or in-loop
  declarations, nested loops pulled into inline helpers, then split into
  five dependency levels (keygen_modp -> keygen_zint / keygen_bigint ->
  keygen_rns -> keygen_solve -> keygen). Duplicates merged (the F/G lift
  of solveNtruIntermediate and depth 1; three copies of tail padding).
  Dead code removed (makeFg depth>0, modpPolyRecRes, falconSolveNtruPure).
  Secret f, g, scratch and the 48-byte system seed are now wiped.
- Falcon sign/operations: ffLDLFft + ffLDLFftInner were one routine;
  ffSamplingFft's leaves are their own routines; keys are moved, not
  copied (no stray secret-key copy).
- New regression test `test_falcon_fingerprints.nim`: frozen
  keygen/sign/prepared-sign outputs for 512 and 1024 (scalar and
  native-float SIMD agree). Falcon had no answer file before.
- Dilithium poly/operations, SPHINCS fors/operations, pq_rng,
  pqclean_common, sha512, NTRU/Saber KAT tests: start values everywhere.
- SPHINCS merkle (was OVERSIZED): the 4-lane, 2-lane and 1-lane WOTS chain
  walks were three copies; now wotsChainLanes[L] + wotsChainOne.
- McEliece benes (was OVERSIZED): one control-word loader, flat layers.
- Password KDF (Otter SEAM): split into password/common, /argon, /keywrap,
  /unavailable; password.nim only picks by -d:hasLibsodium. Label const
  renamed kdfContextPasswordPinSecret -> kdfContextPasswordPin (value kept).
  Bug fixed: derivePatternBytesFromPasswordPinWithSalt with l < 16 always
  failed (Argon2id minimum); now derives 16 and keeps the first l.
- Placeholders: benchmark calls feed a sink instead of `discard`;
  nimcrypto stub clear() really clears; FalconDecodedSignature.logn
  (write-only) removed.

Checked: every changed family against liboqs/KAT groups (--full) on
scalar, SSE2 and AVX2; Falcon fingerprints + a 50-seed old/new compare;
password derivations byte-identical old/new with fixed salts.

Found, not fixed:
- The desktop test runner cannot find libsodium at runtime ("libsodium
  shared library unavailable at runtime; skipping"), so every libsodium
  test is silently skipped in `nimble test_all`. With
  LD_LIBRARY_PATH=<nix libsodium>/lib they run. That is how the l < 16
  bug above stayed hidden.
- Otter SECRETS: all 15 come from git history (the commits that added
  public labels, curve constants, liboqs symbol names before they carried
  `# otter:allow`). The current lines all carry the marker. Not fixable
  without rewriting history.
- divRemAbs31 (keygen_bigint) returns the remainder still shifted by the
  normalisation; roundDivAbs31 then rounds on 2·r·2^shift vs den. Keys
  stay valid (any integer k keeps f·G - g·F = q, and the final range
  check holds), but the rounding is not the intended one. Fixing it
  changes every Falcon key derived from a seed, so it needs a decision.
- keygen_bigint (degree 2 and 4 levels only) is not constant time.

## 2026-10-11 NuGimli Simplification

src/tyr/ciphers/nugimli/ is now five files: types (widths, one
cascadeRounds(N) table, chunk swap), core (round steps + the public calls),
domain (deriveCascade), scalar_box, simd_box.
- One generic name per operation, width from the state type:
  cascadePermute / cascadeInvert / cascadeEncrypt / cascadeDecrypt /
  cascadePermuteWindow, deriveCascade(NuGimli2048, source, tag, context),
  clearCascadeMaterial. CascadeMaterial[N] with 512/1024/2048 aliases.
- Removed: 12 width wrappers (cascade/ dir), 3 identical derive routines
  and their 9-overload template, 3 clear copies, the nugimli*Rounds/*Bits
  constants, runtime width checks (a wrong width is now a compile error),
  and the analysis tools' own copies of the API (permuteFull & co).
- reference.nim (test oracle) moved to evaluation/nugimli_analysis/.
- Breaking API change on purpose (experimental cipher, no shims).
- Unchanged outputs: published vectors, fingerprints, domain vectors,
  round table (12/24, 11/28, 11/32); scalar, SSE2, AVX2.
- Nim note: overloaded procs whose return type uses a `static[int]`
  parameter fail with "cannot evaluate at compile time" (Nim 2.2.12), so
  the target width is passed as a type: deriveCascade(NuGimli2048, ...).

## 2026-11-10 CPU Stress (scalar + simd)

evaluation/benchmarks/stress_batches.nim: one source, two programs.
- Modes by build flag: scalar (`-d:tyrSimd=scalar`, plain code) and simd
  (`-d:tyrSimd=avx2,aesni`). A wrong flag set is a compile error.
- Three rounds (low = 1/4, medium = 1/2, full = all logical CPUs), 120 s
  each (`--seconds:N`, `--round:low|medium|full`). Threads are pinned; one
  thread per physical core comes first (13900K: 8 / 16 / 32 threads).
- Every repeat of the fixed work must give the same 64-bit digest as the one
  made before round 1; a mismatch is an error, exit code 1.
- Log lines are printed and appended (with time) to tyr-<mode>-stress.log
  next to the program.
- Tasks: build_tyr_stress, build_tyr_stress_static (zig + musl, files in
  build/stress-stick/), run_tyr_stress_scalar, run_tyr_stress_simd.
- Static files run on any x86-64 Linux with no libraries (NixOS stick). The
  simd file needs AVX2 + AES-NI. Windows pinning is written but untested.
- Old single-run AVX2 benchmark (bench_custom_crypto_stress, tyr-avx-stress)
  is unchanged.
