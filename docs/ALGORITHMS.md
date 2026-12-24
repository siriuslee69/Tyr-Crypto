# Algorithm Reference

## Table of Contents

1. [Symmetric Primitives](#symmetric-primitives)
2. [Key Encapsulation Mechanisms (KEMs)](#key-encapsulation-mechanisms-kems)
3. [Signature Schemes](#signature-schemes)
4. [Key Agreement](#key-agreement)
5. [Constant-Time & Side-Channel Notes](#constant-time--side-channel-notes)
6. [Threshold / Security Comparison](#threshold--security-comparison)

---

## Symmetric Primitives

All symmetric primitives are **pure Nim** implementations under `src/tyr/ciphers/`, `src/tyr/hashes/`, `src/tyr/macs/` and `src/tyr/kdfs/`.

| Primitive | Block / Rate | Digest | SSE | AVX | NEON | Notes |
|-----------|-------------|--------|-----|-----|------|-------|
| **BLAKE3** | 1024-bit state | 256-bit (extendable) | yes | yes | yes | Keyed/derive-key modes, XOF |
| **SHA3-224/256/384/512** | 1600-bit sponge | 224/256/384/512 | yes | yes | yes | FIPS 202 |
| **SHAKE128/256** | 1600-bit sponge | arbitrary | yes | yes | yes | XOF |
| **Keccak-1600 c=1024** (`keccakXof512`) | 1600-bit sponge (`r=72 B, c=128 B`) | arbitrary | scalar | scalar | scalar | Tyr's non-NIST 512-bit-collision XOF (`0x1f` domain) |
| **Gimli** | 384-bit sponge | arbitrary | yes | yes | yes | Lightweight sponge |
| **NuGimli Cascade** *(EXPERIMENTAL)* | 512/1024/2048-bit permutation + sponge | arbitrary | yes | yes | yes | Wide Gimli permutation + forward-only sponge XOF/stream/MAC; no independent cryptanalysis (see `docs/NUGIMLI_REVIEW.md`, `docs/research/nugimli_sponge_evaluation.md`) |
| **ChaCha20** | 512-bit block | stream | yes | yes | yes | Four-block SSE2/NEON and eight-block AVX2 canonical APIs; scalar tails |
| **XChaCha20** | 512-bit block | stream | yes | yes | yes | Same SIMD core after HChaCha20 derives the 192-bit-nonce subkey |
| **Poly1305** | 16-byte blocks | 128-bit tag | yes | yes | yes | RFC 8439 MAC |
| **AES-CTR** | 128-bit block | stream | yes | yes | yes | Constant-time core plus SIMD XOR path |
| **HMAC** | — | variable | no | no | no | Generic over BLAKE3/SHA3/Gimli |
| **Argon2id/i** | 1024 KB blocks | variable | yes | yes | yes | Memory-hard KDF (RFC 9106) |
| **Custom KDF** | tail-indexed xor rounds | variable | yes | yes | yes | Generator-dependent; mixing loop is scalar |

---

## Key Encapsulation Mechanisms (KEMs)

### ML-KEM (FIPS 203)

**Files:** `src/tyr/kems/mlkem.nim`, `src/tyr/kems/mlkem/`

| Variant | NIST Level | PK bytes | SK bytes | CT bytes | Shared Secret |
|---------|-----------|----------|----------|----------|---------------|
| ML-KEM-512 | 1 | 800 | 1,632 | 768 | 32 |
| ML-KEM-768 | 3 | 1,184 | 2,400 | 1,088 | 32 |
| ML-KEM-1024 | 5 | 1,568 | 3,168 | 1,568 | 32 |
| mlkem2048 *(Tyr's own, k=8)* | — | 3,104 | 6,240 | 2,976 | 32 |
| mlkem4096 *(Tyr's own, k=16)* | — | 6,176 | 12,384 | 6,304 | 32 |

- **Larger sets:** `mlkem2048` and `mlkem4096` are Tyr's own (outside `mlkemStandard`, not FIPS 203); see [docs/research/larger_kems.md](research/larger_kems.md) for failure rates, `beta`, and timings. `-d:mlkemMaxK=4` caps array sizes to the FIPS 203 sets.

- **Security foundation:** Module-LWE
- **NTT:** Scalar + optional SSE2/AVX2
- **Decaps:** Fujisaki-Okamoto transform with constant-time re-encryption check
- **KAT validated:** Against the liboqs / PQClean ML-KEM known-answer hashes (record 0, all three sizes)
- **FIPS 203 checks:** public keys holding a number >= q are refused (section 7.2); secret keys whose stored H(ek) does not match are refused (section 7.3)
- **History:** Tyr implemented round-3 CRYSTALS-Kyber until 2026-10-16. Same sizes, different shared secrets:

  ```
  step                Kyber round 3                 ML-KEM (now)
  ──────────────────  ────────────────────────────  ──────────────────────
  keygen seed         G(d)                          G(d || k)
  encaps m            H(m) first                    m as-is
  shared key          KDF(K' || H(ct))              K'
  bad ciphertext      KDF(z || H(ct))               SHAKE256(z || ct)
  ```

### X-Wing (hybrid)

**Files:** `src/tyr/kems/xwing.nim`, `src/tyr/kems/xwing/`

| Variant | NIST Level | PK bytes | SK bytes | CT bytes | Shared Secret |
|---------|-----------|----------|----------|----------|---------------|
| xwing768 | 3 (ML-KEM-768) + X25519 | 1,216 | 32 | 1,120 | 32 |

```
sk (32) --SHAKE256--> [ d 32 | z 32 ] -> ML-KEM-768 keypair
                      [ sX 32       ] -> X25519 keypair
pk = pkM (1184) | pkX (32)          ct = ctM (1088) | ctX (32)
ss = SHA3-256( ssM | ssX | ctX | pkX | 5c 2e 2f 2f 5e 5c )
```

- **Specification:** draft-connolly-cfrg-xwing-kem-11 (2026-09-23), an Internet-Draft, not yet an RFC
- **KAT validated:** all three Appendix C vectors, copied into `evaluation/tests/xwing_vectors.txt`
- **When to use it:** to interoperate with other X-Wing software. Inside Bifrost, enabling the ML-KEM-768 and X25519 slots already gives a hybrid, mixed by Bifrost's own key schedule (not byte-compatible with X-Wing)
- **Malformed input:** a tampered ML-KEM part gives a wrong, random-looking secret (implicit rejection); a small-order X25519 part raises `ValueError`, which depends only on public bytes

### FrodoKEM

**Files:** `src/tyr/kems/frodo.nim`, `src/tyr/kems/frodo/`

| Variant | NIST Level | PK bytes | SK bytes | CT bytes | Shared Secret |
|---------|-----------|----------|----------|----------|---------------|
| Frodo-640-AES | 1 | 9,616 | 19,888 | 9,720 | 16 |
| Frodo-640-SHAKE | 1 | 9,616 | 19,888 | 9,720 | 16 |
| Frodo-976-AES | 3 | 15,632 | 31,296 | 15,744 | 24 |
| Frodo-976-SHAKE | 3 | 15,632 | 31,296 | 15,744 | 24 |
| Frodo-1344-AES | 5 | 21,520 | 43,088 | 21,632 | 32 |
| Frodo-1344-SHAKE | 5 | 21,520 | 43,088 | 21,632 | 32 |
| Frodo-2688-AES *(Tyr's own)* | — | 43,024 | 86,096 | 43,136 | 32 |
| Frodo-2688-SHAKE *(Tyr's own)* | — | 43,024 | 86,096 | 43,136 | 32 |
| Frodo-5376-AES *(Tyr's own)* | — | 86,032 | 172,112 | 86,144 | 32 |
| Frodo-5376-SHAKE *(Tyr's own)* | — | 86,032 | 172,112 | 86,144 | 32 |
| Frodo-2688-S512-AES *(Tyr's own, nbar=16)* | — | 86,048 | 172,192 | 86,528 | 64 |
| Frodo-2688-S512-SHAKE *(Tyr's own, nbar=16)* | — | 86,048 | 172,192 | 86,528 | 64 |
| Frodo-5376-S512-AES *(Tyr's own, nbar=16)* | — | 172,064 | 344,224 | 172,544 | 64 |
| Frodo-5376-S512-SHAKE *(Tyr's own, nbar=16)* | — | 172,064 | 344,224 | 172,544 | 64 |

- **Larger sets:** `frodo2688*`, `frodo5376*`, and the 512-bit-secret `frodo*s512*` sets (`nbar=16, B=2`, `c=1024` Keccak XOF, 32-byte AES-256 / SHAKE256 `seedA`) are Tyr's own (outside `frodoStandard`, not part of the FrodoKEM standard); see [docs/research/larger_kems.md](research/larger_kems.md).

- **Security foundation:** Standard LWE (no structured lattice)
- **Largest bandwidth** of all KEMs here, but **most conservative** hardness assumption
- **Matrix generation:** AES-128 and SHAKE-128 rows are generated on demand; the default path never materializes the full `n x n` matrix
- **SIMD:** SSE2/AVX2 for 16-bit multiply-low helpers
- **Native AES:** `-d:aesni` plus the compiler AES target flag selects Tyr's intrinsic core; this stays separate from AVX2 because they are distinct CPU capabilities
- **External AES:** OpenSSL probing is disabled unless `-d:hasOpenSSL3`; normal builds remain Tyr/Nim native
- **Optimization reference:** Bos et al., *Frodo: Take off the ring! Practical, Quantum-Secure Key Exchange from LWE* ([local CC BY 4.0 PDF](research/pq_non_ntru_saber/papers/2016-0659_frodo_take_off_the_ring.pdf), [IACR ePrint 2016/659](https://eprint.iacr.org/2016/659))
- **Research manifest:** Checksums, source URLs, and redistribution notes are recorded in [the non-NTRU/SABER research index](research/pq_non_ntru_saber/README.md) and [license notes](research/pq_non_ntru_saber/LICENSES.md)

### BIKE

**Files:** `src/tyr/kems/bike.nim`, `src/tyr/kems/bike/`

| Variant | NIST Level | PK bytes | SK bytes | CT bytes | Shared Secret |
|---------|-----------|----------|----------|----------|---------------|
| BIKE-L1 | 1 | 1,540 | 4,958 | 1,572 | 32 |

- **Security foundation:** QC-MDPC codes
- **Decoder:** Constant-time black-gray decoder (BGF)
- **GF(2) multiplication:** Karatsuba down to 64-bit words; those by integer multiplication with gaps (no table, no mask) + 128-bit word helpers

### HQC

**Files:** `src/tyr/kems/hqc.nim`, `src/tyr/kems/hqc/`

| Variant | NIST Level | PK bytes | SK bytes | CT bytes | Shared Secret |
|---------|-----------|----------|----------|----------|---------------|
| HQC-1 | 1 | 2,241 | 32 | 4,433 | 32 |
| HQC-3 | 3 | 4,514 | 32 | 8,978 | 32 |
| HQC-5 | 5 | 7,237 | 32 | 14,421 | 32 |

- **Security foundation:** Syndrome decoding of quasi-cyclic Hamming codes — the same family of hard problems as BIKE and Classic McEliece, and unrelated to every lattice assumption above
- **Specification:** the 2026-10-12 version (reference implementation v5.1.1). NIST picked HQC in March 2025 as the backup KEM it intends to standardise beside ML-KEM; the standard itself is not published yet. Keys and ciphertexts are NOT interchangeable with the 2025-08-22 version (Tyr before 2026-12-24, older liboqs) nor with the still older `HQC-128/192/256`
- **Secret key:** the 32-byte seed itself; decapsulation regrows the rest from it
- **Error correction:** Reed-Solomon over GF(2^8) wrapped around a duplicated Reed-Muller RM(1,7) code, decoded with a fast Hadamard transform and a try-every-position search over the message bytes
- **GF(2) multiplication:** Karatsuba down to 16 words, then a masked schoolbook product, all in one flat scratch buffer so no recursion level allocates
- **Sampling:** Key generation uses unbiased rejection sampling; encryption uses the fixed-cost sampler of [ePrint 2021/1631](https://eprint.iacr.org/2021/1631), because that one runs on attacker-influenced data
- **Decaps:** Fujisaki-Okamoto transform with implicit rejection — a bad ciphertext yields a different but equally normal-looking secret rather than an error
- **KAT validated:** All 300 published known-answer records (100 per parameter set) reproduce byte for byte; run `nimble test_hqc_kat_full`

### NTRU

**Files:** `src/tyr/kems/ntru.nim`, `src/tyr/kems/ntru/`

| Variant | NIST Level | PK bytes | SK bytes | CT bytes | Shared Secret |
|---------|-----------|----------|----------|----------|---------------|
| NTRU-HPS-2048-509 | 1 | 699 | 935 | 699 | 32 |
| NTRU-HPS-2048-677 | 3 | 930 | 1,234 | 930 | 32 |
| NTRU-HPS-4096-821 | 5 | 1,230 | 1,590 | 1,230 | 32 |
| NTRU-HRSS-701 | 3 | 1,138 | 1,450 | 1,138 | 32 |
| NTRU-HPS-4096-1229 | 5+ (Round 3) | 1,842 | 2,366 | 1,842 | 32 |

- **Security foundation:** NTRU (ring LWE variant)
- **Polynomial mul:** AVX2 uses 16-lane cyclic rows and SSE2/NEON use 8-lane rows automatically; scalar builds use Toom-4 + 2-level Karatsuba (K2)
- **Measured selection:** Local AVX2 roundtrip A/B improved about 8-13% over K2 across all four variants
- **Sampling:** The variable-work ISO rejection sampler is not selected; the
  fixed-work sort sampler is the default
- **KAT validated:** NIST DRBG replay + liboqs/PQClean hash

### SABER

**Files:** `src/tyr/kems/saber.nim`, `src/tyr/kems/saber/`

| Variant | NIST Level | PK bytes | SK bytes | CT bytes | Shared Secret |
|---------|-----------|----------|----------|----------|---------------|
| LightSaber | 1 | 672 | 1,568 | 736 | 32 |
| Saber | 3 | 992 | 2,304 | 1,088 | 32 |
| FireSaber | 5 | 1,312 | 3,040 | 1,472 | 32 |
| Saber-8 *(Tyr's own, l=8)* | — | 2,592 | 5,984 | 2,752 | 32 |
| Saber-16 *(Tyr's own, l=16)* | — | 5,664 | 12,384 | 5,824 | 32 |

- **Larger sets:** `saber8` and `saber16` are Tyr's own (outside `saberStandard`); see [docs/research/larger_kems.md](research/larger_kems.md). `-d:saberMaxRank=2..4` caps stack-only arrays for constrained targets (`iot.toml` uses `2`).

- **Security foundation:** Module-LWR (learning with rounding)
- **Polynomial mul:** Scalar temp/reduce schoolbook; AVX2 uses 16 coefficient lanes and NEON uses 8 coefficient lanes for fixed-schedule negacyclic schoolbook multiplication
- **SSE2:** Reduction-only SIMD; it does not vectorize the multiplication core
- **Backend label:** `saberClean` / `saberAvx2` is compatibility/reporting metadata; arithmetic is compile-time selected and does not dispatch to PQClean at runtime
- **Decaps:** Constant-time FO with cmov

### Classic McEliece

**Files:** `src/tyr/kems/mceliece.nim`, `src/tyr/kems/mceliece/`

| Variant | NIST Level | PK bytes | SK bytes | CT bytes | Shared Secret |
|---------|-----------|----------|----------|----------|---------------|
| mceliece-6688128f | 5 | 524,928 | 13,892 | 224 | 32 |
| mceliece-6960119f | 5 | 524,928 | 13,948 | 226 | 32 |
| mceliece-8192128f | 5 | 1,357,576 | 14,468 | 240 | 32 |

- **Security foundation:** Goppa code-based cryptography
- **Largest public keys** (~0.5–1.3 MB) but **smallest ciphertexts** of any PQ KEM
- **Key generation** is the bottleneck (Goppa code selection)
- **SIMD:** AVX2 matrix fill plus AVX2/SSE2/NEON masked row XOR during key generation; root evaluation in decoding uses 8 AVX2 or 4 SSE2/NEON lanes
- **Optimized:** 64×64 bit-matrix transpose, masked row XOR, public syndrome bit limit
- **⚠ 2026 key-recovery attacks:** ePrint [2026/1630](https://eprint.iacr.org/2026/1630) (Ghoshal-Ishai-Jain-Sun) and follow-ups [2026/1747](https://eprint.iacr.org/2026/1747), [2026/1984](https://eprint.iacr.org/2026/1984) recover the secret Goppa code from the public key at an estimated ~2^99..2^148 bit operations instead of ~2^256 (not run at full size, not peer reviewed). The attack targets the math, so Tyr's optimizations neither cause nor prevent it. The [BSI note of 29 Sep 2026](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.pdf) advises against new deployments: use McEliece only in a hybrid, and prefer ML-KEM or FrodoKEM. Compiling the module prints a warning (silence with `-d:tyrMcElieceAttackAcknowledged`).

---

## Signature Schemes

### Dilithium (ML-DSA)

**Files:** `src/tyr/signatures/dilithium.nim`, `src/tyr/signatures/dilithium/`

| Variant | NIST Level | PK bytes | SK bytes | Signature bytes |
|---------|-----------|----------|----------|-----------------|
| ML-DSA-44 (Dilithium2) | 2 | 1,312 | 2,560 | 2,420 |
| ML-DSA-65 (Dilithium3) | 3 | 1,952 | 4,032 | 3,309 |
| ML-DSA-87 (Dilithium5) | 5 | 2,592 | 4,896 | 4,627 |

- **Security foundation:** Module-LWE / Module-SIS (Fiat-Shamir with aborts)
- **NTT:** Scalar + optional SSE2/AVX2 coefficient lanes
- **SIMD:** Add/sub/shift/pointwise accumulation batched via SIMD-Nexus
- **⚠️ Known timing caveat:** Rejection loop iteration count varies with secret key — see [Constant-Time Notes](#constant-time--side-channel-notes)
- **KAT validated:** liboqs and local KAT vectors

### Falcon

**Files:** `src/tyr/signatures/falcon.nim`, `src/tyr/signatures/falcon/`

| Variant | NIST Level | PK bytes | SK bytes | Signature bytes |
|---------|-----------|----------|----------|-----------------|
| Falcon-512 | 1 | 897 | 1,281 | 752 |
| Falcon-1024 | 5 | 1,793 | 2,305 | 1,462 |

- **Security foundation:** NTRU lattice (GPV framework)
- **Smallest signature + key sizes** of all PQ signatures
- **Gaussian sampling** is inherently variable-time
- **SIMD:** The optional two-lane native-float FalconFpr helper covers FFT and keygen norm loops, but requires the explicit `-d:falconUnsafeNativeFloatSimd` timing tradeoff
- **Backends:** The portable integer-emulated scalar backend is the default; `falconSimd` is available only in an explicit unsafe native-float build
- **Current benchmark profile:** Local post-fix release measurements are about `51 ms` keygen / `2.37 ms` sign / `0.020 ms` verify for Falcon-512 and `322 ms` / `5.19 ms` / `0.041 ms` for Falcon-1024
- **Keygen fix:** Degree-8 and degree-16 NTRU reduction now uses the reference-shaped FFT/NTT path instead of repeated exact big-integer matrix solves

### SPHINCS+

**Files:** `src/tyr/signatures/sphincs.nim`, `src/tyr/signatures/sphincs/`

| Variant | NIST Level | PK bytes | SK bytes | Signature bytes |
|---------|-----------|----------|----------|-----------------|
| SPHINCS+-SHAKE-128f-simple | 1 | 32 | 64 | 17,088 |

- **Security foundation:** Stateless hash-based (XMSS + FORS)
- **Largest signature size** (~17 KB) but **smallest keys** (32/64 bytes)
- **No rejection sampling** — fully deterministic, no secret-dependent branches
- **SIMD:** SSE2/NEON two-way and AVX2 four-way SHAKE/WOTS batching
- **Optimized:** Fixed one-block SHAKE fast paths plus batched WOTS/Merkle work

---

## Key Agreement

### X25519

**Files:** `src/tyr/kems/x25519.nim`, `src/tyr/kems/x25519/`

| Parameter | Value |
|-----------|-------|
| Key bytes | 32 |
| Shared secret | 32 |
| Security level | 128-bit (Curve25519) |

- **Ladder:** Montgomery ladder, branch-free using `feCswap`
- **SIMD:** SSE2/NEON 2× batches, AVX2 4× batches
- **Constant-time:** Yes — fully audited
- **5 passes:** Competing arithmetic optimization strategies; pass 4 is the default

---

## Approximate Speed Ranking

Sorted by encaps/decaps or sign/verify cycles on a desktop Skylake-class CPU (release build, no SIMD bias):

### KEMs (fastest → slowest per keypair+encaps+decaps)

```
ML-KEM-512      ~0.05 ms  │  PK: 800 B   CT: 768 B    Level 1
NTRU 509      ~2.5  ms  │  PK: 699 B   CT: 699 B    Level 1
SABER         ~0.15 ms  │  PK: 672 B   CT: 736 B    Level 1
BIKE-L1       ~16   ms  │  PK: 1.5 KB  CT: 1.5 KB   Level 1
Frodo-640     ~8.0  ms  │  PK: 9.4 KB  CT: 9.5 KB   Level 1
HQC-1         ~11   ms  │  PK: 2.2 KB  CT: 4.3 KB   Level 1
McEliece      ~40   ms  │  PK: ~0.5 MB CT: 224 B    Level 3 (keygen dominates)
HQC-5         ~84   ms  │  PK: 7.1 KB  CT: 14 KB    Level 5
```

### Signatures (current local profile)

```
Dilithium-44  keygen ~0.08 ms   sign ~0.19 ms   verify ~0.09 ms    │  curated fast balanced profile
Falcon-512    keygen ~51 ms     sign ~2.37 ms   verify ~0.020 ms   │  post-fix local release run
Falcon-1024   keygen ~322 ms    sign ~5.19 ms   verify ~0.041 ms   │  post-fix local release run
SPHINCS+      combined sign+verify ~20.9 ms                         │  curated snapshot is not phase-split
```

---

## Constant-Time & Side-Channel Notes

This is an implementation review, not a formal side-channel proof. “Reviewed”
means the current path was inspected for obvious secret-dependent branches and
table lookups; it does not make a pure-Nim implementation suitable for every
co-resident or microarchitectural threat model. Public lengths, parameter sets,
and malformed-input rejection can still change runtime.

| Algorithm | Status | Notes |
|-----------|--------|-------|
| X25519 / Ed25519 | reviewed | Branch-free ladder/scalar path; transient secrets use volatile wiping helpers |
| ChaCha20 / Poly1305 | reviewed | Word-level arithmetic; Poly1305 keys are wiped after use |
| BLAKE3 / SHA3 / Gimli | reviewed | Permutation paths do not branch on secret contents; Gimli uses a 16-byte-rate sponge with separate XOF/tag/stream domains |
| NuGimli Cascade | reviewed and measured | Fixed loop bounds and public schedules; no secret-indexed lookup or secret-dependent branch. Fixed/random first- and second-order Welch timing tests passed for 512/1024/2048 encrypt, decrypt, and tagged derivation paths |
| AES-CTR | reviewed by default | The default S-box path is constant-time; `-d:unsafeFastAes` deliberately enables unsafe secret-indexed lookup tables |
| HMAC | reviewed | Constant-time verification; long keys are reduced correctly; the Poly1305 adapter derives a distinct one-time key per message |
| Custom KDF | reviewed | Memory schedule is driven by public parameters; selected generators determine available SIMD paths |
| Argon2i | reviewed with algorithm caveat | Data-independent addressing, but use only the standard parameter constraints |
| **Argon2id** | **not constant-time by design** | Later passes use data-dependent memory addressing; this is part of Argon2id's tradeoff, not a suitable primitive for a strict CT claim |
| ML-KEM / SABER / Frodo | reviewed | FO checks use masks; no newly identified secret-dependent branch in the reviewed KEM paths |
| NTRU | reviewed with sampler caveat | The default is fixed-work sort sampling; do not re-enable the ISO rejection sampler for secret material |
| BIKE | reviewed and traced | No secret-dependent branch or memory address in decapsulation under gcc and clang on x86-64, except that a stored key is well formed (`nimble evaluate_secret_branches`) |
| HQC | reviewed and traced, with key-sampler caveat | Same trace: only the NUMBER of draws the key sampler threw away shows, in key generation and in decapsulation (which regrows the key); the reference implementation shows the same |
| ECDSA P-256 | reviewed, traced and timed | Signing, public key and ECDH take the same time for every scalar; the trace shows only that the key is in range and that a nonce candidate was dropped (once in 2^32) |
| RSA signing | blinded | The bigint underneath is variable-time, so every private operation works on a freshly randomised base and exponent; a key file without its CRT numbers gets the randomised base only |
| McEliece / SPHINCS+ | reviewed | Masked helpers / deterministic hash-based paths; not formally verified |
| **Dilithium signing** | **not constant-time** | Fiat-Shamir-with-aborts rejection count remains observable; do not use where signing timing is attacker-observable |
| **Falcon signing/keygen** | **not constant-time** | Gaussian sampling is variable-time; default FPR code avoids native floating point, but this does not make the scheme CT |

---

## Key Size / Bandwidth Comparison

```
KEM public key sizes (smallest → largest):

NTRU 509        699 B
SABER           672 B   (LightSaber)
ML-KEM-512        800 B
BIKE-L1       1,540 B
HQC-1         2,241 B
NTRU 677        930 B
Frodo-640     9,616 B
McEliece      ~525 KB

Signature public key + signature sizes (smallest → largest combined):

Falcon-512      897 + 752   = 1,649 B    │ smallest PQC sig
Dilithium-44  1,312 + 2,420 = 3,732 B
SPHINCS+         32 + 17,088 = 17,120 B  │ smallest PK
```

---

## Research & Reference Documents

- `docs/research/pq_non_ntru_saber/README.md` — Paper index for ML-KEM, Dilithium, Falcon, Frodo, BIKE, McEliece, SPHINCS+
- `docs/research/pq_non_ntru_saber/papers/2021-1631_secure_sampling_constant_weight_words.pdf` — Sendrier, the fixed-cost constant-weight sampler HQC uses during encryption
- `docs/research/ntru_saber/README.md` — Paper index for NTRU and SABER, optimization history, benchmark tables
- `docs/benchmarks/` — Curated benchmark JSON snapshots (desktop + 3 phones)
- `agents/PROGRESS.md` — Full implementation history: what was implemented, bugs found/fixed, performance changes
