# Larger Key Exchanges (2x and 4x Lattice Sizes)

╭⟢ 1. Plain-language definitions 🌊
├⟢ 2. Checking the estimator against published papers 🐦‍🔥
├⟢ 3. Chosen parameters and why each was picked 🍣
├⟢ 4. Sizes and measured speed ⟡
├⟢ 5. What this buys and what it does NOT buy ❧
╰⟢ 6. How to run and verify 🌿

---

## ╭⟢ 1. Plain-language definitions 🌊

A lattice key exchange hides a secret by adding small random numbers ("noise") to a large linear equation.

- **Def. 1 (dimension / rank):** how wide the equation is. Doubling the dimension makes the lattice problem much harder for known attacks, at the cost of larger keys, larger ciphertexts, and more work.
- **Def. 2 (failure rate):** the chance that the receiver decodes a different secret than the sender, even with no attacker on the line. Decryption succeeds when the sum of many small noise products stays below a fixed threshold:

```text
  sum of noise products  ──▶  |sum| < threshold ?  ──yes──▶  same shared secret
                                                   ──no───▶  decryption failure
```

  If a failure happens too often, an attacker can send many crafted ciphertexts, watch which ones fail, and recover the secret key. Every larger set here is therefore required to fail **no more often** than the official top set of its family.
- **Def. 3 (primal core-SVP `beta`):** the block size needed by the standard lattice-reduction attack (BKZ-`beta`). The Frodo, ML-KEM, and SABER papers turn `beta` into comparison scores: `0.292 x beta` (classical) and `0.265 x beta` (quantum). These scores compare lattice hardness between parameter sets; they are not the total security level of the whole KEM (see section 5).

**Why the noise must shrink when the dimension grows.** Doubling or quadrupling the rank adds two or four times as many noise terms into every decoded number. Keeping the old noise distribution makes the sum spill past the threshold far too often:

```text
  naive scaling (keeping the official top set's noise)     failure rate (too high!)
  ───────────────────────────────────────────────────────  ────────────────────────
  Frodo-5376  with Frodo-1344's noise (sigma = 1.429)      2^-64.8   (vs 2^-252.5)
  ML-KEM k=16 with ML-KEM-1024's noise (eta = 2, du = 11)  2^-43.3   (vs 2^-175.2)
  Saber  l=16 with FireSaber's noise (mu = 6, eP = 10)     2^-39.2   (vs 2^-165.3)
```

Shrinking the noise (or widening one rounding step) brings the failure rate back below the official top set's, while the much larger dimension still roughly doubles (`2x`) or quadruples (`4x`) `beta`.

---

## ╭⟢ 2. Checking the estimator against published papers 🐦‍🔥

`tools/kem_params.nim` computes the exact error distribution by discrete convolution (dropping tail probabilities below `1e-100`) and searches for the cheapest primal-attack block size `beta`. Before picking any new set, it is checked against the published numbers of all nine official sets:

```text
  official set       failure (tool)   failure (paper)    beta (tool)   beta (paper)
  ─────────────────  ───────────────  ─────────────────  ────────────  ────────────
  FrodoKEM-640       2^-138.7         2^-138.7            487          -
  FrodoKEM-976       2^-199.6         2^-199.6            708          -
  FrodoKEM-1344      2^-252.5         2^-252.5            934          -
  ML-KEM-512         2^-139.1         2^-139              406          406
  ML-KEM-768         2^-165.2         2^-164              624          623
  ML-KEM-1024        2^-175.2         2^-174.8            874          873
  LightSaber         2^-120.4         2^-120              405          406
  Saber              2^-136.2         2^-136              649          650
  FireSaber          2^-165.3         2^-165              891          890
```

Every official failure rate matches within 1.2 bits and every `beta` within 1 block size.

---

## ╭⟢ 3. Chosen parameters and why each was picked 🍣

Rule used for every custom set:

1. Keep the modulus `q`, polynomial degree `n` (`256` for ML-KEM and SABER), matrix width `nbar = 8` (Frodo), and the 256-bit shared secret unchanged.
2. Double (`2x`) and quadruple (`4x`) the lattice dimension relative to the family's official top set.
3. Change the noise width and rounding width only as far as needed to get a failure rate at or below the official top set's.

`NTRU-HPS-4096-1229` is the only official set in this group (NIST Round-3 NTRU submission; validated against the liboqs KAT hash in `submodules/liboqs/tests/KATs/kem/kats.json`). Every other larger set is **Tyr's own** and has no external standard or third-party KAT vectors.

```text
  Tyr variant        status     parameters vs top official set                failure    beta   class.  quant.
  ─────────────────  ─────────  ────────────────────────────────────────────  ─────────  ─────  ──────  ──────
  frodo1344{aes,     official   n=1344, q=2^16, B=4, sigma=1.429 (7 entries)  2^-252.5     934     273     248
    shake}
  frodo2688{aes,     Tyr's own  n=2688 (2x), sigma=1.20 (6 entries)           2^-261.2   2,020     590     535
    shake}
  frodo5376{aes,     Tyr's own  n=5376 (4x), sigma=1.00 (5 entries)           2^-275.0   4,261   1,244   1,129
    shake}
  frodo2688s512      Tyr's own  n=2688, nbar=16, B=2, sigma=2.00, 64 B ss,    2^-525.2   2,232     652     591
    {aes,shake}                 c=1024 Keccak XOF, 32 B seedA (AES-256/SHAKE256)
  frodo5376s512      Tyr's own  n=5376, nbar=16, B=2, sigma=1.60, 64 B ss,    2^-657.0   4,640   1,355   1,230
    {aes,shake}                 c=1024 Keccak XOF, 32 B seedA (AES-256/SHAKE256)

  ntruHps4096821     official   n=821,  q=4096, weight=510                    0 (exact)      -       -       -
  ntruHps40961229    official   n=1229, q=4096, weight=510 (NIST Round 3)     0 (exact)      -       -       -

  mlkem1024          official   k=4,  eta=2/2, du=11, dv=5                    2^-175.2     874     255     232
  mlkem2048          Tyr's own  k=8  (2x), eta=1/1, du=11, dv=5               2^-307.2   1,761     514     467
  mlkem4096          Tyr's own  k=16 (4x), eta=1/1, du=12 (no loss), dv=5     2^-215.6   3,785   1,105   1,003

  fireSaber          official   l=4,  mu=6, eT=6, eP=10                       2^-165.3     891     260     236
  saber8             Tyr's own  l=8  (2x), mu=2, eT=6, eP=10                  2^-251.8   1,811     529     480
  saber16            Tyr's own  l=16 (4x), mu=4, eT=6, eP=11                  2^-230.5   3,802   1,110   1,008
```

### Reasoning per family

- **FrodoKEM (`frodo2688aes`, `frodo2688shake`, `frodo5376aes`, `frodo5376shake`):**
  - At `n = 2688`, `sigma = 1.25` gives `2^-222.6` (worse than 1344's `2^-252.5`), while `sigma = 1.20` gives `2^-261.2` with a 6-entry CDF table `[10893, 26289, 31722, 32679, 32763, 32767]`.
  - At `n = 5376`, `sigma = 1.05` gives `2^-226.6`, while `sigma = 1.00` gives `2^-275.0` with a 5-entry CDF table `[13072, 28929, 32468, 32758, 32767]`.
  - Everything else (`q = 2^16`, `nbar = 8`, `B = 4`, SHAKE-256 XOF, 16-byte `seedA`, 32-byte shared secret) stays identical to FrodoKEM-1344.
  - **512-bit-secret sets (`frodo2688s512aes`, `frodo2688s512shake`, `frodo5376s512aes`, `frodo5376s512shake`):** raising `B` alone at `q = 2^16` halves the decoding threshold per bit (`B = 8` -> 128, unusable). Raising `nbar` to `16` with `B = 2` encodes `2 x 16 x 16 = 512` bits (`64` bytes) while quadrupling the threshold to `8192`. That permits wider noise (`sigma = 2.00` at `n = 2688`, `sigma = 1.60` at `n = 5376`), giving both failure rates below `2^-512` (`2^-525.2` and `2^-657.0`) and stronger `beta` (`2,232` and `4,640`). To avoid SHAKE256's 256-bit sponge capacity cap (`c = 512`), these sets use Tyr's `c = 1024` Keccak-f[1600] XOF (`keccakXof512`, `r = 72` B, `0x1f` domain) for FO hashing/sampling and a 32-byte `seedA` (`fmgAes256` / `fmgShake256`).
  - `frodoStandard` in `src/tyr/kems/frodo/params.nim` marks `{frodo640aes .. frodo1344shake}`.

- **NTRU (`ntruHps40961229`):**
  - Official NIST Round-3 parameter set (`n = 1229`, `q = 4096`, HPS weight `510`).
  - NTRU-HPS has deterministic zero decryption failure when keys and ciphertexts are well-formed.
  - Pure-Nim cyclic polynomial multiplication already uses `p.n` at run time in AVX2 (16-lane), SSE2/NEON (8-lane), and scalar Toom-4 + K2; raising `ntruMaxN` from `821` to `1229` enables it across all backends and matches the published liboqs KAT hash (`89fee43b0809...`).

- **ML-KEM (`mlkem2048`, `mlkem4096`):**
  - At `k = 8`, keeping `eta = 2/2` fails at `2^-89.0` (unusable). Shrinking to `eta1 = eta2 = 1` (centered binomial `B_1`, values in `{-1, 0, 1}`) while keeping `du = 11, dv = 5` drops the failure rate to `2^-307.2` with `beta = 1,761`.
  - At `k = 16`, `eta = 1/1` with `du = 11, dv = 5` still fails at `2^-155.3` (worse than ML-KEM-1024's `2^-175.2`), and even `dv = 6` only reaches `2^-164.8`. Removing the rounding loss on `u` (`du = 12`, plain 12-bit encoding mod `q = 3329`, matching `ByteEncode_12`/`ByteDecode_12`) with `dv = 5` drops the failure rate to `2^-215.6` with `beta = 3,785`.
  - Matrix `A` is streamed one row (`PolyVec`) at a time in `indcpaKeypairInto` and `indcpaEncInto`, keeping stack use small even when `mlkemMaxK = 16`. Constrained builds can still shrink `PolyVec` with `-d:mlkemMaxK=4`.
  - `mlkemStandard` in `src/tyr/kems/mlkem/params.nim` marks `{mlkem512 .. mlkem1024}`.

- **SABER (`saber8`, `saber16`):**
  - At `l = 8`, keeping `eP = 10, eT = 6` (exact same packing format as FireSaber) and shrinking the secret noise from `mu = 6` to `mu = 2` (`B_1`, values in `{-1, 0, 1}`) gives failure rate `2^-251.8` (`beta = 1,811`). (`mu = 4` only gives `2^-124.9`.)
  - At `l = 16`, keeping `eP = 10` cannot beat FireSaber's `2^-165.3` even at `mu = 2` (`2^-125.4`), because the `q -> p` rounding noise `2^(13-10) = 8` dominates. Raising `eP` from `10` to `11` halves the rounding step to `2^(13-11) = 4`, allowing `mu = 4` (`B_2`) with `eT = 6`: failure rate `2^-230.5` and `beta = 3,802`.
  - When `saberMaxRank > 4` (now default `16`), Saber places the `l x l` matrix `A` and its XOF scratch buffer on the heap; builds with `-d:saberMaxRank=2..4` (such as `configs/iot.toml`) stay stack-only with zero heap allocations.
  - `saberStandard` in `src/tyr/kems/saber/params.nim` marks `{lightSaber .. fireSaber}`.

---

## ╭⟢ 4. Sizes and measured speed ⟡

Measured on one core (median of 3–31 rounds after warm-up, `-d:release`, `evaluation/benchmarks/bench_larger_kems.nim`).

### Native build (AVX2 + AES-NI)

```text
  variant               keygen      encaps      decaps       total       pk       sk      ct
  ──────────────────  ──────────  ──────────  ──────────  ──────────  ───────  ───────  ──────
  frodo1344aes          0.702 ms     1.17 ms     1.14 ms     3.01 ms   21,520   43,088  21,632
  frodo2688aes           2.57 ms     4.26 ms     4.22 ms    11.04 ms   43,024   86,096  43,136
  frodo5376aes          11.01 ms    19.21 ms    19.25 ms    49.46 ms   86,032  172,112  86,144
  frodo1344shake         6.28 ms     6.28 ms     6.23 ms    18.79 ms   21,520   43,088  21,632
  frodo2688shake        24.56 ms    24.50 ms    24.50 ms    73.56 ms   43,024   86,096  43,136
  frodo5376shake        97.41 ms    98.44 ms    100.1 ms    296.0 ms   86,032  172,112  86,144
  frodo2688s512aes       4.36 ms     6.51 ms     6.28 ms    17.15 ms   86,048  172,192  86,528
  frodo5376s512aes      17.36 ms    24.93 ms    24.56 ms    66.85 ms  172,064  344,224 172,544
  frodo2688s512shake    30.53 ms    31.31 ms    30.93 ms    92.78 ms   86,048  172,192  86,528
  frodo5376s512shake   122.20 ms   123.00 ms   123.00 ms    368.1 ms  172,064  344,224 172,544

  ntruhps4096821         1.27 ms    0.322 ms    0.126 ms     1.71 ms    1,230    1,590   1,230
  ntruhps40961229        2.59 ms    0.714 ms    0.222 ms     3.53 ms    1,842    2,366   1,842

  mlkem1024             0.039 ms    0.037 ms    0.043 ms    0.119 ms    1,568    3,168   1,568
  mlkem2048             0.122 ms    0.119 ms    0.129 ms    0.370 ms    3,104    6,240   2,976
  mlkem4096             0.433 ms    0.428 ms    0.452 ms     1.31 ms    6,176   12,384   6,304

  firesaber             0.067 ms    0.078 ms    0.092 ms    0.237 ms    1,312    3,040   1,472
  saber8                0.229 ms    0.255 ms    0.277 ms    0.761 ms    2,592    5,984   2,752
  saber16               0.866 ms    0.924 ms    0.956 ms     2.75 ms    5,664   12,384   5,824
```

### Plain scalar build (`-d:tyrSimd=scalar -d:tyrNoCpuWays`)

```text
  variant               keygen      encaps      decaps       total
  ──────────────────  ──────────  ──────────  ──────────  ──────────
  frodo1344aes          22.54 ms    23.14 ms    23.01 ms    68.68 ms
  frodo2688aes          88.81 ms    90.77 ms    90.96 ms    270.5 ms
  frodo5376aes          354.9 ms    362.9 ms    364.0 ms   1081.9 ms
  frodo1344shake        15.46 ms     6.42 ms     6.35 ms    28.23 ms
  frodo2688shake        60.94 ms    25.15 ms    25.09 ms    111.2 ms
  frodo5376shake        242.1 ms    100.1 ms    99.99 ms    442.2 ms
  frodo2688s512aes      136.2 ms    138.4 ms    138.4 ms    413.0 ms
  frodo5376s512aes      542.1 ms    549.9 ms    550.6 ms   1642.6 ms
  frodo2688s512shake    103.1 ms    32.10 ms    31.92 ms    167.1 ms
  frodo5376s512shake    415.4 ms    125.6 ms    125.3 ms    666.2 ms

  ntruhps4096821         1.77 ms    0.366 ms    0.230 ms     2.36 ms
  ntruhps40961229        4.11 ms    0.816 ms    0.553 ms     5.48 ms

  mlkem1024             0.053 ms    0.052 ms    0.064 ms    0.169 ms
  mlkem2048             0.156 ms    0.151 ms    0.172 ms    0.479 ms
  mlkem4096             0.517 ms    0.512 ms    0.566 ms     1.59 ms

  firesaber             0.052 ms    0.067 ms    0.065 ms    0.184 ms
  saber8                0.174 ms    0.220 ms    0.203 ms    0.597 ms
  saber16               0.656 ms    0.798 ms    0.715 ms     2.17 ms
```

---

## ╭⟢ 5. What this buys and what it does NOT buy ❧

- **What it buys:** large extra margin against future improvements in lattice-reduction algorithms (for instance, if the cost exponent in `0.292 x beta` drops sharply, `beta = 1,761..4,261` stays far above `2^256`).
- **What it does NOT buy:** for the 256-bit-secret sets, overall security remains bounded at 256 bits by the shared secret and SHA3-256 / SHAKE-256. The `frodo*s512*` sets lift the shared secret, decryption-failure bound (`< 2^-512`), FO sponge (`c = 1024`), and lattice core-SVP (`>= 591` quantum bits) to a 512-bit target, while public `seedA` stays 256 bits (`32` bytes) to match AES-256's key size. End-to-end session security still depends on downstream symmetric ciphers, MACs, and KDFs.
- **No external interoperability (except NTRU-1229):** only `ntruHps40961229` is an official parameter set with an independent reference and KAT corpus. The Frodo-2688/5376, ML-KEM-2048/4096, and Saber-8/16 sets are Tyr-specific; both endpoints must run matching Tyr parameters.
- **No third-party cryptanalysis:** these custom parameter sets were checked with the standard primal-attack core-SVP model and exact convolution failure rate in `tools/kem_params.nim`, not by a published independent paper (e.g., hybrid/dual sparse-secret attacks on small `eta = 1` / `mu = 2` secrets). At rank `k = 8` (`n = 2048`) and `k = 16` (`n = 4096`), ternary secrets still have huge entropy (`> 3000` and `> 6000` bits), which is well past combinatorial/MITM attacks, but formal review does not exist.

---

## ╭⟢ 6. How to run and verify 🌿

```sh
# 1. Recompute the failure-rate and core-SVP tables
nim c -r -d:release tools/kem_params.nim

# 2. Run roundtrip, tamper, rank-cap, and pinned-vector tests (native and scalar)
nim c -r -d:release evaluation/tests/test_frodo_large.nim
nim c -r -d:release evaluation/tests/test_ntru_tyr.nim
nim c -r -d:release evaluation/tests/test_mlkem_large.nim
nim c -r -d:release evaluation/tests/test_saber_large.nim

# 3. Re-measure timings
nim c -r -d:release evaluation/benchmarks/bench_larger_kems.nim
```
