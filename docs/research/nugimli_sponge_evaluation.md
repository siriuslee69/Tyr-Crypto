# NuGimli Sponge & Wide-Margin Symmetric Evaluation

Evaluation date: 2026-12-24. Companion to [docs/NUGIMLI_REVIEW.md](../NUGIMLI_REVIEW.md) and [docs/research/larger_kems.md](larger_kems.md).
Reproducible harness: `evaluation/statistics/stat_wide_primitives.nim` (uses `Otter-RepoEvaluation`).

---

## 1. Verdict: Does NuGimli fit as a wider-margin cipher + hash?

| Question | Answer |
|---|---|
| Does sponge mode improve on Even-Mansour NuGimli? | **Yes, decisively.** Forward-only sponge mode eliminates the 7-10x slow 32-pass inverse box (`cascadeInvert`), removes the built-in Even-Mansour related-key identity `E(X^D, K^D) = E(X, K)^D`, and provides XOF/hashing, keyed MACs, and nonce-based stream encryption with 32/64-byte keys. |
| Does it beat Gimli-384's generic sponge capacity? | **Yes.** Gimli-384 has `c = 256` bits (128-bit generic collision) and published full-round distinguishers. NuGimli-512/1024/2048 sponges provide `c = 384 / 512 / 1024` bits (`192 / 256 / 512`-bit generic collision). |
| Does it beat Keccak-f[1600] (`c = 1024`) for production use? | **No — keep NuGimli experimental.** At the same `c = 1024` capacity, `keccakXof512` (FIPS 202 Keccak-f[1600] permutation, `r = 72 B, c = 128 B`) is **~4.8x faster** (`309 MiB/s` vs `64.5 MiB/s`) and backed by 15+ years of independent public cryptanalysis. NuGimli has zero published external cryptanalysis. |
| Where could NuGimli-Sponge make sense later? | Only as an **opt-in experimental / defense-in-depth secondary overlay** (e.g., XORed beside a standard primitive like XChaCha20 / AES-256 / SHA3), never as a sole production primitive until independent MILP/SAT trail and division-property analysis exists. |

---

## 2. Sponge Geometry (`src/tyr/ciphers/nugimli/sponge.nim`)

| Width | State `b` | Rate `r` | Capacity `c` | Generic collision | Keyed capacity | Rounds |
|---|---:|---:|---:|---:|---:|---:|
| `Gimli-384` (ref) | 384 b (48 B) | 128 b (16 B) | 256 b (32 B) | 128 b | 256 b | 24 |
| `NuGimli-512` | 512 b (64 B) | 128 b (16 B) | 384 b (48 B) | 192 b | 384 b | 24 |
| `NuGimli-1024` | 1024 b (128 B) | 512 b (64 B) | 512 b (64 B) | 256 b | 512 b | 28 |
| `NuGimli-2048` | 2048 b (256 B) | 1024 b (128 B) | 1024 b (128 B) | 512 b | 1024 b | 32 |
| `Keccak-1600 c=1024` | 1600 b (200 B) | 576 b (72 B) | 1024 b (128 B) | 512 b | 1024 b | 24 |

Direct SIMD chunk loads/stores (`simd_box.nim`) and unchecked butterfly swaps (`core.nim`, preserving 100% bit-for-bit vectors and model parity) reduced raw forward permutation latency by **2.7x–4.8x**:

| Permutation | Before (`NUGIMLI_REVIEW.md` §14.1) | Now (`-d:release`, native) | Speedup |
|---|---:|---:|---:|
| `cascadePermute` 512 | ~1,075 ns | **395 ns** | 2.7x |
| `cascadePermute` 1024 | ~3,275 ns | **797 ns** | 4.1x |
| `cascadePermute` 2048 | ~8,460 ns | **1,782 ns** | 4.7x |

---

## 3. Otter NIST SP 800-22 Statistical & Stochastic Measurements

Measured with `evaluation/statistics/stat_wide_primitives.nim` (`-d:release`, native AVX2+AES-NI):

### 3.1 Multi-Sequence Pass-Proportion Campaign (40 x 65,536-bit streams, 11 core tests = 440 sub-tests each, alpha = 0.01)

| Primitive | Failures / Total | Observed rate | 3-sigma acceptance band | Pass |
|---|---:|---:|---|---|
| Gimli-384 sponge | 7 / 440 | 0.0159 | [0.0000, 0.0242] | true |
| SHAKE256 | 8 / 440 | 0.0182 | [0.0000, 0.0242] | true |
| Keccak-1600 c=1024 | 6 / 440 | 0.0136 | [0.0000, 0.0242] | true |
| NuGimli-512 sponge | 8 / 440 | 0.0182 | [0.0000, 0.0242] | true |
| NuGimli-1024 sponge | 3 / 440 | 0.0068 | [0.0000, 0.0242] | true |
| NuGimli-2048 sponge | 4 / 440 | 0.0091 | [0.0000, 0.0242] | true |

- `Frodo-2688-S512-AES` shared-secret stream (512 encapsulations = 262,144 bits): **11/11 core tests passed** (`min p = 0.1572`).
- **Full 56-sub-test `nistSuiteFromBytes` (1,000,000-bit streams, after Otter `c33a54d`):**
  Earlier runs hit a bug in `Otter-RepoEvaluation/src/protocols/evaluation/templates.nim` (`overlapProbabilities` used plain Poisson instead of SP 800-22 Rev. 1a's compound Poisson / Hamano-Kanazawa probabilities, causing `p = 0.0000` on every stream including `SHAKE256`). With Otter fixed (`c33a54d`), re-running all 12 one-megabit streams yields **7 dips across 672 sub-tests (`0.0104`, vs expected `0.0100` at `alpha = 0.01`)**:
  - `56/56`: `SHAKE256` (`min p = 0.0110`), `NuGimli-512` stream & 1-bit diff, `NuGimli-1024` XOF & stream, `NuGimli-2048` XOF & 1-bit diff.
  - `55/56`: `Gimli-384` XOF (`0.0082`), `Keccak-1600 c=1024` (`0.0094`), `NuGimli-512` XOF (`0.0017`), `NuGimli-1024` 1-bit diff (`0.0007`).
  - `53/56`: `NuGimli-2048` stream (`0.0040` and `0.0045` on two correlated long-ones-run tests, plus `0.0050` on `non_overlapping_m9_t15`).

### 3.2 Reduced-Round Statistical Saturation (131,072 bits, 11 core tests)

| Width (full rounds) | r=1 | r=2 | r=3 | r=4 | r=5 | r=6 | r=8 | full |
|---|---|---|---|---|---|---|---|---|
| NuGimli-512 (24r) | 11/11 | 11/11 | 11/11 | 11/11 | 11/11 | 11/11 | 11/11 | 11/11 |
| NuGimli-1024 (28r) | 6/11 | 11/11 | 11/11 | 11/11 | 11/11 | 11/11 | 11/11 | 11/11 |
| NuGimli-2048 (32r) | 4/11 | 7/11 | 10/11 | 11/11 | 5/11 | 11/11 | 11/11 | 11/11 |

Notice how `NuGimli-2048` still shows a 5-round statistical dip (from the 4-round butterfly period returning half-mixed chunks), then saturates from round 6 onward — reinforcing that statistical tests alone saturate very early (~6 of 32 rounds), while structural metrics (`evaluate_nugimli_rounds --shipped`: rev. 2 fwd+bwd full diffusion `12/24`, `11/28`, `11/32`; zero-sums `6/5`) give the real reduced-round picture.

### 3.3 Fixed-vs-Random Welch Timing Leakage (8,000 samples/class, `|t| < 4.5`)

| Operation | Fixed ns | Random ns | First t | Second t | Max `|t|` | Pass |
|---|---:|---:|---:|---:|---:|---|
| Keccak-1600 c=1024 (512B->64B) | 1,783.0 | 1,784.7 | -1.115 | 0.368 | 1.115 | true |
| NuGimli-512 stream (512B) | 15,666.6 | 15,663.4 | 0.660 | 2.107 | 2.107 | true |
| NuGimli-1024 stream (512B) | 8,729.2 | 8,714.4 | 0.949 | 1.001 | 1.001 | true |
| NuGimli-2048 stream (512B) | 9,599.4 | 9,593.4 | 1.360 | 1.154 | 1.360 | true |

### 3.4 Throughput Comparison (4 KiB payload, Otter `compareAlgorithmsStable`)

| Algorithm | Median ns | ns/byte | MiB/s |
|---|---:|---:|---:|
| XChaCha20 (stream) | 1,127 | 0.28 | 3,466.1 |
| AES-256-CTR (stream) | 1,298 | 0.32 | 3,009.4 |
| BLAKE3 (hash -> 64B) | 2,804 | 0.68 | 1,393.1 |
| SHAKE256 (XOF -> 64B) | 7,174 | 1.75 | 544.5 |
| Keccak-1600 c=1024 (XOF -> 64B) | 12,630 | 3.08 | 309.3 |
| Gimli-384 sponge (stream) | 17,817 | 4.35 | 219.2 |
| NuGimli-1024 sponge (stream) | 57,143 | 13.95 | 68.4 |
| NuGimli-2048 XOF (-> 64B) | 60,560 | 14.79 | 64.5 |
| NuGimli-2048 sponge (stream) | 63,012 | 15.38 | 62.0 |
| NuGimli-512 sponge (stream) | 107,765 | 26.31 | 36.3 |

---

## 4. What statistical tests do NOT prove

Passing NIST SP 800-22 (even across 40 sequences) rules out gross bias, repeat, or diffusion defects; it is **not** a cryptographic security proof. Even 6-round NuGimli passes all 11 core NIST tests. Real confidence in NuGimli requires external cryptanalytic review (MILP/SAT differential and linear bounds, division-property integral bounds, and sponge inner-collision analysis).
