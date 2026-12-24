# To do

What is still to do in this repo. Rules: Agent-Conventions/WORKFLOW.md, section 8.
An item that is done is removed here and named in PROGRESS.md.

- [ ] Teaching project: this repo has an item in ../Vegvisir-TeachingPlan/plan/repos/Backbone.md (T1: the libsodium builder file is missing).
  why: no message in Eris can be sealed until it exists.
  start: read ../Vegvisir-TeachingPlan/plan/STATUS.md, then the file above
  done when: that file holds no item for this repo.
  needs: nobody
  plan: ../Vegvisir-TeachingPlan/README.md, "How to use this repo".

- [ ] P-256 signing and ECDH leak the bit length of the secret scalar through timing (found 2026-12-24).
  why: `scalarMulSecret` runs 256 steps, but while the running point is still "infinity" the steps are cheap, and the bigint shortens with leading zeros. Each leading zero bit of the nonce makes a signature about 6 µs faster. Bifrost's TLS 1.3 server signs EVERY handshake with it (`signTls13CertificateVerifyEcdsaP256`, server_session.nim:344), so a stranger who opens a few thousand connections and keeps the fastest signatures can recover the server's certificate key with a lattice computation (Minerva 2020, TPM-Fail 2019). ACME account signatures (Bifrost jose_ops/order_ops) and `buildCsrP256` use the same code.
  start: nim c -r -d:release evaluation/benchmarks/evaluate_p256_ladder_leakage.nim   (prints 1.50 ms at 256 bits, 0.80 ms at 128 bits)
  done when: that program prints the same median (within noise) for every bit length, and ecdsa_p256.nim no longer says "variable-time" about signing; test_csr.nim and Bifrost's tls13 suites pass.
  needs: nobody
  plan: a fixed-width private backend: field elements as 4 x 64-bit limbs in Montgomery form (or the fiat-crypto P-256 output), complete addition formulas (Renes-Costello-Batina 2016, no infinity special case), a ladder or fixed window with masked table reads over all 256 bits, and k^-1 as k^(n-2) mod n. Keep the bigint only for verification. Move signing, `p256PublicFromScalar` and `p256Ecdh` onto it, then bump the pin in Bifrost.

- [ ] HQC follows the 2025-08-22 specification; the HQC team replaced it with the 2026-10-12 one (reference v5.1.0).
  why: the new version raises the error weights (omega +1 for HQC-1/3/5, omega_r +1 for HQC-1 and HQC-5) because a sharper failure-rate analysis (ePrint 2026/795, 2026/3423) and small decoding improvements cut into the old margin. It also changes the GF(2^8) polynomial to x^8+x^4+x^3+x+1 and makes the 32-byte seed the decapsulation key. Tyr's HQC is therefore neither the newest-security version nor interoperable with liboqs 0.17 / other v5.1 code; FIPS 207 is expected to follow v5.1.
  start: https://pqc-hqc.org/doc/hqc_specifications_2026_10_12.pdf (changelog, page 2); https://gitlab.com/pqc-hqc/hqc tag v5.1.0 KAT files
  done when: all published v5.1.0 KAT records reproduce (`nimble test_hqc_kat_full`), docs/ALGORITHMS.md and docs/HQC.md name the 2026-10-12 version and its sizes.
  needs: nobody
  plan: replace the parameter tables, the GF(2^8) tables and the key layout in place (no second "old HQC"; no caller stores HQC keys long-term yet). Regenerate the vector file from the v5.1.0 KATs.

- [ ] The HQC and BIKE decapsulation masks do not go through `ctBarrier`, unlike ML-KEM and FrodoKEM.
  why: ePrint 2026/693 recovered HQC keys in under 10 s because a compiler turned the reference code's mask select back into a branch. On 2026-12-24 GCC -O3 x86-64 kept Tyr's HQC `findPeak` and the final keepMask select branch-free (objdump), but clang and ARM builds were not looked at, and a future compiler may decide otherwise.
  start: objdump -d of a -d:release build of evaluation/tests/test_hqc_tyr.nim; look at findPeak_* and hqcTyrTryDecapsInternal_*
  done when: keepMask (hqc/operations_decapsulation.nim) and the BIKE success mask (bike/operations.nim) pass through `ctBarrier`, and the objdump check is clean under gcc and clang.
  needs: nobody
  plan: one line each, the same as frodo/util.nim `ctSelectBytes`.
