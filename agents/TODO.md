# To do

What is still to do in this repo. Rules: Agent-Conventions/WORKFLOW.md, section 8.
An item that is done is removed here and named in PROGRESS.md.

- [ ] Teaching project: this repo has an item in ../Vegvisir-TeachingPlan/plan/repos/Backbone.md (T1: the libsodium builder file is missing).
  why: no message in Eris can be sealed until it exists.
  start: read ../Vegvisir-TeachingPlan/plan/STATUS.md, then the file above
  done when: that file holds no item for this repo.
  needs: nobody
  plan: ../Vegvisir-TeachingPlan/README.md, "How to use this repo".

- [ ] The RSA bigint is variable-time; signing is protected by blinding only (2026-12-24).
  why: blinding makes every measurement about random numbers, which is what OpenSSL relied on for years, but a key file WITHOUT its CRT numbers (p, q, dp, dq) gets the randomised base and not the randomised exponent, so its timing repeats for one key.
  start: src/tyr/certs/rsa/rsa.nim, `rsaPrivateOp`
  done when: `rsaPrivateOp` runs on fixed-width numbers, the way ecdsa_p256/mod256.nim does, and a "rsa" part of evaluate_secret_branches lists nothing but the finished signature.
  needs: nobody
  plan: generalise mod256.nim to n limbs (Montgomery multiply, fixed 4-bit window with masked reads) and use it for 1024 to 4096-bit moduli.

- [ ] `test_all` and the two `test_android_asymmetric_*` compile only with `-d:tyrCryptoTestHooks`; `test_backend_matrix` only with liboqs built in.
  why: run by hand without the switch they look broken. With it, test_all passes 301 checks (2026-12-24).
  start: nim c -r evaluation/tests/test_all.nim (fails); the same with -d:tyrCryptoTestHooks (passes)
  done when: each of the four files says at its top which switch it needs, by an {.error.} that names it.
  needs: nobody
  plan: `when not defined(tyrCryptoTestHooks): {.error: "build with -d:tyrCryptoTestHooks".}` at the top of the three; the same with hasLibOqs in test_backend_matrix, and run that one once with liboqs.

- [ ] Five routine bodies stand twice, and Otter's report on layout and families is not worked off (2026-12-24).
  why: a fix in one copy is missing in the other. nistDrbgUpdate and initNistDrbg (bindings/pqclean_common.nim, helpers/common/pq_rng.nim), generateColStripeBulkT and generateFourRowsBulk (kems/frodo/operations.nim), unpackBits (kems/ntru/core.nim, kems/saber/core.nim).
  start: ../Otter-RepoEvaluation/tools/agent_hooks/repo-check.sh . ; ../Otter-RepoEvaluation/tools/agent_hooks/otter-gate.sh --force .
  done when: repo-check.sh prints no TWINS.
  needs: nobody
  plan: pqclean_common.nim imports pq_rng.nim; the Frodo pairs become one generic routine each; unpackBits moves to helpers/common. Run the KAT tests of each family after its step.

- [ ] Argon2 with SIMD is 5 to 10 times slower than without (2026-12-26).
  why: argon2id 64 MiB, 3 passes, 1 lane: 868 ms with sse2, 438 ms with avx2, 80 ms with no tyrSimd switch at all. A program that builds with SIMD for its ciphers waits longer for every password, or people choose a cheaper cost.
  start: time argon2idHash(password, salt, 3, 65536, 1, 32), built with -d:release and each value of tyrSimd
  done when: no SIMD build is slower than the scalar one.
  needs: nobody
  plan: measure first; if the SIMD round cannot win, let Argon2 use the scalar round in every build. All builds give the same bytes, so the KATs stay as they are.
