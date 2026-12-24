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

## Larger key exchanges (asked by the user 2026-12-24) — work in this order

The user wants to TRY larger sizes than the official ones: FrodoKEM at twice and four times
its dimension, ML-KEM and FireSaber the same if possible, and NTRU-HPS-4096-1229. Only NTRU-1229
is an official set. Every other one is OUR OWN, with no outside test values: it is only as good as
the numbers in step 1. Write what was found into agents/PROGRESS.md after each step, so another
agent can carry on.

- [ ] 1. A tool that computes, for any parameter set, the chance that decryption fails and an
  estimate of its strength.
  why: a larger size can fail more often. A failure rate that is too high leaks the secret
  key to an attacker who sends many ciphertexts.
  start: tools/kem_params.nim (new). Failure: the exact distribution of the error term, built by
  convolution, as the Frodo, Kyber and Saber authors' scripts do. Strength: the primal-attack
  "core-SVP" estimate (classical 0.292 x beta, quantum 0.265 x beta).
  done when: it reproduces the published numbers of the official sets, within 2 bits.
  Failure: Frodo 640/976/1344 2^-138.7/-199.6/-252.5; ML-KEM 512/768/1024
  2^-139/-164/-174; Saber light/plain/fire 2^-120/-136/-165.
  needs: nobody

- [ ] 2. Choose the parameters with that tool: Frodo n = 2688 and n = 5376; ML-KEM rank 8 (and 16);
  Saber rank 8 (and 16). Keep q, the matrix width nbar = 8 and the 256-bit secret; change the noise
  and compression only as far as needed to get a failure rate at or below the official top set's.
  done when: a table in docs/research/larger_kems.md, with each choice and the reason for it.
  needs: nobody

- [ ] 3. FrodoKEM-2688 and -5376 (AES and SHAKE matrix): rows in kems/frodo/params.nim; Frodo
  takes its sizes from the table at run time. Then round trip, tamper and pinned-vector tests, and timing.
  needs: nobody

- [ ] 4. NTRU-HPS-4096-1229 (official, round 3): n = 1229, q = 4096. ntruMaxN in
  kems/ntru/params.nim grows; the vector paths are written for the known n, so they must fall back
  to the plain one for 1229 until a vector path exists.
  done when: round trip and tamper tests pass in vector and plain builds. Checking it against the
  reference test values needs a download (liboqs 0.7 kats.json, or PQClean): ask the user first.
  needs: user (only for the download)

- [ ] 5. ML-KEM at rank 8 and 16: mlkemMaxK and the `case k` in kems/mlkem/polyvec.nim
  (written out for 2, 3 and 4) need a general path. The compression widths come from step 2.
  needs: nobody

- [ ] 6. Saber at rank 8 and 16: saberMaxRank (now at most 4) and the `case p.mu` in
  kems/saber/core.nim. The noise width comes from step 2.
  needs: nobody

- [ ] 7. Only after the numbers: should Bifrost offer them? They need new wire ids, and both
  ends must have them.
  needs: user
