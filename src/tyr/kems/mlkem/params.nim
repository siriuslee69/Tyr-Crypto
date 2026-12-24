## --------------------------------------------------------------------
## ML-KEM Parameters <- parameter tables for the pure-Nim ML-KEM backend
## --------------------------------------------------------------------

const
  mlkemN* = 256
  mlkemQ* = 3329
  mlkemSymBytes* = 32
  mlkemSharedSecretBytes* = 32
  mlkemPolyBytes* = 384
  mlkemMaxK* {.intdefine.}: int = 16
    ## Largest rank k this build can run: 4 = FIPS 203 sets only,
    ## 8 = up to mlkem2048, 16 = all sets including mlkem4096 (default).
  mlkemXofBlockBytes* = 168 ## SHAKE128 rate in bytes.

when mlkemMaxK < 2 or mlkemMaxK > 16:
  {.error: "-d:mlkemMaxK must be between 2 and 16".}

type
  ## FIPS 203 ML-KEM parameter sets, plus Tyr's own rank-8 and rank-16 sets.
  ## Sizes for 512/768/1024 are the same as round-3 CRYSTALS-Kyber, the shared
  ## secrets are not: Tyr implemented round 3 until 2026-10-16 and now
  ## implements FIPS 203 only.
  MlKemVariant* = enum
    mlkem512,  ## FIPS 203 ML-KEM-512  (security category 1)
    mlkem768,  ## FIPS 203 ML-KEM-768  (category 3, the usual choice)
    mlkem1024, ## FIPS 203 ML-KEM-1024 (category 5)
    mlkem2048, ## Tyr's own: rank 8 (2048 = 8 x 256), not in FIPS 203
    mlkem4096  ## Tyr's own: rank 16 (4096 = 16 x 256), not in FIPS 203

  ## Fixed parameter record for one ML-KEM family member.
  MlKemParams* = object
    name*: string
    pqcleanName*: string
    k*: int
    eta1*: int
    eta2*: int
    polyCompressedBytes*: int
    polyVecCompressedBytes*: int
    indcpaMsgBytes*: int
    indcpaPublicKeyBytes*: int
    indcpaSecretKeyBytes*: int
    indcpaBytes*: int
    publicKeyBytes*: int
    secretKeyBytes*: int
    ciphertextBytes*: int
    sharedSecretBytes*: int
    xofBlockBytes*: int

const mlkemParamsTable*: array[MlKemVariant, MlKemParams] = [
  mlkem512: MlKemParams(
    name: "mlkem512",
    pqcleanName: "ml-kem-512",
    k: 2,
    eta1: 3,
    eta2: 2,
    polyCompressedBytes: 128,
    polyVecCompressedBytes: 640,
    indcpaMsgBytes: mlkemSymBytes,
    indcpaPublicKeyBytes: 800,
    indcpaSecretKeyBytes: 768,
    indcpaBytes: 768,
    publicKeyBytes: 800,
    secretKeyBytes: 1632,
    ciphertextBytes: 768,
    sharedSecretBytes: mlkemSharedSecretBytes,
    xofBlockBytes: mlkemXofBlockBytes
  ),
  mlkem768: MlKemParams(
    name: "mlkem768",
    pqcleanName: "ml-kem-768",
    k: 3,
    eta1: 2,
    eta2: 2,
    polyCompressedBytes: 128,
    polyVecCompressedBytes: 960,
    indcpaMsgBytes: mlkemSymBytes,
    indcpaPublicKeyBytes: 1184,
    indcpaSecretKeyBytes: 1152,
    indcpaBytes: 1088,
    publicKeyBytes: 1184,
    secretKeyBytes: 2400,
    ciphertextBytes: 1088,
    sharedSecretBytes: mlkemSharedSecretBytes,
    xofBlockBytes: mlkemXofBlockBytes
  ),
  mlkem1024: MlKemParams(
    name: "mlkem1024",
    pqcleanName: "ml-kem-1024",
    k: 4,
    eta1: 2,
    eta2: 2,
    polyCompressedBytes: 160,
    polyVecCompressedBytes: 1408,
    indcpaMsgBytes: mlkemSymBytes,
    indcpaPublicKeyBytes: 1568,
    indcpaSecretKeyBytes: 1536,
    indcpaBytes: 1568,
    publicKeyBytes: 1568,
    secretKeyBytes: 3168,
    ciphertextBytes: 1568,
    sharedSecretBytes: mlkemSharedSecretBytes,
    xofBlockBytes: mlkemXofBlockBytes
  ),
  # Tyr's own set, not part of FIPS 203: no outside test values exist.
  # k = 8 (2 x ML-KEM-1024), q = 3329, n = 256, eta1 = eta2 = 1, du = 11, dv = 5.
  # Failure rate 2^-307.2 (vs ML-KEM-1024 2^-175.2); primal core-SVP beta 1761
  # (vs 874). Chosen by tools/kem_params.nim; see docs/research/larger_kems.md.
  mlkem2048: MlKemParams(
    name: "mlkem2048",
    pqcleanName: "ml-kem-2048",
    k: 8,
    eta1: 1,
    eta2: 1,
    polyCompressedBytes: 160,
    polyVecCompressedBytes: 2816,
    indcpaMsgBytes: mlkemSymBytes,
    indcpaPublicKeyBytes: 3104,
    indcpaSecretKeyBytes: 3072,
    indcpaBytes: 2976,
    publicKeyBytes: 3104,
    secretKeyBytes: 6240,
    ciphertextBytes: 2976,
    sharedSecretBytes: mlkemSharedSecretBytes,
    xofBlockBytes: mlkemXofBlockBytes
  ),
  # Tyr's own set, not part of FIPS 203: no outside test values exist.
  # k = 16 (4 x ML-KEM-1024), q = 3329, n = 256, eta1 = eta2 = 1, du = 12
  # (uncompressed 12-bit mod q), dv = 5. Failure rate 2^-215.6 (vs ML-KEM-1024
  # 2^-175.2); primal core-SVP beta 3785 (vs 874). Chosen by tools/kem_params.nim;
  # see docs/research/larger_kems.md.
  mlkem4096: MlKemParams(
    name: "mlkem4096",
    pqcleanName: "ml-kem-4096",
    k: 16,
    eta1: 1,
    eta2: 1,
    polyCompressedBytes: 160,
    polyVecCompressedBytes: 6144,
    indcpaMsgBytes: mlkemSymBytes,
    indcpaPublicKeyBytes: 6176,
    indcpaSecretKeyBytes: 6144,
    indcpaBytes: 6304,
    publicKeyBytes: 6176,
    secretKeyBytes: 12384,
    ciphertextBytes: 6304,
    sharedSecretBytes: mlkemSharedSecretBytes,
    xofBlockBytes: mlkemXofBlockBytes
  )
]

const
  mlkemStandard*: set[MlKemVariant] = {mlkem512 .. mlkem1024}
    ## The FIPS 203 parameter sets; mlkem2048 and mlkem4096 are Tyr's own.

## Reference: [FIPS-203] sections 4-7 and algorithms 1-21; parameter-set tables for `mlkemVariantBuilt`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc mlkemVariantBuilt*(v: MlKemVariant): bool {.inline.} =
  ## v: parameter set. True when this build's buffers are large enough for it.
  result = mlkemParamsTable[v].k <= mlkemMaxK

## Reference: [FIPS-203] sections 4-7 and algorithms 1-21; parameter-set tables for `requireMlKemRank`; pitfall: reject out-of-range ranks before any array is touched with bound checks off.
proc requireMlKemRank*(p: MlKemParams) {.inline.} =
  ## p: parameter set about to run. The arithmetic runs with bound checks off,
  ## so a rank above `mlkemMaxK` must be refused here before touching any array.
  if p.k > mlkemMaxK:
    raise newException(ValueError, "ML-KEM " & p.name & " needs rank " &
      $p.k & " but this build has -d:mlkemMaxK=" & $mlkemMaxK)

## Reference: [FIPS-203] sections 4-7 and algorithms 1-21; parameter-set tables for `params`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc params*(v: MlKemVariant): MlKemParams {.inline.} =
  ## Return the fixed parameter set for one ML-KEM variant.
  result = mlkemParamsTable[v]
