## -----------------------------------------------------------
## SABER Params <- fixed KEM layouts for pure-Nim SABER variants
## -----------------------------------------------------------

type
  ## Supported SABER module-LWR KEM parameter sets, plus Tyr's own rank-8 and rank-16 sets.
  SaberVariant* = enum
    lightSaber,
    saber,
    fireSaber,
    saber8,   ## Tyr's own: rank 8 (mu = 2, eT = 6, eP = 10)
    saber16   ## Tyr's own: rank 16 (mu = 4, eT = 6, eP = 11)

  ## Compatibility/reporting label; arithmetic is selected at compile time.
  SaberBackend* = enum
    saberAuto,
    saberClean,
    saberAvx2

  ## Fixed byte layout for one SABER parameter set.
  SaberParams* = object
    name*: string
    katName*: string
    l*: int
    mu*: int
    et*: int
    ep*: int
    publicKeyBytes*: int
    secretKeyBytes*: int
    ciphertextBytes*: int
    sharedSecretBytes*: int
    polyCoinBytes*: int
    polyCompressedBytes*: int
    polyVecBytes*: int
    polyVecCompressedBytes*: int
    scaleBytesKem*: int
    indcpaPublicKeyBytes*: int
    indcpaSecretKeyBytes*: int

const
  saberSharedSecretBytes* = 32
  saberN* = 256
  saberEp* = 10
  saberP* = 1 shl saberEp
  saberEq* = 13
  saberQ* = 1 shl saberEq
  saberSeedBytes* = 32
  saberNoiseSeedBytes* = 32
  saberKeyBytes* = 32
  saberHashBytes* = 32
  saberPolyBytes* = saberEq * saberN div 8
  saberPolyCompressedBytes* = saberEp * saberN div 8

  saberParamsTable*: array[SaberVariant, SaberParams] = [
    lightSaber: SaberParams(
      name: "lightsaber",
      katName: "LightSaber",
      l: 2,
      mu: 10,
      et: 3,
      ep: saberEp,
      publicKeyBytes: 672,
      secretKeyBytes: 1568,
      ciphertextBytes: 736,
      sharedSecretBytes: saberSharedSecretBytes,
      polyCoinBytes: 10 * saberN div 8,
      polyCompressedBytes: saberPolyCompressedBytes,
      polyVecBytes: 2 * saberPolyBytes,
      polyVecCompressedBytes: 2 * saberPolyCompressedBytes,
      scaleBytesKem: 3 * saberN div 8,
      indcpaPublicKeyBytes: 2 * saberPolyCompressedBytes + saberSeedBytes,
      indcpaSecretKeyBytes: 2 * saberPolyBytes
    ),
    saber: SaberParams(
      name: "saber",
      katName: "Saber",
      l: 3,
      mu: 8,
      et: 4,
      ep: saberEp,
      publicKeyBytes: 992,
      secretKeyBytes: 2304,
      ciphertextBytes: 1088,
      sharedSecretBytes: saberSharedSecretBytes,
      polyCoinBytes: 8 * saberN div 8,
      polyCompressedBytes: saberPolyCompressedBytes,
      polyVecBytes: 3 * saberPolyBytes,
      polyVecCompressedBytes: 3 * saberPolyCompressedBytes,
      scaleBytesKem: 4 * saberN div 8,
      indcpaPublicKeyBytes: 3 * saberPolyCompressedBytes + saberSeedBytes,
      indcpaSecretKeyBytes: 3 * saberPolyBytes
    ),
    fireSaber: SaberParams(
      name: "firesaber",
      katName: "FireSaber",
      l: 4,
      mu: 6,
      et: 6,
      ep: saberEp,
      publicKeyBytes: 1312,
      secretKeyBytes: 3040,
      ciphertextBytes: 1472,
      sharedSecretBytes: saberSharedSecretBytes,
      polyCoinBytes: 6 * saberN div 8,
      polyCompressedBytes: saberPolyCompressedBytes,
      polyVecBytes: 4 * saberPolyBytes,
      polyVecCompressedBytes: 4 * saberPolyCompressedBytes,
      scaleBytesKem: 6 * saberN div 8,
      indcpaPublicKeyBytes: 4 * saberPolyCompressedBytes + saberSeedBytes,
      indcpaSecretKeyBytes: 4 * saberPolyBytes
    ),
    # Tyr's own set, not part of the SABER submission: no outside test values exist.
    # l = 8 (2 x FireSaber), q = 2^13, p = 2^10 (eP = 10), eT = 6, mu = 2.
    # Failure rate 2^-251.8 (vs FireSaber 2^-165.3); primal core-SVP beta 1811
    # (vs 891). Chosen by tools/kem_params.nim; see docs/research/larger_kems.md.
    saber8: SaberParams(
      name: "saber8",
      katName: "Saber-8",
      l: 8,
      mu: 2,
      et: 6,
      ep: 10,
      publicKeyBytes: 2592,
      secretKeyBytes: 5984,
      ciphertextBytes: 2752,
      sharedSecretBytes: saberSharedSecretBytes,
      polyCoinBytes: 2 * saberN div 8,
      polyCompressedBytes: 10 * saberN div 8,
      polyVecBytes: 8 * saberPolyBytes,
      polyVecCompressedBytes: 8 * (10 * saberN div 8),
      scaleBytesKem: 6 * saberN div 8,
      indcpaPublicKeyBytes: 8 * (10 * saberN div 8) + saberSeedBytes,
      indcpaSecretKeyBytes: 8 * saberPolyBytes
    ),
    # Tyr's own set, not part of the SABER submission: no outside test values exist.
    # l = 16 (4 x FireSaber), q = 2^13, p = 2^11 (eP = 11), eT = 6, mu = 4.
    # Failure rate 2^-230.5 (vs FireSaber 2^-165.3); primal core-SVP beta 3802
    # (vs 891). Chosen by tools/kem_params.nim; see docs/research/larger_kems.md.
    saber16: SaberParams(
      name: "saber16",
      katName: "Saber-16",
      l: 16,
      mu: 4,
      et: 6,
      ep: 11,
      publicKeyBytes: 5664,
      secretKeyBytes: 12384,
      ciphertextBytes: 5824,
      sharedSecretBytes: saberSharedSecretBytes,
      polyCoinBytes: 4 * saberN div 8,
      polyCompressedBytes: 11 * saberN div 8,
      polyVecBytes: 16 * saberPolyBytes,
      polyVecCompressedBytes: 16 * (11 * saberN div 8),
      scaleBytesKem: 6 * saberN div 8,
      indcpaPublicKeyBytes: 16 * (11 * saberN div 8) + saberSeedBytes,
      indcpaSecretKeyBytes: 16 * saberPolyBytes
    )
  ]

const
  saberStandard*: set[SaberVariant] = {lightSaber .. fireSaber}
    ## The official SABER sets; saber8 and saber16 are Tyr's own.
  saberMaxRank* {.intdefine.}: int = 16
    ## Largest rank L this build can run: 2 = LightSaber only, 3 = up to Saber,
    ## 4 = official sets only, 8 = up to saber8, 16 = all sets (default).
    ## On a small device `-d:saberMaxRank=2` keeps matrices on the stack at 2 KB.

when saberMaxRank < 2 or saberMaxRank > 16:
  {.error: "-d:saberMaxRank must be between 2 and 16".}

proc saberVariantBuilt*(v: SaberVariant): bool {.inline.} =
  ## v: parameter set. True when this build's buffers are large enough for it.
  result = saberParamsTable[v].l <= saberMaxRank

proc requireSaberRank*(p: SaberParams) {.inline.} =
  ## p: parameter set about to run. The arithmetic runs with bound checks
  ## off, so a rank above `saberMaxRank` must be refused here, before any
  ## array is touched.
  if p.l > saberMaxRank:
    raise newException(ValueError, "SABER " & p.katName & " needs rank " &
      $p.l & " but this build has -d:saberMaxRank=" & $saberMaxRank)

## Reference: [SABER-R3] sections 4-6, algorithms 1-9; parameter-set tables for `params`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc params*(v: SaberVariant): SaberParams {.inline.} =
  ## Return the fixed layout for one SABER parameter set.
  result = saberParamsTable[v]

## Reference: [SABER-R3] sections 4-6, algorithms 1-9; parameter-set tables for `saberBackendAvailable`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc saberBackendAvailable*(backend: SaberBackend): bool {.inline.} =
  ## Report whether the requested backend exists in this build.
  case backend
  of saberAuto, saberClean:
    result = true
  of saberAvx2:
    when defined(avx2):
      result = true
    else:
      result = false

## Reference: [SABER-R3] sections 4-6, algorithms 1-9; parameter-set tables for `saberDefaultBackend`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc saberDefaultBackend*(): SaberBackend {.inline.} =
  ## Report the pure-Nim AVX2 mode when this build enables it.
  when defined(avx2):
    result = saberAvx2
  else:
    result = saberClean

## Reference: [SABER-R3] sections 4-6, algorithms 1-9; parameter-set tables for `saberResolveBackend`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc saberResolveBackend*(backend: SaberBackend): SaberBackend =
  ## Resolve `auto` and reject modes unavailable in this build.
  result = backend
  if result == saberAuto:
    result = saberDefaultBackend()
  if not saberBackendAvailable(result):
    raise newException(ValueError, "SABER backend is not available in this build")
