## --------------------------------------------------------------------
## Frodo Params <- parameter table for the pure-Nim FrodoKEM backend
## --------------------------------------------------------------------

type
  ## Matrix generator used by one Frodo family member.
  FrodoMatrixGenerator* = enum
    fmgAes128
    fmgShake128
    fmgAes256
    fmgShake256

  ## SHAKE/Keccak width used by the non-matrix Frodo XOF flows.
  FrodoXofKind* = enum
    fxShake128
    fxShake256
    fxKeccak512

  ## Concrete FrodoKEM parameter family.
  FrodoVariant* = enum
    frodo640aes
    frodo640shake
    frodo976aes
    frodo976shake
    frodo1344aes
    frodo1344shake
    frodo2688aes     ## Tyr's own: twice the dimension of 1344 (below)
    frodo2688shake
    frodo5376aes     ## Tyr's own: four times the dimension of 1344
    frodo5376shake
    frodo2688s512aes   ## Tyr's own: n=2688, nbar=16, B=2, 512-bit secret, c=1024 Keccak XOF
    frodo2688s512shake
    frodo5376s512aes   ## Tyr's own: n=5376, nbar=16, B=2, 512-bit secret, c=1024 Keccak XOF
    frodo5376s512shake

  ## Fixed parameter record for one FrodoKEM family member.
  FrodoParams* = object
    name*: string
    n*: int
    nbar*: int
    logQ*: int
    q*: uint32
    extractedBits*: int
    stripeStep*: int
    parallelStep*: int
    bytesSeedA*: int
    bytesMu*: int
    bytesPkHash*: int
    xofKind*: FrodoXofKind
    matrixGenerator*: FrodoMatrixGenerator
    cdfTable*: array[13, uint16]
    cdfTableLen*: int
    publicKeyBytes*: int
    secretKeyBytes*: int
    ciphertextBytes*: int
    sharedSecretBytes*: int
    matrixKeyBytes*: int
    keypairRandomBytes*: int
    encapsRandomBytes*: int

## Reference: [FRODOKEM-20250929] parameter tables and the FrodoKEM keygen, encapsulation, and decapsulation algorithms; parameter-set tables for `buildFrodoParams`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc buildFrodoParams(name: string, n, logQ, extractedBits, cdfTableLen,
    publicKeyBytes, secretKeyBytes, ciphertextBytes, sharedSecretBytes: int,
    xofKind: FrodoXofKind, matrixGenerator: FrodoMatrixGenerator,
    cdfTable: array[13, uint16], nbar: int = 8, bytesSeedA: int = 16): FrodoParams =
  result = FrodoParams(
    name: name,
    n: n,
    nbar: nbar,
    logQ: logQ,
    q: 1'u32 shl logQ,
    extractedBits: extractedBits,
    stripeStep: 8,
    parallelStep: 4,
    bytesSeedA: bytesSeedA,
    bytesMu: (extractedBits * nbar * nbar) div 8,
    bytesPkHash: sharedSecretBytes,
    xofKind: xofKind,
    matrixGenerator: matrixGenerator,
    cdfTable: cdfTable,
    cdfTableLen: cdfTableLen,
    publicKeyBytes: publicKeyBytes,
    secretKeyBytes: secretKeyBytes,
    ciphertextBytes: ciphertextBytes,
    sharedSecretBytes: sharedSecretBytes,
    matrixKeyBytes: bytesSeedA,
    keypairRandomBytes: 2 * sharedSecretBytes + bytesSeedA,
    encapsRandomBytes: (extractedBits * nbar * nbar) div 8
  )

## Reference: [FRODOKEM-20250929] parameter tables and the FrodoKEM keygen, encapsulation, and decapsulation algorithms; parameter-set tables for `buildFrodo640Aes`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc buildFrodo640Aes(): FrodoParams =
  result = buildFrodoParams(
    "frodo640aes",
    640,
    15,
    2,
    13,
    9616,
    19888,
    9720,
    16,
    fxShake128,
    fmgAes128,
    [4643'u16, 13363'u16, 20579'u16, 25843'u16, 29227'u16, 31145'u16, 32103'u16,
      32525'u16, 32689'u16, 32745'u16, 32762'u16, 32766'u16, 32767'u16]
  )

## Reference: [FRODOKEM-20250929] parameter tables and the FrodoKEM keygen, encapsulation, and decapsulation algorithms; parameter-set tables for `buildFrodo640Shake`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc buildFrodo640Shake(): FrodoParams =
  result = buildFrodoParams(
    "frodo640shake",
    640,
    15,
    2,
    13,
    9616,
    19888,
    9720,
    16,
    fxShake128,
    fmgShake128,
    [4643'u16, 13363'u16, 20579'u16, 25843'u16, 29227'u16, 31145'u16, 32103'u16,
      32525'u16, 32689'u16, 32745'u16, 32762'u16, 32766'u16, 32767'u16]
  )

## Reference: [FRODOKEM-20250929] parameter tables and the FrodoKEM keygen, encapsulation, and decapsulation algorithms; parameter-set tables for `buildFrodo976Aes`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc buildFrodo976Aes(): FrodoParams =
  result = buildFrodoParams(
    "frodo976aes",
    976,
    16,
    3,
    11,
    15632,
    31296,
    15744,
    24,
    fxShake256,
    fmgAes128,
    [5638'u16, 15915'u16, 23689'u16, 28571'u16, 31116'u16, 32217'u16, 32613'u16,
      32731'u16, 32760'u16, 32766'u16, 32767'u16, 0'u16, 0'u16]
  )

## Reference: [FRODOKEM-20250929] parameter tables and the FrodoKEM keygen, encapsulation, and decapsulation algorithms; parameter-set tables for `buildFrodo976Shake`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc buildFrodo976Shake(): FrodoParams =
  result = buildFrodoParams(
    "frodo976shake",
    976,
    16,
    3,
    11,
    15632,
    31296,
    15744,
    24,
    fxShake256,
    fmgShake128,
    [5638'u16, 15915'u16, 23689'u16, 28571'u16, 31116'u16, 32217'u16, 32613'u16,
      32731'u16, 32760'u16, 32766'u16, 32767'u16, 0'u16, 0'u16]
  )

## Reference: [FRODOKEM-20250929] parameter tables and the FrodoKEM keygen, encapsulation, and decapsulation algorithms; parameter-set tables for `buildFrodo1344Aes`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc buildFrodo1344Aes(): FrodoParams =
  result = buildFrodoParams(
    "frodo1344aes",
    1344,
    16,
    4,
    7,
    21520,
    43088,
    21632,
    32,
    fxShake256,
    fmgAes128,
    [9142'u16, 23462'u16, 30338'u16, 32361'u16, 32725'u16, 32765'u16, 32767'u16,
      0'u16, 0'u16, 0'u16, 0'u16, 0'u16, 0'u16]
  )

## Reference: [FRODOKEM-20250929] parameter tables and the FrodoKEM keygen, encapsulation, and decapsulation algorithms; parameter-set tables for `buildFrodo1344Shake`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc buildFrodo1344Shake(): FrodoParams =
  result = buildFrodoParams(
    "frodo1344shake",
    1344,
    16,
    4,
    7,
    21520,
    43088,
    21632,
    32,
    fxShake256,
    fmgShake128,
    [9142'u16, 23462'u16, 30338'u16, 32361'u16, 32725'u16, 32765'u16, 32767'u16,
      0'u16, 0'u16, 0'u16, 0'u16, 0'u16, 0'u16]
  )

## Tyr's own set, not part of the FrodoKEM standard: no outside test values exist.
## 2688 = 1344 x 2; q, nbar = 8 and 4 bits per number as in 1344. The noise is a
## rounded Gaussian of spread 1.20 (1344: 1.429), so that decryption fails no more often than
## in 1344: 2^-261.2 against 2^-252.5. Strength (primal attack, core-SVP): beta 2020
## against 934. Both come from tools/kem_params.nim; docs/research/larger_kems.md says why.
## Reference: [FRODOKEM-20250929] parameter tables and the FrodoKEM keygen, encapsulation, and decapsulation algorithms; Tyr's own larger set `buildFrodo2688Aes` (chosen by tools/kem_params.nim, see docs/research/larger_kems.md); pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc buildFrodo2688Aes(): FrodoParams =
  result = buildFrodoParams(
    "frodo2688aes",
    2688,
    16,
    4,
    6,
    43024,
    86096,
    43136,
    32,
    fxShake256,
    fmgAes128,
    [10893'u16, 26289'u16, 31722'u16, 32679'u16, 32763'u16, 32767'u16,
      0'u16, 0'u16, 0'u16, 0'u16, 0'u16, 0'u16, 0'u16]
  )

## Tyr's own set, not part of the FrodoKEM standard: no outside test values exist.
## 2688 = 1344 x 2; q, nbar = 8 and 4 bits per number as in 1344. The noise is a
## rounded Gaussian of spread 1.20 (1344: 1.429), so that decryption fails no more often than
## in 1344: 2^-261.2 against 2^-252.5. Strength (primal attack, core-SVP): beta 2020
## against 934. Both come from tools/kem_params.nim; docs/research/larger_kems.md says why.
## Reference: [FRODOKEM-20250929] parameter tables and the FrodoKEM keygen, encapsulation, and decapsulation algorithms; Tyr's own larger set `buildFrodo2688Shake` (chosen by tools/kem_params.nim, see docs/research/larger_kems.md); pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc buildFrodo2688Shake(): FrodoParams =
  result = buildFrodoParams(
    "frodo2688shake",
    2688,
    16,
    4,
    6,
    43024,
    86096,
    43136,
    32,
    fxShake256,
    fmgShake128,
    [10893'u16, 26289'u16, 31722'u16, 32679'u16, 32763'u16, 32767'u16,
      0'u16, 0'u16, 0'u16, 0'u16, 0'u16, 0'u16, 0'u16]
  )

## Tyr's own set, not part of the FrodoKEM standard: no outside test values exist.
## 5376 = 1344 x 4; q, nbar = 8 and 4 bits per number as in 1344. The noise is a
## rounded Gaussian of spread 1.00 (1344: 1.429), so that decryption fails no more often than
## in 1344: 2^-275.0 against 2^-252.5. Strength (primal attack, core-SVP): beta 4261
## against 934. Both come from tools/kem_params.nim; docs/research/larger_kems.md says why.
## Reference: [FRODOKEM-20250929] parameter tables and the FrodoKEM keygen, encapsulation, and decapsulation algorithms; Tyr's own larger set `buildFrodo5376Aes` (chosen by tools/kem_params.nim, see docs/research/larger_kems.md); pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc buildFrodo5376Aes(): FrodoParams =
  result = buildFrodoParams(
    "frodo5376aes",
    5376,
    16,
    4,
    5,
    86032,
    172112,
    86144,
    32,
    fxShake256,
    fmgAes128,
    [13072'u16, 28929'u16, 32468'u16, 32758'u16, 32767'u16,
      0'u16, 0'u16, 0'u16, 0'u16, 0'u16, 0'u16, 0'u16, 0'u16]
  )

## Tyr's own set, not part of the FrodoKEM standard: no outside test values exist.
## 5376 = 1344 x 4; q, nbar = 8 and 4 bits per number as in 1344. The noise is a
## rounded Gaussian of spread 1.00 (1344: 1.429), so that decryption fails no more often than
## in 1344: 2^-275.0 against 2^-252.5. Strength (primal attack, core-SVP): beta 4261
## against 934. Both come from tools/kem_params.nim; docs/research/larger_kems.md says why.
## Reference: [FRODOKEM-20250929] parameter tables and the FrodoKEM keygen, encapsulation, and decapsulation algorithms; Tyr's own larger set `buildFrodo5376Shake` (chosen by tools/kem_params.nim, see docs/research/larger_kems.md); pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc buildFrodo5376Shake(): FrodoParams =
  result = buildFrodoParams(
    "frodo5376shake",
    5376,
    16,
    4,
    5,
    86032,
    172112,
    86144,
    32,
    fxShake256,
    fmgShake128,
    [13072'u16, 28929'u16, 32468'u16, 32758'u16, 32767'u16,
      0'u16, 0'u16, 0'u16, 0'u16, 0'u16, 0'u16, 0'u16, 0'u16]
  )

## Tyr's own set, not part of the FrodoKEM standard: no outside test values exist.
## 2688 = 1344 x 2, nbar = 16, B = 2 -> 512-bit (64 B) shared secret and mu.
## Wider threshold (8192) allows sigma = 2.00 with failure 2^-525.2 (< 2^-512)
## and primal core-SVP beta 2232 (652 classical / 591 quantum bits). Uses Tyr's
## c = 1024 Keccak-f[1600] XOF and a 32-byte matrix seed (AES-256 / SHAKE256).
## Reference: [FRODOKEM-20250929] parameter tables and the FrodoKEM keygen, encapsulation, and decapsulation algorithms; Tyr's own 512-bit-secret set `buildFrodo2688S512Aes` (chosen by tools/kem_params.nim, see docs/research/larger_kems.md); pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc buildFrodo2688S512Aes(): FrodoParams =
  result = buildFrodoParams(
    "frodo2688s512aes",
    2688,
    16,
    2,
    10,
    86048,
    172192,
    86528,
    64,
    fxKeccak512,
    fmgAes256,
    [6535'u16, 18072'u16, 26001'u16, 30245'u16, 32014'u16, 32588'u16,
      32733'u16, 32762'u16, 32766'u16, 32767'u16, 0'u16, 0'u16, 0'u16],
    nbar = 16,
    bytesSeedA = 32
  )

## Tyr's own set, not part of the FrodoKEM standard: no outside test values exist.
## 2688 = 1344 x 2, nbar = 16, B = 2 -> 512-bit (64 B) shared secret and mu.
## Wider threshold (8192) allows sigma = 2.00 with failure 2^-525.2 (< 2^-512)
## and primal core-SVP beta 2232 (652 classical / 591 quantum bits). Uses Tyr's
## c = 1024 Keccak-f[1600] XOF and a 32-byte matrix seed (SHAKE256).
## Reference: [FRODOKEM-20250929] parameter tables and the FrodoKEM keygen, encapsulation, and decapsulation algorithms; Tyr's own 512-bit-secret set `buildFrodo2688S512Shake` (chosen by tools/kem_params.nim, see docs/research/larger_kems.md); pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc buildFrodo2688S512Shake(): FrodoParams =
  result = buildFrodoParams(
    "frodo2688s512shake",
    2688,
    16,
    2,
    10,
    86048,
    172192,
    86528,
    64,
    fxKeccak512,
    fmgShake256,
    [6535'u16, 18072'u16, 26001'u16, 30245'u16, 32014'u16, 32588'u16,
      32733'u16, 32762'u16, 32766'u16, 32767'u16, 0'u16, 0'u16, 0'u16],
    nbar = 16,
    bytesSeedA = 32
  )

## Tyr's own set, not part of the FrodoKEM standard: no outside test values exist.
## 5376 = 1344 x 4, nbar = 16, B = 2 -> 512-bit (64 B) shared secret and mu.
## Wider threshold (8192) allows sigma = 1.60 with failure 2^-657.0 (< 2^-512)
## and primal core-SVP beta 4640 (1355 classical / 1230 quantum bits). Uses Tyr's
## c = 1024 Keccak-f[1600] XOF and a 32-byte matrix seed (AES-256).
## Reference: [FRODOKEM-20250929] parameter tables and the FrodoKEM keygen, encapsulation, and decapsulation algorithms; Tyr's own 512-bit-secret set `buildFrodo5376S512Aes` (chosen by tools/kem_params.nim, see docs/research/larger_kems.md); pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc buildFrodo5376S512Aes(): FrodoParams =
  result = buildFrodoParams(
    "frodo5376s512aes",
    5376,
    16,
    2,
    8,
    172064,
    344224,
    172544,
    64,
    fxKeccak512,
    fmgAes256,
    [8169'u16, 21611'u16, 29092'u16, 31910'u16, 32628'u16, 32751'u16,
      32766'u16, 32767'u16, 0'u16, 0'u16, 0'u16, 0'u16, 0'u16],
    nbar = 16,
    bytesSeedA = 32
  )

## Tyr's own set, not part of the FrodoKEM standard: no outside test values exist.
## 5376 = 1344 x 4, nbar = 16, B = 2 -> 512-bit (64 B) shared secret and mu.
## Wider threshold (8192) allows sigma = 1.60 with failure 2^-657.0 (< 2^-512)
## and primal core-SVP beta 4640 (1355 classical / 1230 quantum bits). Uses Tyr's
## c = 1024 Keccak-f[1600] XOF and a 32-byte matrix seed (SHAKE256).
## Reference: [FRODOKEM-20250929] parameter tables and the FrodoKEM keygen, encapsulation, and decapsulation algorithms; Tyr's own 512-bit-secret set `buildFrodo5376S512Shake` (chosen by tools/kem_params.nim, see docs/research/larger_kems.md); pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc buildFrodo5376S512Shake(): FrodoParams =
  result = buildFrodoParams(
    "frodo5376s512shake",
    5376,
    16,
    2,
    8,
    172064,
    344224,
    172544,
    64,
    fxKeccak512,
    fmgShake256,
    [8169'u16, 21611'u16, 29092'u16, 31910'u16, 32628'u16, 32751'u16,
      32766'u16, 32767'u16, 0'u16, 0'u16, 0'u16, 0'u16, 0'u16],
    nbar = 16,
    bytesSeedA = 32
  )

const frodoParamsTable*: array[FrodoVariant, FrodoParams] = [
  frodo640aes: buildFrodo640Aes(),
  frodo640shake: buildFrodo640Shake(),
  frodo976aes: buildFrodo976Aes(),
  frodo976shake: buildFrodo976Shake(),
  frodo1344aes: buildFrodo1344Aes(),
  frodo1344shake: buildFrodo1344Shake(),
  frodo2688aes: buildFrodo2688Aes(),
  frodo2688shake: buildFrodo2688Shake(),
  frodo5376aes: buildFrodo5376Aes(),
  frodo5376shake: buildFrodo5376Shake(),
  frodo2688s512aes: buildFrodo2688S512Aes(),
  frodo2688s512shake: buildFrodo2688S512Shake(),
  frodo5376s512aes: buildFrodo5376S512Aes(),
  frodo5376s512shake: buildFrodo5376S512Shake()
]

const
  frodoStandard*: set[FrodoVariant] = {frodo640aes .. frodo1344shake}
    ## the sets of the FrodoKEM standard; the rest are Tyr's own

## Reference: [FRODOKEM-20250929] parameter tables and the FrodoKEM keygen, encapsulation, and decapsulation algorithms; parameter-set tables for `params`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc params*(v: FrodoVariant): FrodoParams {.inline.} =
  ## Return the fixed parameter set for one Frodo variant.
  result = frodoParamsTable[v]
