## ---------------------------------------------------------------------
## | HQC Parsing <- where every byte of a key or ciphertext lives       |
## ---------------------------------------------------------------------
##
## The three byte strings HQC puts on the wire are plain concatenations
## with no lengths, tags or padding. Each field starts where the last one
## ended, so one wrong offset silently reads the wrong thing. That is why
## every offset is computed here, once, from the parameter record.
##
##   public key   [ seed_ek 32 ][ s                                    ]
##                0            32                     32 + vecNBytes
##
##   secret key   [ seed_kem 32 ]
##
##   ciphertext   [ u          ][ v                 ][ salt 16        ]
##                0        vecNBytes    +vecN1n2Bytes           +16
##
## The secret key is one seed. Everything the owner needs (the public key, the
## sparse vectors, the rejection secret) is grown from it again on every use;
## `expandSecretKey` in `operations.nim` shows how.
##
## Reference: [HQC-20261012] key and ciphertext encoding; ported from the
## reference implementation's `parsing.c` and `kem.c`.

import runePragmas
import ./params
import ./types
import ./util

## Reference: [HQC-20261012] ciphertext layout; offset of the salt for `ctSaltOffset`; pitfall: the salt sits after both ciphertext halves, not between them.
proc ctSaltOffset*(p: HqcParams): int {.inline, role: {parser}, raises: [].} =
  ## p: the parameter set.
  ## Where the 16 salt bytes start.
  result = p.vecNBytes + p.vecN1n2Bytes

## Reference: [HQC-20261012] ciphertext layout; ciphertext assembly for `packCiphertext`; pitfall: `u` is `vecNBytes` long and `v` is `vecN1n2Bytes`, and the two differ.
proc packCiphertext*(dst: var openArray[byte], c: HqcPkeCipher,
    salt: openArray[byte], p: HqcParams) {.role: {dataWriter}, raises: [].} =
  ## dst/c/salt/p: the ciphertext bytes, the two halves as bit strings,
  ## the salt, and the parameter set.
  var
    i: int = 0
  hqcWordsToBytes(dst, c.u, p.vecNBytes)
  i = 0
  while i < p.vecN1n2Bytes:
    dst[p.vecNBytes + i] = byte((c.v[i shr 3] shr (8 * (i and 7))) and 0xff'u64)
    i = i + 1
  i = 0
  while i < hqcSaltBytes:
    dst[ctSaltOffset(p) + i] = salt[i]
    i = i + 1

## Reference: [HQC-20261012] ciphertext layout; ciphertext reading for `unpackCiphertext`; pitfall: the spare bits above `n` are deliberately NOT masked, so a ciphertext that sets them fails the re-encryption check instead of being quietly accepted.
proc unpackCiphertext*(c: var HqcPkeCipher, ct: openArray[byte], p: HqcParams)
    {.role: {parser}, raises: [].} =
  ## c/ct/p: the two halves to fill, the received bytes, the parameters.
  hqcBytesToWords(c.u, ct, 0, p.vecNBytes)
  hqcBytesToWords(c.v, ct, p.vecNBytes, p.vecN1n2Bytes)
