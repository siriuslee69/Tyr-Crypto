## ---------------------------------------------------------------------
## | HQC Operations <- the key exchange built on top of the encryption  |
## ---------------------------------------------------------------------
##
## From encryption to key exchange
## -------------------------------
## The encryption underneath is only safe against somebody who watches.
## It is not safe against somebody who sends deliberately damaged
## ciphertexts and studies the answers. The wrapper here closes that gap
## with three moves:
##
##   1. Never encrypt a chosen message. Encrypt a fresh random one and
##      hash it into the shared secret.
##   2. Derive the encryption randomness from that message, so one
##      message can only ever produce one ciphertext.
##   3. On decryption, re-encrypt what came out and check it matches. If
##      it does not, hand back a key derived from a stored secret
##      instead of reporting an error.
##
## Move 3 is what "implicit rejection" means. A wrong ciphertext still
## yields 32 bytes that look perfectly normal, so an attacker learns
## nothing from the reply:
##
##   valid ciphertext    ->  K  = G(H(pk), m, salt)
##   invalid ciphertext  ->  K' = J(H(pk), sigma, ciphertext)
##                                        ^^^^^ only the key holder knows this
##
## What the byte strings look like
## -------------------------------
##   public key   [ seed_ek 32 ][ s               ]
##   secret key   [ seed_kem 32 ]
##   ciphertext   [ u          ][ v           ][ salt 16 ]
##
## `seed_kem` is the seed the whole key grows from. Decapsulation grows it
## again on every call (`expandSecretKey`), which costs about as much as making
## a key, and in return a secret key is 32 bytes and can not be inconsistent.
##
## Reference: [HQC-20261012] HQC.KEM key generation, encapsulation and
## decapsulation; ported from the reference implementation's `kem.c`.

import runePragmas
import ../../helpers/otter_support
import ../../helpers/random
import ../../helpers/secure_memory
import ./params
export params
import ./types
export types
import ./parsing
import ./pke
import ./gf2x
import ./symmetric
import ./util

type
  ## Everything one 32-byte secret key grows into. Alive only inside a single
  ## call; `wipeExpandedKey` ends it.
  HqcExpandedKey {.expectedCount: [0, 1], lifeCycle: lcScratch.} = object
    ekPke: seq[byte]                                 ## the public key
    dkPke: array[hqcSeedBytes, byte]                 ## seed of x and y
    sigma: array[hqcMaxMessageBytes, byte]           ## the rejection secret

## Reference: [HQC-20261012] HQC.KEM key generation and decapsulation; secret key expansion for `expandSecretKey`; pitfall: seed_pke comes off the stream before sigma, and every seed is wiped afterwards.
proc expandSecretKey(K: var HqcExpandedKey, seedKem: openArray[byte],
    p: HqcParams, W: var seq[uint64]) {.role: {truthBuilder}, raises: [ValueError].} =
  ## K/seedKem/p/W: what to fill, the 32-byte secret key, the parameter set,
  ## and multiplication scratch.
  ##
  ##   seed_kem --SHAKE-256--> [ seed_pke 32 ][ sigma k ]
  ##                              |
  ##                              '--hash I--> seed_dk 32 --> y, x
  ##                                           seed_ek 32 --> h,   s = x + y*h
  ##
  ## Key generation and decapsulation both start here, so they cannot disagree.
  var
    X = default(HqcXof)
    seedPke = default(array[hqcSeedBytes, byte])
  K.ekPke = newSeq[byte](p.publicKeyBytes)
  xofInitKem(X, seedKem, p)
  xofBytes(X, seedPke, 0, hqcSeedBytes)
  xofBytes(X, K.sigma, 0, p.messageBytes)
  xofClear(X)
  pkeKeygen(K.ekPke, K.dkPke, seedPke, p, W)
  hqcWipeBytes(seedPke)

## Reference: [HQC-20261012] HQC.KEM key generation and decapsulation; erasing the expansion for `wipeExpandedKey`; pitfall: the public key needs no wiping, the two secrets do.
proc wipeExpandedKey(K: var HqcExpandedKey) {.role: {helper}, raises: [].} =
  ## K: the expansion that is no longer needed.
  hqcWipeBytes(K.dkPke)
  hqcWipeBytes(K.sigma)

## Reference: [HQC-20261012] HQC.KEM key generation; deterministic keypair for `hqcTyrKeypairDerand`; pitfall: the seed IS the secret key, so it deserves the same care.
proc hqcTyrKeypairDerand*(v: HqcVariant, randomness: openArray[byte]):
    HqcTyrKeypair {.role: {orchestrator}, otterTrace.} =
  ## v/randomness: the parameter set, and exactly 32 bytes of randomness.
  ## Build a keypair from a caller-supplied seed, for tests and for
  ## reproducing published vectors. The seed becomes the secret key.
  var
    p: HqcParams = params(v)
    K = default(HqcExpandedKey)
    W: seq[uint64] = @[]
  if randomness.len != p.keypairRandomBytes:
    raise newException(ValueError,
      "HQC keypair randomness must be " & $p.keypairRandomBytes & " bytes")
  W = newHqcMulScratch(p)
  expandSecretKey(K, randomness, p, W)
  result.variant = v
  result.publicKey = K.ekPke
  result.secretKey = @randomness
  wipeExpandedKey(K)
  hqcWipeWords(W)

## Reference: [HQC-20261012] HQC.KEM key generation; keypair entry point for `hqcTyrKeypair`; pitfall: an empty seed must reach for system entropy, never for a default value.
proc hqcTyrKeypair*(v: HqcVariant, randomness: seq[byte] = @[]): HqcTyrKeypair
    {.role: {orchestrator}, otterTrace.} =
  ## v/randomness: the parameter set, and optionally exactly 32 bytes of
  ## fixed randomness. An empty sequence means "use system entropy".
  var
    p: HqcParams = params(v)
    material: seq[byte] = @[]
  if randomness.len > 0 and randomness.len != p.keypairRandomBytes:
    raise newException(ValueError,
      "HQC seeded keypair requires " & $p.keypairRandomBytes & " bytes")
  if randomness.len == 0:
    material = cryptoRandomBytes(p.keypairRandomBytes)
  else:
    material = randomness
  result = hqcTyrKeypairDerand(v, material)
  hqcWipeBytes(material)

include "operations_encapsulation.nim"
include "operations_decapsulation.nim"
include "operations_decapsulation_api.nim"
