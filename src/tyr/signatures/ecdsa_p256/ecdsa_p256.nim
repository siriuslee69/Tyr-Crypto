## ---------------------------------------------------------------------
## ECDSA P-256 <- NIST secp256r1 signatures and ECDH
## ---------------------------------------------------------------------
##
## Supplies what WebPKI certificate chains and the TLS 1.3 `secp256r1`
## key share need: ECDSA signing and verification, the ECDH shared secret,
## and the byte forms of keys and signatures.
##
##   this file      ECDSA, ECDH, parsing and writing keys and signatures
##      | uses
##   curve.nim      adding points, multiplying a point by a secret number
##      | uses
##   mod256.nim     numbers of exactly 256 bits
##
## What is secret and what is public
## ---------------------------------
##
##   thing                              type           time depends on it?
##   ---------------------------------  -------------  -------------------
##   private scalar d, nonce k          P256Scalar,    no
##                                      Num256
##   ECDH result                        32 bytes       no
##   public points, r and s, digests    BigInt, bytes  yes, and that is fine
##
## A secret never becomes a `BigInt`: that type drops leading zeros, and so
## tells how long the number is. Signing derives its nonce with RFC 6979, so
## a bad random source cannot repeat one (a repeated nonce reveals the key).

import runePragmas
import ../../helpers/bigint
import ../../helpers/secure_memory
import ../../hashes/sha256
import ../../certs/der
import ../../certs/oid
import ../../certs/pem
import ./curve
import ./mod256

const
  p256FieldBytes* = 32
    ## bytes in a coordinate and in a private scalar

type
  P256Scalar* {.role: {preparedData}.} = array[p256FieldBytes, byte]
    ## A private scalar: 32 bytes, highest first, leading zeros kept.
    ## `p256ScalarFromBytes` makes one from outside bytes.

  P256AffinePoint* {.role: {truthState}.} = object
    x*: BigInt
    y*: BigInt
    infinity*: bool

  EcdsaSignature* {.role: {truthState}.} = object
    r*: BigInt
    s*: BigInt

  P256PublicKeyResult* {.role: {truthBuilder}.} = object
    ok*: bool
    point*: P256AffinePoint
    err*: string

  EcdsaSignResult* {.role: {truthBuilder}.} = object
    ok*: bool
    signature*: EcdsaSignature
    err*: string

  NonceState = object
    ## RFC 6979 section 3.2: the two running values the nonces come out of.
    K, V: array[sha256DigestBytes, byte]

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `bigOfNum`; pitfall: public values only, a bigint drops leading zeros.
proc bigOfNum(a: Num256): BigInt {.role: {helper}.} =
  ## a: a PUBLIC number -> the same number as a bigint.
  result = bigFromBytesBe(numToBytes(a))

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `numOfBig`; pitfall: the caller has checked that the value is below 2^256.
proc numOfBig(a: BigInt): Num256 {.role: {helper}.} =
  ## a: a public number below 2^256 -> its eight limbs.
  var
    B: seq[byte] = bigToBytesBe(a, p256FieldBytes)
    F: array[p256FieldBytes, byte] = default(array[p256FieldBytes, byte])
  for i in 0 ..< p256FieldBytes:
    F[i] = B[i]
  result = numFromBytes(F)

# `const` rather than `let`: these hold BigInt values whose limbs are a seq,
# and a mutable global seq would make every signing path GC-unsafe, which in
# turn blocks use from a threaded server. Compile-time evaluation puts them in
# static storage instead.
const
  p256P* = bigOfNum(modP.m)     ## field prime
  p256N* = bigOfNum(modN.m)     ## group order
  p256Gx* = bigOfNum(fromMont(curveG.x, modP))
  p256Gy* = bigOfNum(fromMont(curveG.y, modP))

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `inRangeBit`; pitfall: avoid secret-dependent branches, indices, and unbounded secret lifetimes.
proc inRangeBit(k: Num256): uint32 {.role: {math}.} =
  ## k: a possibly secret number -> 1 when it is in 1 .. n-1, else 0.
  result = subBorrow(k, modN.m).borrow and (1'u32 - isZeroBit(k))

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `p256ScalarInRange`; pitfall: only the yes or no may leave this routine.
proc p256ScalarInRange*(d: P256Scalar): bool {.role: {sanitizer}.} =
  ## d: candidate private scalar -> whether it is in 1 .. n-1.
  result = inRangeBit(numFromBytes(d)) == 1'u32

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `p256ScalarFromBytes`; pitfall: reject malformed or non-canonical input before indexed access.
proc p256ScalarFromBytes*(A: openArray[byte]): tuple[ok: bool, d: P256Scalar] {.
    role: {sanitizer}.} =
  ## A: outside bytes -> a private scalar. Refused unless they are exactly
  ## 32 bytes whose value is in 1 .. n-1.
  if A.len != p256FieldBytes:
    return
  for i in 0 ..< p256FieldBytes:
    result.d[i] = A[i]
  result.ok = p256ScalarInRange(result.d)
  if not result.ok:
    secureClearBytes(result.d)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `curvePointOf`; pitfall: the point must have passed `isOnCurve`.
proc curvePointOf(A: P256AffinePoint): CurvePoint {.role: {helper}.} =
  ## A: a public point already checked with `isOnCurve` -> its computing form.
  result.x = toMont(numOfBig(A.x), modP)
  result.y = toMont(numOfBig(A.y), modP)
  result.z = modP.one

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `isOnCurve`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc isOnCurve*(A: P256AffinePoint): bool {.role: {math}.} =
  ## A: candidate affine point checked against y^2 = x^3 - 3x + b.
  if A.infinity:
    return false
  if bigCmp(A.x, p256P) >= 0 or bigCmp(A.y, p256P) >= 0:
    return false
  result = onCurve(numOfBig(A.x), numOfBig(A.y))

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `encodeUncompressedPoint`; pitfall: match scalar ranges, reductions, lane order, and fixed public loop bounds.
proc encodeUncompressedPoint*(A: P256AffinePoint): seq[byte] {.
    role: {dataWriter}.} =
  ## A: affine point serialized as the SEC 1 uncompressed encoding.
  if A.infinity:
    return @[0'u8]
  result = @[0x04'u8]
  result.add(bigToBytesBe(A.x, p256FieldBytes))
  result.add(bigToBytesBe(A.y, p256FieldBytes))

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `decodeUncompressedPoint`; pitfall: reject malformed or non-canonical input before indexed access.
proc decodeUncompressedPoint*(A: openArray[byte]): P256PublicKeyResult {.
    role: {parser}.} =
  ## A: SEC 1 uncompressed point, validated against the curve equation.
  if A.len != 1 + 2 * p256FieldBytes:
    result.err = "P-256 point must be 65 uncompressed bytes"
    return
  if A[0] != 0x04'u8:
    result.err = "only uncompressed P-256 points are accepted"
    return
  result.point.x = bigFromBytesBe(A[1 .. p256FieldBytes])
  result.point.y = bigFromBytesBe(A[1 + p256FieldBytes .. 2 * p256FieldBytes])
  if not isOnCurve(result.point):
    result.err = "P-256 point is not on the curve"
    return
  result.ok = true

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `parseP256Spki`; pitfall: reject malformed or non-canonical input before indexed access.
proc parseP256Spki*(A: openArray[byte]): P256PublicKeyResult {.
    role: {truthBuilder}.} =
  ## A: DER SubjectPublicKeyInfo carrying an `id-ecPublicKey` prime256v1 key.
  var
    R: DerReadResult = default(DerReadResult)
    C, alg: tuple[ok: bool, children: seq[DerElement], err: string] = default(tuple[ok: bool, children: seq[DerElement], err: string])
    O, curve: tuple[ok: bool, value, err: string] = default(tuple[ok: bool, value, err: string])
    shape: string = ""
  R = readDerElement(A, 0)
  if not R.ok:
    result.err = R.err
    return
  if R.element.endOffset != A.len:
    result.err = "SubjectPublicKeyInfo has trailing bytes"
    return
  shape = requireDerShape(R.element, dcUniversal, derTagSequence, true)
  if shape.len > 0:
    result.err = shape
    return
  C = readDerChildren(A, R.element)
  if not C.ok:
    result.err = C.err
    return
  if C.children.len != 2:
    result.err = "SubjectPublicKeyInfo must have two fields"
    return
  alg = readDerChildren(A, C.children[0])
  if not alg.ok:
    result.err = alg.err
    return
  if alg.children.len != 2:
    result.err = "EC AlgorithmIdentifier needs an explicit named curve"
    return
  O = decodeDerOid(A, alg.children[0])
  if not O.ok:
    result.err = O.err
    return
  if O.value != oidEcPublicKey:
    result.err = "public-key algorithm is not id-ecPublicKey"
    return
  curve = decodeDerOid(A, alg.children[1])
  if not curve.ok:
    result.err = curve.err
    return
  if curve.value != oidPrime256v1:
    result.err = "only the prime256v1 named curve is supported"
    return
  shape = requireDerShape(C.children[1], dcUniversal, derTagBitString, false)
  if shape.len > 0:
    result.err = shape
    return
  if C.children[1].contentLen < 1 or A[C.children[1].contentStart] != 0'u8:
    result.err = "EC public key BIT STRING must be octet aligned"
    return
  result = decodeUncompressedPoint(
    A[C.children[1].contentStart + 1 ..< C.children[1].endOffset])

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `parseP256PublicKeyPem`; pitfall: reject malformed or non-canonical input before indexed access.
proc parseP256PublicKeyPem*(s: string): P256PublicKeyResult {.
    role: {orchestrator}.} =
  ## s: PEM text holding a `PUBLIC KEY` SPKI block.
  var P = readPemBlock(s, "PUBLIC KEY")
  if not P.ok:
    result.err = P.err
    return
  result = parseP256Spki(P.pemBlock.der)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `parseEcdsaSignatureDer`; pitfall: reject malformed or non-canonical input before indexed access.
proc parseEcdsaSignatureDer*(A: openArray[byte]): tuple[
    ok: bool, sig: EcdsaSignature, err: string] {.role: {parser}.} =
  ## A: DER `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`.
  var
    R: DerReadResult
    C: tuple[ok: bool, children: seq[DerElement], err: string] = default(tuple[ok: bool, children: seq[DerElement], err: string])
    shape: string = ""
  R = readDerElement(A, 0)
  if not R.ok:
    result.err = R.err
    return
  if R.element.endOffset != A.len:
    result.err = "ECDSA signature has trailing bytes"
    return
  shape = requireDerShape(R.element, dcUniversal, derTagSequence, true)
  if shape.len > 0:
    result.err = shape
    return
  C = readDerChildren(A, R.element)
  if not C.ok:
    result.err = C.err
    return
  if C.children.len != 2:
    result.err = "ECDSA signature must have r and s"
    return
  shape = validateDerInteger(A, C.children[0], false)
  if shape.len > 0:
    result.err = shape
    return
  shape = validateDerInteger(A, C.children[1], false)
  if shape.len > 0:
    result.err = shape
    return
  result.sig.r = bigFromBytesBe(derContent(A, C.children[0]))
  result.sig.s = bigFromBytesBe(derContent(A, C.children[1]))
  result.ok = true

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `encodeDerInteger`; pitfall: emit the unique canonical wire representation and enforce exact bounds.
proc encodeDerInteger(v: BigInt): seq[byte] {.role: {dataWriter}.} =
  ## v: non-negative value encoded as a minimal DER INTEGER.
  var
    body: seq[byte] = bigToBytesBe(v, max(1, bigByteLen(v)))
    i: int = 0
  while i + 1 < body.len and body[i] == 0'u8 and (body[i + 1] and 0x80'u8) == 0'u8:
    i = i + 1
  body = body[i .. ^1]
  if (body[0] and 0x80'u8) != 0'u8:
    body.insert(0'u8, 0)
  result = @[derTagInteger, byte(body.len)]
  result.add(body)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `encodeEcdsaSignatureDer`; pitfall: avoid secret-dependent branches, indices, and unbounded secret lifetimes.
proc encodeEcdsaSignatureDer*(S: EcdsaSignature): seq[byte] {.
    role: {dataWriter}.} =
  ## S: signature serialized as a DER Ecdsa-Sig-Value.
  var body: seq[byte] = encodeDerInteger(S.r)
  body.add(encodeDerInteger(S.s))
  result = @[byte(0x30'u8), byte(body.len)]
  result.add(body)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `digestToNum`; pitfall: a digest wider than 256 bits is cut to its leftmost 256 bits.
proc digestToNum(digest: openArray[byte]): Num256 {.role: {math}.} =
  ## digest: message hash -> the number mod n that is signed (SEC 1, 4.1.3).
  ## A longer hash (SHA-384 with P-256) gives its first 32 bytes, a shorter
  ## one gets zeros in front.
  var
    F: array[p256FieldBytes, byte] = default(array[p256FieldBytes, byte])
    n: int = min(digest.len, p256FieldBytes)
  for i in 0 ..< n:
    F[p256FieldBytes - n + i] = digest[i]
  result = reduceOnce(numFromBytes(F), 0'u32, modN)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `ecdsaVerifyP256WithDigest`; pitfall: fail closed and preserve canonical, constant-time comparison where secrets are involved.
proc ecdsaVerifyP256WithDigest*(pub: P256AffinePoint, digest: openArray[byte],
    sig: EcdsaSignature): bool {.role: {math}.} =
  ## pub/digest/sig: public key, pre-computed message hash, and signature.
  ## Lets callers verify chains whose signature hash is not SHA-256.
  ##   w = 1/s    R = (e w) G + (r w) pub    valid when R.x mod n = r
  var
    r, w, u1, u2: Num256 = default(Num256)
    R: CurvePoint = default(CurvePoint)
  if not isOnCurve(pub):
    return false
  if bigIsZero(sig.r) or bigIsZero(sig.s):
    return false
  if bigCmp(sig.r, p256N) >= 0 or bigCmp(sig.s, p256N) >= 0:
    return false
  r = numOfBig(sig.r)
  w = modInv(toMont(numOfBig(sig.s), modN), modN)
  u1 = modMul(digestToNum(digest), w, modN)
  u2 = modMul(r, w, modN)
  R = pointAdd(scalarMul(u1, curveG), scalarMul(u2, curvePointOf(pub)))
  if isZeroBit(R.z) == 1'u32:
    return false
  result = reduceOnce(affineCoordinates(R).x, 0'u32, modN) == r

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `ecdsaVerifyP256`; pitfall: fail closed and preserve canonical, constant-time comparison where secrets are involved.
proc ecdsaVerifyP256*(pub: P256AffinePoint, msg: openArray[byte],
    sig: EcdsaSignature): bool {.role: {math}.} =
  ## pub/msg/sig: public key, signed message, and candidate signature.
  ## The ordinary case: hash the message with SHA-256, then run the one
  ## verification above. Only the hash differs between the two, so only
  ## the hash is written twice.
  result = ecdsaVerifyP256WithDigest(pub, sha256Hash(msg), sig)

## ╭⟢ The nonce (RFC 6979)
##
##   K = 00..00, V = 01..01
##   K = HMAC(K, V | 00 | d | e)    V = HMAC(K, V)
##   K = HMAC(K, V | 01 | d | e)    V = HMAC(K, V)
##   then, for each nonce asked for:
##     V = HMAC(K, V)               <- the candidate, taken when in 1 .. n-1
##     K = HMAC(K, V | 00)          V = HMAC(K, V)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `mixKey`; pitfall: avoid secret-dependent branches, indices, and unbounded secret lifetimes.
proc mixKey(S: var NonceState, d: P256Scalar, e: array[p256FieldBytes, byte],
    round: byte) {.role: {math}.} =
  ## S/d/e/round: put the private scalar and the hash into K, then renew V.
  var
    B: array[97, byte] = default(array[97, byte])
  for i in 0 ..< 32:
    B[i] = S.V[i]
    B[33 + i] = d[i]
    B[65 + i] = e[i]
  B[32] = round
  S.K = hmacSha256(S.K, B)
  S.V = hmacSha256(S.K, S.V)
  secureClearBytes(B)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `initNonces`; pitfall: the hash enters reduced mod n (RFC 6979 `bits2octets`).
proc initNonces(d: P256Scalar, e: Num256): NonceState {.role: {truthBuilder}.} =
  ## d/e: private scalar and the message hash mod n.
  for i in 0 ..< sha256DigestBytes:
    result.V[i] = 0x01'u8
  mixKey(result, d, numToBytes(e), 0x00'u8)
  mixKey(result, d, numToBytes(e), 0x01'u8)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `nextNonce`; pitfall: only the fact that a candidate was thrown away may show, never its value.
proc nextNonce(S: var NonceState): Num256 {.role: {math}.} =
  ## S -> the next nonce in 1 .. n-1. A candidate outside is dropped; that
  ## happens once in 2^32 and says nothing about the nonce that is used.
  var
    B: array[33, byte] = default(array[33, byte])
    usable: bool = false
  while not usable:
    S.V = hmacSha256(S.K, S.V)
    result = numFromBytes(S.V)
    usable = inRangeBit(result) == 1'u32
    for i in 0 ..< 32:
      B[i] = S.V[i]
    S.K = hmacSha256(S.K, B)
    S.V = hmacSha256(S.K, S.V)
  secureClearBytes(B)

## ╭⟢ Signing, public key, ECDH

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `trySignWithNonce`; pitfall: avoid secret-dependent branches, indices, and unbounded secret lifetimes.
proc trySignWithNonce(d, e, k: Num256, S: var EcdsaSignature): bool {.
    role: {math}.} =
  ## d/e/k: private scalar, message hash mod n, nonce.
  ## S: receives (r, s). False when this nonce gives r = 0 or s = 0; the
  ## caller then takes the next one.
  ##   R = k*G   r = R.x mod n   s = (e + r d) / k mod n   s -> min(s, n - s)
  var
    r: Num256 = reduceOnce(affineCoordinates(scalarMul(k, curveG)).x, 0'u32, modN)
    w: Num256 = modInv(toMont(k, modN), modN)
    s: Num256 = modMul(modAdd(e, modMul(toMont(r, modN), d, modN), modN), w, modN)
    t: Num256 = subBorrow(modN.m, s).d
  secureClearPod(w)
  # Low-S normalization: many verifiers reject the larger of the two forms.
  s = select(maskOfBit(subBorrow(t, s).borrow), t, s)
  if (isZeroBit(r) or isZeroBit(s)) == 1'u32:
    return false
  # From here on r and s are public: they are the signature.
  S.r = bigOfNum(r)
  S.s = bigOfNum(s)
  result = true

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `ecdsaSignP256`; pitfall: avoid secret-dependent branches, indices, and unbounded secret lifetimes.
proc ecdsaSignP256*(d: P256Scalar, msg: openArray[byte]): EcdsaSignResult {.
    role: {math}.} =
  ## d/msg: private scalar and the message to sign (hashed with SHA-256).
  var
    e: Num256 = digestToNum(sha256Hash(msg))
    x: Num256 = numFromBytes(d)
    k: Num256 = default(Num256)
    N: NonceState = default(NonceState)
  if inRangeBit(x) == 0'u32:
    result.err = "P-256 private scalar is out of range"
    return
  N = initNonces(d, e)
  while not result.ok:
    k = nextNonce(N)
    result.ok = trySignWithNonce(x, e, k, result.signature)
  secureClearPod(x)
  secureClearPod(k)
  secureClearPod(N)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `p256PublicFromScalar`; pitfall: avoid secret-dependent branches, indices, and unbounded secret lifetimes.
proc p256PublicFromScalar*(d: P256Scalar): P256AffinePoint {.role: {math}.} =
  ## d: private scalar whose public point is derived.
  ## Raises ValueError when d is not in 1 .. n-1.
  var
    A: tuple[x, y: Num256] = default(tuple[x, y: Num256])
  if not p256ScalarInRange(d):
    raise newException(ValueError, "P-256 private scalar is out of range")
  A = affineCoordinates(scalarMul(numFromBytes(d), curveG))
  result.x = bigOfNum(A.x)
  result.y = bigOfNum(A.y)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve arithmetic, key generation, signing, and verification algorithms for `p256Ecdh`; pitfall: avoid secret-dependent branches, indices, and unbounded secret lifetimes.
proc p256Ecdh*(d: P256Scalar, peer: P256AffinePoint): tuple[
    ok: bool, secret: seq[byte]] {.role: {math}.} =
  ## d/peer: local private scalar and the peer's public point (checked here).
  ## Returns the big-endian X coordinate, which is the TLS 1.3 shared secret.
  ## The group has prime order, so d in 1 .. n-1 never reaches infinity.
  var
    A: tuple[x, y: Num256] = default(tuple[x, y: Num256])
  if not isOnCurve(peer) or not p256ScalarInRange(d):
    return (ok: false, secret: @[])
  A = affineCoordinates(scalarMul(numFromBytes(d), curvePointOf(peer)))
  result = (ok: true, secret: @(numToBytes(A.x)))
  secureClearPod(A)
