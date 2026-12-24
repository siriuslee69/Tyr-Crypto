## Ed25519 sign/verify API included by ed25519_impl.nim.
##
## The points are in ed25519_points.nim, counting modulo L in ed25519_scalar.nim.

const
  neutralEncoded: Ed25519Bytes32 = block:
    var one: Ed25519Bytes32 = default(Ed25519Bytes32)
    one[0] = 1'u8
    one

## Reference: [RFC-8032] sections 5.1.1-5.1.7, Ed25519 arithmetic, encoding, signing, and verification; implementation support for the family algorithms for `toFixed32Ed`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc toFixed32Ed(input: openArray[byte], label: string): Ed25519Bytes32 =
  var i: int = 0
  if input.len != 32:
    raise newException(ValueError, "invalid Ed25519 " & label & " length")
  while i < 32:
    result[i] = input[i]
    inc i

## Reference: [RFC-8032] sections 5.1.1-5.1.7, Ed25519 arithmetic, encoding, signing, and verification; implementation support for the family algorithms for `toSeq32`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc toSeq32(input: Ed25519Bytes32): seq[byte] =
  var i: int = 0
  result = newSeq[byte](32)
  while i < 32:
    result[i] = input[i]
    inc i

## Reference: [RFC-8032] sections 5.1.1-5.1.7, Ed25519 arithmetic, encoding, signing, and verification; implementation support for the family algorithms for `toSeq64`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc toSeq64(input: Ed25519Bytes64): seq[byte] =
  var i: int = 0
  result = newSeq[byte](64)
  while i < 64:
    result[i] = input[i]
    inc i

## Reference: [RFC-8032] sections 5.1.1-5.1.7, Ed25519 arithmetic, encoding, signing, and verification; implementation support for the family algorithms for `clampDigestScalar`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc clampDigestScalar(h: Ed25519Bytes64): Ed25519Bytes32 =
  var i: int = 0
  while i < 32:
    result[i] = h[i]
    inc i
  result[0] = result[0] and 248'u8
  result[31] = (result[31] and 63'u8) or 64'u8

## Reference: [RFC-8032] sections 5.1.1-5.1.7, Ed25519 arithmetic, encoding, signing, and verification; implementation support for the family algorithms for `publicKeyFromSeed`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc publicKeyFromSeed(seed: Ed25519Bytes32): Ed25519Bytes32 =
  var
    h = ed25519Sha512Hash(seed)
    a = clampDigestScalar(h)
  defer:
    secureClearPod(h)
    secureClearPod(a)
  result = pointEncode(baseTimes(toWords(a)))

## Reference: [RFC-8032] sections 5.1.1-5.1.7, Ed25519 arithmetic, encoding, signing, and verification; implementation support for the family algorithms for `ed25519TyrPublicKey`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc ed25519TyrPublicKey*(seed: openArray[byte]): seq[byte] =
  var s = toFixed32Ed(seed, "seed")
  defer:
    secureClearPod(s)
  result = toSeq32(publicKeyFromSeed(s))

## Reference: [RFC-8032] sections 5.1.1-5.1.7, Ed25519 arithmetic, encoding, signing, and verification; implementation support for the family algorithms for `ed25519TyrKeypairFromSeed`; pitfall: keep transcript order, domain separation, sizes, and secret wiping exact.
proc ed25519TyrKeypairFromSeed*(seed: openArray[byte]): Ed25519Keypair =
  var
    s = toFixed32Ed(seed, "seed")
    pk = publicKeyFromSeed(s)
    i: int = 0
  defer:
    secureClearPod(s)
  result.publicKey = toSeq32(pk)
  result.secretKey = newSeq[byte](64)
  while i < 32:
    result.secretKey[i] = s[i]
    result.secretKey[i + 32] = pk[i]
    inc i

## Reference: [RFC-8032] sections 5.1.1-5.1.7, Ed25519 arithmetic, encoding, signing, and verification; implementation support for the family algorithms for `ed25519TyrKeypair`; pitfall: keep transcript order, domain separation, sizes, and secret wiping exact.
proc ed25519TyrKeypair*(): Ed25519Keypair =
  var seed = cryptoRandomBytes(32)
  defer:
    secureClearBytes(seed)
  result = ed25519TyrKeypairFromSeed(seed)

## Reference: [RFC-8032] sections 5.1.1-5.1.7, Ed25519 arithmetic, encoding, signing, and verification; implementation support for the family algorithms for `ed25519TyrSign`; pitfall: avoid secret-dependent branches, indices, and unbounded secret lifetimes.
proc ed25519TyrSign*(message, secretKey: openArray[byte]): seq[byte] =
  var
    seed: Ed25519Bytes32 = default(Ed25519Bytes32)
    publicKey: Ed25519Bytes32 = default(Ed25519Bytes32)
    expectedPublicKey: Ed25519Bytes32 = default(Ed25519Bytes32)
    h: Ed25519Bytes64 = default(Ed25519Bytes64)
    a: Ed25519Bytes32 = default(Ed25519Bytes32)
    prefixMsg: seq[byte] = default(seq[byte])
    rDigest: Ed25519Bytes64 = default(Ed25519Bytes64)
    r: Scalar = default(Scalar)
    rEncoded: Ed25519Bytes32 = default(Ed25519Bytes32)
    hramInput: seq[byte] = default(seq[byte])
    hramDigest: Ed25519Bytes64 = default(Ed25519Bytes64)
    hram: Scalar = default(Scalar)
    s: Ed25519Bytes32 = default(Ed25519Bytes32)
    sig: Ed25519Bytes64 = default(Ed25519Bytes64)
    i: int = 0
    publicDiff: uint8 = 0'u8
  defer:
    secureClearPod(seed)
    secureClearPod(expectedPublicKey)
    secureClearPod(h)
    secureClearPod(a)
    secureClearBytes(prefixMsg)
    secureClearPod(rDigest)
    secureClearPod(r)
  if secretKey.len != 64:
    raise newException(ValueError, "invalid Ed25519 secret key length")
  if message.len > high(int) - 64:
    raise newException(ValueError, "Ed25519 message is too large")
  while i < 32:
    seed[i] = secretKey[i]
    publicKey[i] = secretKey[i + 32]
    inc i
  expectedPublicKey = publicKeyFromSeed(seed)
  i = 0
  while i < expectedPublicKey.len:
    publicDiff = publicDiff or (expectedPublicKey[i] xor publicKey[i])
    inc i
  if publicDiff != 0'u8:
    raise newException(ValueError,
      "Ed25519 secret key public half does not match its seed")
  h = ed25519Sha512Hash(seed)
  a = clampDigestScalar(h)
  prefixMsg = newSeqOfCap[byte](32 + message.len)
  i = 32
  while i < 64:
    prefixMsg.add(h[i])
    inc i
  for b in message:
    prefixMsg.add(b)
  rDigest = ed25519Sha512Hash(prefixMsg)
  r = reduceDigest(rDigest)
  rEncoded = pointEncode(baseTimes(r))
  hramInput = newSeqOfCap[byte](64 + message.len)
  i = 0
  while i < 32:
    hramInput.add(rEncoded[i])
    inc i
  i = 0
  while i < 32:
    hramInput.add(publicKey[i])
    inc i
  for b in message:
    hramInput.add(b)
  hramDigest = ed25519Sha512Hash(hramInput)
  hram = reduceDigest(hramDigest)
  s = toBytes(scalarMulAdd(hram, toWords(a), r))
  i = 0
  while i < 32:
    sig[i] = rEncoded[i]
    sig[i + 32] = s[i]
    inc i
  result = toSeq64(sig)

## Reference: [RFC-8032] sections 5.1.1-5.1.7, Ed25519 arithmetic, encoding, signing, and verification; implementation support for the family algorithms for `ed25519TyrVerify`; pitfall: fail closed and preserve canonical, constant-time comparison where secrets are involved.
proc ed25519TyrVerify*(message, signature, publicKey: openArray[byte]): bool =
  ## Reference: RFC 8032 section 5.1.7, with the strict subgroup policy
  ## analyzed in `Taming the many EdDSAs`, section 3. Canonical encodings,
  ## S < L, and non-identity prime-subgroup A/R are all required before the
  ## group equation. This is intentionally stricter than RFC 8032's permitted
  ## cofactored equation and rejects mixed-order encodings.
  ##
  ## R is worked out instead of read: R = [S]B - [h]A, and its one canonical
  ## spelling is compared with the bytes in the signature. B and A lie in the
  ## prime subgroup, so what comes out does too: no second subgroup test, and a
  ## non-canonical or mixed-order R can never equal it.
  var
    sigR: Ed25519Bytes32 = default(Ed25519Bytes32)
    sigS: Ed25519Bytes32 = default(Ed25519Bytes32)
    pk: Ed25519Bytes32 = default(Ed25519Bytes32)
    aPoint, hA: Point = default(Point)
    hramInput: seq[byte] = default(seq[byte])
    hramDigest: Ed25519Bytes64 = default(Ed25519Bytes64)
    hram: Scalar = default(Scalar)
    i: int = 0
  if signature.len != 64 or publicKey.len != 32:
    return false
  if message.len > high(int) - 64:
    return false
  while i < 32:
    sigR[i] = signature[i]
    sigS[i] = signature[i + 32]
    pk[i] = publicKey[i]
    inc i
  if not scalarIsCanonical(toWords(sigS)) or sigR == neutralEncoded or
      pk == neutralEncoded:
    return false
  if not pointDecode(aPoint, pk):
    return false
  hramInput = newSeqOfCap[byte](64 + message.len)
  i = 0
  while i < 32:
    hramInput.add(sigR[i])
    inc i
  i = 0
  while i < 32:
    hramInput.add(pk[i])
    inc i
  for b in message:
    hramInput.add(b)
  hramDigest = ed25519Sha512Hash(hramInput)
  hram = reduceDigest(hramDigest)
  if not timesInGroup(hA, aPoint, hram):
    return false
  result = pointEncode(pointMinus(baseTimes(toWords(sigS)), hA)) == sigR

when defined(amd64) or defined(i386):
  ## Reference: [RFC-8032] sections 5.1.1-5.1.7, Ed25519 arithmetic, encoding, signing, and verification; implementation support for the family algorithms for `ed25519TyrSignSse2x`; pitfall: avoid secret-dependent branches, indices, and unbounded secret lifetimes.
  proc ed25519TyrSignSse2x*(messages: array[2, seq[byte]],
      secretKeys: array[2, seq[byte]]): array[2, seq[byte]] =
    var lane: int = 0
    while lane < 2:
      result[lane] = ed25519TyrSign(messages[lane], secretKeys[lane])
      inc lane

  ## Reference: [RFC-8032] sections 5.1.1-5.1.7, Ed25519 arithmetic, encoding, signing, and verification; implementation support for the family algorithms for `ed25519TyrVerifySse2x`; pitfall: fail closed and preserve canonical, constant-time comparison where secrets are involved.
  proc ed25519TyrVerifySse2x*(messages, signatures, publicKeys: array[2, seq[byte]]): array[2, bool] =
    var lane: int = 0
    while lane < 2:
      result[lane] = ed25519TyrVerify(messages[lane], signatures[lane], publicKeys[lane])
      inc lane

when defined(avx2):
  ## Reference: [RFC-8032] sections 5.1.1-5.1.7, Ed25519 arithmetic, encoding, signing, and verification; implementation support for the family algorithms for `ed25519TyrSignAvx4x`; pitfall: avoid secret-dependent branches, indices, and unbounded secret lifetimes.
  proc ed25519TyrSignAvx4x*(messages: array[4, seq[byte]],
      secretKeys: array[4, seq[byte]]): array[4, seq[byte]] =
    var lane: int = 0
    while lane < 4:
      result[lane] = ed25519TyrSign(messages[lane], secretKeys[lane])
      inc lane

  ## Reference: [RFC-8032] sections 5.1.1-5.1.7, Ed25519 arithmetic, encoding, signing, and verification; implementation support for the family algorithms for `ed25519TyrVerifyAvx4x`; pitfall: fail closed and preserve canonical, constant-time comparison where secrets are involved.
  proc ed25519TyrVerifyAvx4x*(messages, signatures, publicKeys: array[4, seq[byte]]): array[4, bool] =
    var lane: int = 0
    while lane < 4:
      result[lane] = ed25519TyrVerify(messages[lane], signatures[lane], publicKeys[lane])
      inc lane
