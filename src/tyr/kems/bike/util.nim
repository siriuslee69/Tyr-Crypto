## -----------------------------------------------------------------
## BIKE Util <- serialization, masking, and constant-time helpers
## -----------------------------------------------------------------

import std/bitops
import ../../helpers/secure_memory

import ./params
import ./types

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `copyByteSeq`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc copyByteSeq*(A: openArray[byte]): seq[byte] =
  var
    i: int = 0
  result = newSeq[byte](A.len)
  i = 0
  while i < A.len:
    result[i] = A[i]
    i = i + 1

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `zeroBytes`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc zeroBytes*(A: var openArray[byte]) =
  var
    i: int = 0
  i = 0
  while i < A.len:
    A[i] = 0'u8
    i = i + 1

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `zeroWords`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc zeroWords*(A: var openArray[uint64]) =
  var
    i: int = 0
  i = 0
  while i < A.len:
    A[i] = 0'u64
    i = i + 1

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `zeroIndices`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc zeroIndices*(A: var openArray[uint32]) =
  var
    i: int = 0
  i = 0
  while i < A.len:
    A[i] = 0'u32
    i = i + 1

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `newPadPoly`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc newPadPoly*(): BikePadPoly =
  result = newSeq[uint64](bikeRPaddedQWords)

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `newDoublePadPoly`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc newDoublePadPoly*(): BikeDoublePadPoly =
  result = newSeq[uint64](bikeRPaddedQWords * 2)

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `newSyndrome`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc newSyndrome*(): BikeSyndrome =
  result = newSeq[uint64](bikeRQWords * 3)

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `newUpc`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc newUpc*(): BikeUpc =
  var
    i: int = 0
  i = 0
  while i < bikeSlices:
    result[i] = newSeq[uint64](bikeRPaddedQWords)
    i = i + 1

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `loadU32Le`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc loadU32Le*(A: openArray[byte], o: int): uint32 =
  result =
    uint32(A[o]) or
    (uint32(A[o + 1]) shl 8) or
    (uint32(A[o + 2]) shl 16) or
    (uint32(A[o + 3]) shl 24)

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `storeU32Le`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc storeU32Le*(A: var openArray[byte], o: int, v: uint32) =
  A[o] = byte(v and 0xff'u32)
  A[o + 1] = byte((v shr 8) and 0xff'u32)
  A[o + 2] = byte((v shr 16) and 0xff'u32)
  A[o + 3] = byte((v shr 24) and 0xff'u32)

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `secureCmp32`; pitfall: fail closed and preserve canonical, constant-time comparison where secrets are involved.
proc secureCmp32*(a, b: uint32): uint32 =
  var
    x: uint32 = 0
  x = a xor b
  ## the barrier (helpers/secure_memory) keeps callers' selects free of an `if`
  result = ctBarrier(uint32(1) xor uint32((x or (0'u32 - x)) shr 31))

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `secureL32Mask`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc secureL32Mask*(a, b: uint32): uint32 =
  result = ctBarrier(not uint32((uint64(a) - uint64(b)) shr 32))

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `secureCmpeq64Mask`; pitfall: fail closed and preserve canonical, constant-time comparison where secrets are involved.
proc secureCmpeq64Mask*(a, b: uint64): uint64 =
  var
    x: uint64 = 0
  x = a xor b
  result = ctBarrier(0'u64 - (uint64(1) xor ((x or (0'u64 - x)) shr 63)))

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `secureCmpBytes`; pitfall: fail closed and preserve canonical, constant-time comparison where secrets are involved.
proc secureCmpBytes*(A, B: openArray[byte]): uint32 =
  var
    i: int = 0
    acc: uint8 = 0
  if A.len != B.len:
    return 0'u32
  i = 0
  while i < A.len:
    acc = acc or (A[i] xor B[i])
    i = i + 1
  result = secureCmp32(uint32(acc), 0'u32)

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `maskRawLastByte`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc maskRawLastByte*(R: var BikeRawPoly) =
  R[bikeRBytes - 1] = R[bikeRBytes - 1] and bikeLastRByteMask

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `rawPolyPaddingIsCanonical`; pitfall: reject nonzero padding bits instead of silently aliasing another encoding.
proc rawPolyPaddingIsCanonical*(A: openArray[byte], o: int = 0): bool =
  if o < 0 or A.len < bikeRBytes or o > A.len - bikeRBytes:
    return false
  result = (A[o + bikeRBytes - 1] and (not bikeLastRByteMask)) == 0'u8

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `requireCanonicalRawPoly`; pitfall: reject nonzero padding bits instead of silently aliasing another encoding.
proc requireCanonicalRawPoly(A: openArray[byte], o: int, label: string) =
  if not rawPolyPaddingIsCanonical(A, o):
    raise newException(ValueError, label & " has nonzero padding bits")

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `rawToPadPoly`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc rawToPadPoly*(R: BikeRawPoly): BikePadPoly =
  var
    i: int = 0
    j: int = 0
    o: int = 0
  result = newPadPoly()
  i = 0
  o = 0
  while i < bikeRQWords:
    j = 0
    while j < 8 and o < bikeRBytes:
      result[i] = result[i] or (uint64(R[o]) shl (j * 8))
      j = j + 1
      o = o + 1
    i = i + 1
  result[bikeRQWords - 1] = result[bikeRQWords - 1] and bikeLastRQWordMask

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `padPolyToRaw`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc padPolyToRaw*(P: BikePadPoly): BikeRawPoly =
  var
    i: int = 0
    j: int = 0
    o: int = 0
    t: uint64 = 0
  i = 0
  o = 0
  while i < bikeRQWords:
    t = P[i]
    j = 0
    while j < 8 and o < bikeRBytes:
      result[o] = byte((t shr (j * 8)) and 0xff'u64)
      j = j + 1
      o = o + 1
    i = i + 1
  result[bikeRBytes - 1] = result[bikeRBytes - 1] and bikeLastRByteMask

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `getBitRaw`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc getBitRaw*(R: BikeRawPoly, pos: int): uint8 =
  result = uint8((R[pos shr 3] shr (pos and 7)) and 1'u8)

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `rBitsVectorWeight`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc rBitsVectorWeight*(R: BikeRawPoly): uint64 =
  var
    i: int = 0
    b: byte = 0
  i = 0
  while i < bikeRBytes - 1:
    result = result + uint64(countSetBits(R[i]))
    i = i + 1
  b = R[bikeRBytes - 1] and bikeLastRByteMask
  result = result + uint64(countSetBits(b))

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `serializePublicKey`; pitfall: emit the unique canonical wire representation and enforce exact bounds.
proc serializePublicKey*(R: BikeRawPoly): seq[byte] =
  result = copyByteSeq(R)

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `parsePublicKey`; pitfall: reject malformed or non-canonical input before indexed access.
proc parsePublicKey*(A: openArray[byte]): BikeRawPoly =
  var
    i: int = 0
  if A.len != bikePublicKeyBytes:
    raise newException(ValueError, "invalid BIKE public key length")
  requireCanonicalRawPoly(A, 0, "BIKE public key")
  i = 0
  while i < bikeRBytes:
    result[i] = A[i]
    i = i + 1
  result[bikeRBytes - 1] = result[bikeRBytes - 1] and bikeLastRByteMask

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `serializeCiphertext`; pitfall: emit the unique canonical wire representation and enforce exact bounds.
proc serializeCiphertext*(ct: BikeCiphertextRaw): seq[byte] =
  result = newSeq[byte](bikeCiphertextBytes)
  copyMem(addr result[0], unsafeAddr ct.c0[0], bikeRBytes)
  copyMem(addr result[bikeRBytes], unsafeAddr ct.c1[0], bikeMessageBytes)

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `parseCiphertext`; pitfall: reject malformed or non-canonical input before indexed access.
proc parseCiphertext*(A: openArray[byte]): BikeCiphertextRaw =
  var
    i: int = 0
  if A.len != bikeCiphertextBytes:
    raise newException(ValueError, "invalid BIKE ciphertext length")
  i = 0
  while i < bikeRBytes:
    result.c0[i] = A[i]
    i = i + 1
  result.c0[bikeRBytes - 1] = result.c0[bikeRBytes - 1] and bikeLastRByteMask
  i = 0
  while i < bikeMessageBytes:
    result.c1[i] = A[bikeRBytes + i]
    i = i + 1

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `serializeSecretKey`; pitfall: avoid secret-dependent branches, indices, and unbounded secret lifetimes.
proc serializeSecretKey*(S: BikeSecretKeyState): seq[byte] =
  var
    o: int = 0
    i: int = 0
    j: int = 0
  result = newSeq[byte](bikeSecretKeyBytes)
  o = 0
  i = 0
  while i < bikeN0:
    j = 0
    while j < bikeD:
      storeU32Le(result, o, S.wlist[i][j])
      o = o + 4
      j = j + 1
    i = i + 1
  i = 0
  while i < bikeN0:
    copyMem(addr result[o], unsafeAddr S.bin[i][0], bikeRBytes)
    o = o + bikeRBytes
    i = i + 1
  copyMem(addr result[o], unsafeAddr S.pk[0], bikeRBytes)
  o = o + bikeRBytes
  copyMem(addr result[o], unsafeAddr S.sigma[0], bikeMessageBytes)

## Reference: [BIKE-5.2] section 2.2, fixed-weight secret polynomial encoding; branch-free consistency check for `secretIndexListIsValid`; pitfall: the positions ARE the secret, so none of them may become a memory address.
proc secretIndexListIsValid(W: BikeIndexList, R: BikeRawPoly): uint32 =
  ## W/R: the positions of the ones, and the same secret as a bit string.
  ## 1 when they describe each other, else 0.
  ##
  ## Checked are: every position lies below r, no position appears twice, and
  ## the bit string has exactly these bits. Every position is held against
  ## every word, so the memory touched is the same for every key:
  ##
  ##   word i  =  OR over all positions w:  (w div 64 == i) ? bit (w mod 64) : 0
  ##
  ## Two equal positions would leave fewer than d bits set, so counting the
  ## bits at the end finds them.
  var
    word: uint64 = 0
    given: uint64 = 0
    diff: uint64 = 0
    weight: uint32 = 0
    inRange: uint32 = high(uint32)
    i: int = 0
    j: int = 0
  while j < bikeD:
    inRange = inRange and not secureL32Mask(W[j], uint32(bikeRBits))
    j = j + 1
  while i < bikeRQWords:
    word = 0
    j = 0
    while j < bikeD:
      word = word or ((1'u64 shl (W[j] and 63'u32)) and
        secureCmpeq64Mask(uint64(W[j] shr 6), uint64(i)))
      j = j + 1
    given = 0
    j = 0
    while j < 8 and i * 8 + j < bikeRBytes:
      given = given or (uint64(R[i * 8 + j]) shl (8 * j))
      j = j + 1
    diff = diff or (word xor given)
    weight = weight + uint32(countSetBits(word))
    i = i + 1
  result = inRange and secureCmp32(weight, uint32(bikeD)) and
    uint32(secureCmpeq64Mask(diff, 0'u64) and 1'u64)

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `parseSecretKey`; pitfall: reject malformed or non-canonical input before indexed access.
proc parseSecretKey*(A: openArray[byte]): BikeSecretKeyState =
  var
    o: int = 0
    i: int = 0
    j: int = 0
  if A.len != bikeSecretKeyBytes:
    raise newException(ValueError, "invalid BIKE secret key length")
  o = 0
  i = 0
  while i < bikeN0:
    j = 0
    while j < bikeD:
      result.wlist[i][j] = loadU32Le(A, o)
      o = o + 4
      j = j + 1
    i = i + 1
  i = 0
  while i < bikeN0:
    requireCanonicalRawPoly(A, o, "BIKE secret polynomial")
    copyMem(addr result.bin[i][0], unsafeAddr A[o], bikeRBytes)
    o = o + bikeRBytes
    i = i + 1
  requireCanonicalRawPoly(A, o, "BIKE secret public key")
  copyMem(addr result.pk[0], unsafeAddr A[o], bikeRBytes)
  o = o + bikeRBytes
  copyMem(addr result.sigma[0], unsafeAddr A[o], bikeMessageBytes)
  if (secretIndexListIsValid(result.wlist[0], result.bin[0]) and
      secretIndexListIsValid(result.wlist[1], result.bin[1])) != 1'u32:
    raise newException(ValueError, "BIKE secret indices do not match polynomial")

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `toSeed`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc toSeed*(A: openArray[byte], o: int = 0): BikeSeed =
  var
    i: int = 0
  if A.len - o < bikeSeedBytes:
    raise newException(ValueError, "invalid BIKE seed length")
  i = 0
  while i < bikeSeedBytes:
    result[i] = A[o + i]
    i = i + 1

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `rawErrorToPad`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc rawErrorToPad*(E: BikeRawError): array[bikeN0, BikePadPoly] =
  var
    i: int = 0
  i = 0
  while i < bikeN0:
    result[i] = rawToPadPoly(E[i])
    i = i + 1

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `padSliceToRaw`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc padSliceToRaw*(P: BikePadPoly): BikeRawPoly =
  result = padPolyToRaw(P)

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; canonical byte and polynomial encoding rules for `appendRawPoly`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc appendRawPoly*(dst: var seq[byte], R: BikeRawPoly) =
  var
    start: int = 0
  start = dst.len
  dst.setLen(start + bikeRBytes)
  copyMem(addr dst[start], unsafeAddr R[0], bikeRBytes)
