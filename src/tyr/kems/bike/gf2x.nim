## --------------------------------------------------------------------
## BIKE GF2X <- portable polynomial arithmetic over GF(2)[x]/(x^r - 1)
## --------------------------------------------------------------------

import std/bitops

import ./params
import ./types
import ./util
import ../../helpers/otter_support

when defined(sse2) or defined(neon) or defined(arm64) or defined(aarch64):
  import ./simd_words

const
  bikeKSqrThreshold = 64

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; finite-field, ring, and transform arithmetic for `gf2xModAdd`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc gf2xModAdd*(C: var BikePadPoly, A, B: BikePadPoly) =
  ## Compute `C = A + B mod 2` over padded qwords.
  var
    i: int = 0
  when defined(sse2) or defined(neon) or defined(arm64) or defined(aarch64):
    i = xorWords128(C, A, B, bikeRPaddedQWords)
  while i < bikeRPaddedQWords:
    C[i] = A[i] xor B[i]
    i = i + 1

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; finite-field, ring, and transform arithmetic for `mulLow`; pitfall: at most 15 ones may meet in one place, or they carry into the next digit; only the topmost place can collect 16, and what it carries falls off the end.
proc mulLow(a, b: uint64): uint64 {.inline.} =
  ## a/b: two bit polynomials -> the low 64 bits of their product.
  ##
  ## An ordinary multiplication does the same shifting, but it ADDS, and
  ## adding carries into the next bit. So each number is split into four parts
  ## that use only every fourth bit:
  ##
  ##   a = ...hgfe dcba   ->   part 0:  ...000e 000a
  ##                           part 1:  ...00f0 00b0     and so on
  ##
  ## Now every bit has three empty places above it that take the carries, and
  ## masking them away afterwards leaves exactly the exclusive-or. There is no
  ## table, no comparison and no mask made from a secret bit: nothing a
  ## compiler could turn into an `if`.
  const
    m0 = 0x1111111111111111'u64
    m1 = 0x2222222222222222'u64
    m2 = 0x4444444444444444'u64
    m3 = 0x8888888888888888'u64
  var
    a0: uint64 = a and m0
    a1: uint64 = a and m1
    a2: uint64 = a and m2
    a3: uint64 = a and m3
    b0: uint64 = b and m0
    b1: uint64 = b and m1
    b2: uint64 = b and m2
    b3: uint64 = b and m3
  result = ((a0 * b0) xor (a1 * b3) xor (a2 * b2) xor (a3 * b1)) and m0
  result = result or
    (((a0 * b1) xor (a1 * b0) xor (a2 * b3) xor (a3 * b2)) and m1)
  result = result or
    (((a0 * b2) xor (a1 * b1) xor (a2 * b0) xor (a3 * b3)) and m2)
  result = result or
    (((a0 * b3) xor (a1 * b2) xor (a2 * b1) xor (a3 * b0)) and m3)

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; finite-field, ring, and transform arithmetic for `gf2xMulBasePort`; pitfall: the product has 127 bits, so the mirrored half comes out one place too high.
proc gf2xMulBasePort(C: var seq[uint64], cOff: int, a, b: uint64) =
  ## C/cOff/a/b: where the two result words go, and the two bit polynomials.
  ## The high half is the low half of the mirrored numbers, mirrored back:
  ##   high(a * b) = mirror(low(mirror(a) * mirror(b))) shr 1
  C[cOff] = mulLow(a, b)
  C[cOff + 1] = reverseBits(mulLow(reverseBits(a), reverseBits(b))) shr 1

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; finite-field, ring, and transform arithmetic for `gf2xSqrPort`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc gf2xSqrPort(A: BikePadPoly): BikeDoublePadPoly =
  var
    i: int = 0
  result = newDoublePadPoly()
  i = 0
  while i < bikeRQWords:
    gf2xMulBasePort(result, 2 * i, A[i], A[i])
    i = i + 1

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; finite-field, ring, and transform arithmetic for `gf2xRedPort`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc gf2xRedPort(A: BikeDoublePadPoly): BikePadPoly =
  var
    i: int = 0
    vt0: uint64 = 0
    vt1: uint64 = 0
    vt2: uint64 = 0
  result = newPadPoly()
  i = 0
  while i < bikeRQWords:
    vt0 = A[i]
    vt1 = A[i + bikeRQWords] shl bikeLastRQWordTrail
    vt2 = A[i + bikeRQWords - 1] shr bikeLastRQWordLead
    result[i] = vt0 xor (vt1 or vt2)
    i = i + 1
  result[bikeRQWords - 1] = result[bikeRQWords - 1] and bikeLastRQWordMask
  i = bikeRQWords
  while i < bikeRPaddedQWords:
    result[i] = 0'u64
    i = i + 1

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; finite-field, ring, and transform arithmetic for `karatsubaAdd1`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc karatsubaAdd1(alah, blbh: var seq[uint64], A, B: seq[uint64],
    aOff, bOff, qLen: int) =
  var
    i: int = 0
  i = 0
  while i < qLen:
    alah[i] = A[aOff + i] xor A[aOff + qLen + i]
    blbh[i] = B[bOff + i] xor B[bOff + qLen + i]
    i = i + 1

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; finite-field, ring, and transform arithmetic for `karatsubaAdd2`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc karatsubaAdd2(Z: var seq[uint64], X, Y: seq[uint64], xOff, yOff, qLen: int) =
  var
    i: int = 0
  i = 0
  while i < qLen:
    Z[i] = X[xOff + i] xor Y[yOff + i]
    i = i + 1

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; finite-field, ring, and transform arithmetic for `karatsubaAdd3`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc karatsubaAdd3(C: var seq[uint64], cOff: int, mid: seq[uint64], qLen: int) =
  var
    i: int = 0
    vr0: uint64 = 0
    vr1: uint64 = 0
    vr2: uint64 = 0
    vr3: uint64 = 0
    vt: uint64 = 0
  i = 0
  while i < qLen:
    vr0 = C[cOff + i]
    vr1 = C[cOff + qLen + i]
    vr2 = C[cOff + (2 * qLen) + i]
    vr3 = C[cOff + (3 * qLen) + i]
    vt = mid[i]
    C[cOff + qLen + i] = vt xor vr0 xor vr1
    C[cOff + (2 * qLen) + i] = vt xor vr2 xor vr3
    i = i + 1

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; finite-field, ring, and transform arithmetic for `karatsuba`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc karatsuba(C: var seq[uint64], cOff: int, A, B: seq[uint64], aOff, bOff,
    qLen, qPad: int, sec: var seq[uint64], secOff: int) =
  ## Paper note: BIKE's current spec uses GF(2) polynomial multiplication over
  ## padded r-bit words; this recursive Karatsuba tree is the local performance
  ## implementation before reduction modulo `x^r - 1`.
  var
    half: int = 0
    alah: seq[uint64] = @[]
    blbh: seq[uint64] = @[]
    tmp: seq[uint64] = @[]
  if qLen <= 1:
    gf2xMulBasePort(C, cOff, A[aOff], B[bOff])
    return

  half = qPad shr 1
  karatsuba(C, cOff, A, B, aOff, bOff, min(qLen, half), half, sec, secOff + (3 * half))
  if qLen <= half:
    return

  karatsuba(C, cOff + (2 * half), A, B, aOff + half, bOff + half, qLen - half, half,
    sec, secOff + (3 * half))

  alah = newSeq[uint64](half)
  blbh = newSeq[uint64](half)
  tmp = newSeq[uint64](half)
  karatsubaAdd1(alah, blbh, A, B, aOff, bOff, half)
  karatsubaAdd2(tmp, C, C, cOff + half, cOff + (2 * half), half)
  karatsuba(C, cOff + half, alah, blbh, 0, 0, half, half, sec, secOff + (3 * half))
  karatsubaAdd3(C, cOff, tmp, half)

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; finite-field, ring, and transform arithmetic for `toPadSeq`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc toPadSeq(A: BikePadPoly): seq[uint64] =
  result = newSeq[uint64](bikeRPaddedQWords)
  var
    i: int = 0
  i = 0
  while i < bikeRPaddedQWords:
    result[i] = A[i]
    i = i + 1

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; finite-field, ring, and transform arithmetic for `gf2xModMul`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc gf2xModMul*(A, B: BikePadPoly): BikePadPoly =
  ## Multiply two padded BIKE polynomials modulo `x^r - 1`.
  ## Paper note: this is the concrete BIKE-spec multiplication call site that
  ## uses the Karatsuba product above and then folds the double-size product.
  otterSpan("bike.gf2xModMul"):
    var
      c: seq[uint64] = @[]
      aSeq: seq[uint64] = @[]
      bSeq: seq[uint64] = @[]
      sec: seq[uint64] = @[]
      dbl: BikeDoublePadPoly = @[]
      i: int = 0
    c = newSeq[uint64](bikeRPaddedQWords * 2)
    aSeq = toPadSeq(A)
    bSeq = toPadSeq(B)
    sec = newSeq[uint64](bikeRPaddedQWords * 3)
    karatsuba(c, 0, aSeq, bSeq, 0, 0, bikeRQWords, bikeRPaddedQWords, sec, 0)
    dbl = newDoublePadPoly()
    i = 0
    while i < dbl.len:
      dbl[i] = c[i]
      i = i + 1
    result = gf2xRedPort(dbl)
    zeroWords(c)
    zeroWords(aSeq)
    zeroWords(bSeq)
    zeroWords(sec)
    zeroWords(dbl)

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; finite-field, ring, and transform arithmetic for `kSqrPort`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc kSqrPort*(A: BikePadPoly, lParam: int): BikePadPoly =
  var
    rawA: BikeRawPoly = default(BikeRawPoly)
    rawC: BikeRawPoly = default(BikeRawPoly)
    idx: int = 0
    pos: int = 0
  rawA = padPolyToRaw(A)
  idx = 0
  while idx < bikeRBytes * 8:
    pos = (lParam * idx) mod bikeRBits
    rawC[idx shr 3] = rawC[idx shr 3] or
      byte(getBitRaw(rawA, pos) shl (idx and 7))
    idx = idx + 1
  maskRawLastByte(rawC)
  result = rawToPadPoly(rawC)

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; finite-field, ring, and transform arithmetic for `gf2xModSqrInPlace`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc gf2xModSqrInPlace(A: var BikePadPoly) =
  var
    dbl: BikeDoublePadPoly = @[]
  dbl = gf2xSqrPort(A)
  A = gf2xRedPort(dbl)
  zeroWords(dbl)

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; finite-field, ring, and transform arithmetic for `repeatedSquaring`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc repeatedSquaring(A: BikePadPoly, numSqrs: int): BikePadPoly =
  var
    i: int = 0
  result = toPadSeq(A)
  i = 0
  while i < numSqrs:
    gf2xModSqrInPlace(result)
    i = i + 1

## Reference: [BIKE-5.2] sections 2-4, BIKE KEM and BGF decoder algorithms; finite-field, ring, and transform arithmetic for `gf2xModInv`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc gf2xModInv*(A: BikePadPoly): BikePadPoly =
  ## Invert a BIKE-L1 polynomial modulo `x^r - 1`.
  ## Paper note: inversion follows the BIKE exponentiation/squaring schedule from
  ## the spec, with repeated squaring and GF(2) multiplications using `gf2xModMul`.
  otterSpan("bike.gf2xModInv"):
    var
      f: BikePadPoly = @[]
      g: BikePadPoly = @[]
      t: BikePadPoly = @[]
      i: int = 0
    f = toPadSeq(A)
    t = toPadSeq(A)
    i = 1
    while i < bikeExp0K.len:
      if bikeExp0K[i - 1] <= bikeKSqrThreshold:
        g = repeatedSquaring(f, bikeExp0K[i - 1])
      else:
        g = kSqrPort(f, bikeExp0L[i - 1])
      f = gf2xModMul(g, f)
      if bikeExp1K[i] != 0:
        if bikeExp1K[i] <= bikeKSqrThreshold:
          g = repeatedSquaring(f, bikeExp1K[i])
        else:
          g = kSqrPort(f, bikeExp1L[i])
        t = gf2xModMul(g, t)
      i = i + 1
    gf2xModSqrInPlace(t)
    result = t
