## ------------------------------------------------------------------------
## Ed25519 scalars <- counting modulo L, the number of points on the curve
## ------------------------------------------------------------------------
##
## A "scalar" says how often a point is added to itself. After L additions one
## is back at the start, so only the rest after dividing by L matters:
##
##   L = 2^252 + 27742317777372353535851937790883648493
##
## A scalar is 32 bytes on the wire and four 64-bit words here, lowest first.
##
##   SHA-512 digest (8 words) ──reduceWords──> scalar (4 words)
##   k, s, r                  ──scalarMulAdd──> k*s + r
##
## Dividing by estimate (Barrett's method): division is slow, so 1/L is
## prepared once as a whole number, `barrettMu` = 2^512 / L. Multiplying by it
## gives the quotient, at most 2 too small. What is left is therefore under
## 3 L, and taking L away twice, each time only if it fits, finishes it.
##
## The digest and `k*s + r` are secret while signing, so nothing here branches
## on them: "only if it fits" is a mask.

import ../../helpers/field25519

const
  orderL: array[4, uint64] = [
    0x5812631a5cf5d3ed'u64, 0x14def9dea2f79cd6'u64, 0'u64,
    0x1000000000000000'u64
  ]

type
  Scalar* = array[4, uint64]
  Digits16* = array[64, int8]
    ## a scalar as 64 digits from -8 to 8, each worth 16 times the one before

## Reference: [RFC-8032] section 5.1 for L, [HAC] algorithm 14.42 for the reduction; pitfall: every routine but `scalarIsCanonical` and `slidingDigits` must stay free of branches on its input.

proc geMask(a: Scalar): uint64 {.inline.} =
  ## a: all ones when a >= L, otherwise zero.
  var
    borrow: uint64 = 0
    d: uint64 = 0
    i: int = 0
  while i < 4:
    d = a[i] - orderL[i]
    borrow = uint64(a[i] < orderL[i]) or uint64(d < borrow)
    i = i + 1
  result = borrow - 1'u64

proc subOrder(a: var Scalar) {.inline.} =
  ## a: L is taken away once, if it fits.
  var
    mask: uint64 = geMask(a)
    borrow: uint64 = 0
    sub: uint64 = 0
    d: uint64 = 0
    less: uint64 = 0
    i: int = 0
  while i < 4:
    sub = orderL[i] and mask
    d = a[i] - sub
    less = uint64(a[i] < sub) or uint64(d < borrow)
    a[i] = d - borrow
    borrow = less
    i = i + 1

proc makeMu(): array[5, uint64] =
  ## 2^512 / L, by long division, one bit at a time. Runs while compiling.
  var
    rem: Scalar = default(Scalar)
    before: Scalar = default(Scalar)
    i: int = 512
    j: int = 0
  while i >= 0:
    j = 3
    while j > 0:
      rem[j] = (rem[j] shl 1) or (rem[j - 1] shr 63)
      j = j - 1
    rem[0] = (rem[0] shl 1) or uint64(i == 512)
    before = rem
    subOrder(rem)
    if before != rem:
      result[i div 64] = result[i div 64] or (1'u64 shl (i and 63))
    i = i - 1

const
  barrettMu: array[5, uint64] = makeMu()

proc addProduct[N, M, K: static int](R: var array[K, uint64],
    A: array[N, uint64], B: array[M, uint64]) {.inline.} =
  ## R/A/B: R = R + A * B, in words. Whatever does not fit into R is dropped.
  var
    lo, hi, carry: uint64 = 0
    i: int = 0
    j: int = 0
  while i < N:
    carry = 0
    j = 0
    while j < M and i + j < K:
      lo = R[i + j]
      hi = 0
      add64To128(lo, hi, carry)
      addMul(lo, hi, A[i], B[j])
      R[i + j] = lo
      carry = hi
      j = j + 1
    j = i + j
    while j < K:
      R[j] = R[j] + carry
      carry = uint64(R[j] < carry)
      j = j + 1
    i = i + 1

proc reduceWords(x: array[8, uint64]): Scalar =
  ## x: any number below 2^512 -> its rest after dividing by L.
  var
    high: array[5, uint64] = [x[3], x[4], x[5], x[6], x[7]]
    wide: array[10, uint64] = default(array[10, uint64])
    quotient: array[5, uint64] = default(array[5, uint64])
    back: array[5, uint64] = default(array[5, uint64])
    d: uint64 = 0
    borrow: uint64 = 0
    less: uint64 = 0
    i: int = 0
  addProduct(wide, high, barrettMu)
  while i < 5:
    quotient[i] = wide[i + 5]
    i = i + 1
  addProduct(back, quotient, orderL)
  i = 0
  while i < 4:
    d = x[i] - back[i]
    less = uint64(x[i] < back[i]) or uint64(d < borrow)
    result[i] = d - borrow
    borrow = less
    i = i + 1
  subOrder(result)
  subOrder(result)
  wipePod(high)
  wipePod(wide)
  wipePod(quotient)
  wipePod(back)

proc toWords*(s: openArray[byte]): Scalar {.inline.} =
  ## s: 32 bytes, lowest first -> four words, not reduced.
  result = [load64Le(s, 0), load64Le(s, 8), load64Le(s, 16), load64Le(s, 24)]

proc toBytes*(a: Scalar): array[32, byte] {.inline.} =
  ## a: four words -> 32 bytes, lowest first.
  store64Le(result, 0, a[0])
  store64Le(result, 8, a[1])
  store64Le(result, 16, a[2])
  store64Le(result, 24, a[3])

proc reduceDigest*(D: array[64, byte]): Scalar =
  ## D: a SHA-512 digest, read as one number with the lowest byte first.
  var
    x: array[8, uint64] = default(array[8, uint64])
    i: int = 0
  while i < 8:
    x[i] = load64Le(D, i * 8)
    i = i + 1
  result = reduceWords(x)
  wipePod(x)

proc scalarMulAdd*(k, s, r: Scalar): Scalar =
  ## k*s + r modulo L. The three may be any 256-bit numbers.
  var
    x: array[8, uint64] = [r[0], r[1], r[2], r[3], 0, 0, 0, 0]
  addProduct(x, k, s)
  result = reduceWords(x)
  wipePod(x)

proc scalarIsCanonical*(a: Scalar): bool {.inline.} =
  ## a: public scalar; true when it is below L.
  result = geMask(a) == 0'u64

proc toDigits16*(a: Scalar): Digits16 =
  ## a: secret scalar below 2^255 -> 64 digits from -8 to 8.
  ##
  ##   four bits give 0 .. 15; 8 .. 15 become -8 .. -1 and carry one upwards.
  ##
  ## With signs, a table needs 8 multiples of a point instead of 15.
  var
    carry: int8 = 0
    d: int8 = 0
    i: int = 0
  while i < 63:
    d = int8((a[i shr 4] shr (4 * (i and 15))) and 15'u64) + carry
    carry = (d + 8) shr 4
    result[i] = d - (carry shl 4)
    i = i + 1
  result[63] = int8((a[3] shr 60) and 15'u64) + carry
  wipePod(carry)
  wipePod(d)

proc slidingDigits*(a: Scalar): array[256, int8] =
  ## a: PUBLIC scalar below 2^253 -> digits worth 1, 2, 4, 8 ... Each is 0 or
  ## odd from -15 to 15, and after a digit that is not 0 come at least four
  ## that are. About one position in six needs an addition.
  var
    rest: Scalar = a
    d: int = 0
    i: int = 0
    j: int = 0
    before: uint64 = 0
  while i < 256:
    if (rest[0] and 1'u64) == 1'u64:
      d = int(rest[0] and 31'u64)
      rest[0] = rest[0] - uint64(d)
      if d > 15:
        j = 0
        before = rest[0]
        rest[0] = rest[0] + 32'u64
        while rest[j] < before and j < 3:
          j = j + 1
          before = rest[j]
          rest[j] = rest[j] + 1'u64
        d = d - 32
      result[i] = int8(d)
    j = 0
    while j < 3:
      rest[j] = (rest[j] shr 1) or (rest[j + 1] shl 63)
      j = j + 1
    rest[3] = rest[3] shr 1
    i = i + 1

proc orderDigits*(): array[256, int8] =
  ## `slidingDigits` of L itself, for the test "is this point in the group?".
  result = slidingDigits(orderL)
