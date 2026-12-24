## ------------------------------------------------------------------------
## Ed25519 points <- adding points of the curve, and the table for B
## ------------------------------------------------------------------------
##
## A "point" is a pair (x, y) with -x^2 + y^2 = 1 + d x^2 y^2. Two points can
## be added and give a third one. "[n]P" means P added to itself n times.
##
## Dividing is slow, so a point is kept as four numbers and divided once, at
## the end:
##
##   x = X / Z      y = Y / Z      T = X * Y / Z
##
## The three jobs, and how each keeps its number of additions low:
##
##   job                  who asks                     how
##   ───────────────────  ───────────────────────────  ──────────────────────────
##   [secret] B           signing, making a key        a table of multiples of B
##   [S] B                checking a signature         the same table
##   [h] A and [L] A      checking a signature         one walk for both
##
## ╭⟢ The table
##
## B, the "base point", never changes, so its multiples are worked out while
## compiling (`baseTable`, 30 KiB):
##
##   row i, column j   ->   [(j + 1) * 256^i] B        i = 0..31, j = 0..7
##
## A scalar is cut into 64 digits e0, e1, ... from -8 to 8, each worth 16
## times the one before. Row i serves the two digits 2i and 2i + 1:
##
##   sum the odd digits   e1 e3 e5 ...    32 additions
##   times 16                              4 doublings
##   sum the even digits  e0 e2 e4 ...    32 additions
##
## Bit by bit it would be 256 additions and 256 doublings.
##
## The digit is secret, and memory that is read leaves traces. So every look-up
## reads ALL eight columns and keeps the right one with a mask.

import ../../helpers/field25519
import ../../helpers/secure_memory
import ./ed25519_scalar

const
  fieldD: Field25519 = [
    929955233495203'u64, 466365720129213'u64, 1662059464998953'u64,
    2033849074728123'u64, 1442794654840575'u64
  ]
  fieldD2: Field25519 = [
    1859910466990425'u64, 932731440258426'u64, 1072319116312658'u64,
    1815898335770999'u64, 633789495995903'u64
  ]
  fieldSqrtM1: Field25519 = [
    1718705420411056'u64, 234908883556509'u64, 2233514472574048'u64,
    2117202627021982'u64, 765476049583133'u64
  ]

type
  Point* = object
    x, y, z, t: Field25519
  TablePoint = object
    ## a point with Z = 1, stored as what an addition needs of it
    yPlusX, yMinusX, xy2d: Field25519
  Scratch = object
    ## what one addition writes down on the way; wiped once, after the last
    a, b, c, d, e, f, g, h: Field25519
  BaseTable = array[32, array[8, TablePoint]]

## Reference: [RFC-8032] sections 5.1.3 and 5.1.4 for decoding and the addition formulas (they hold for every pair of points, the neutral one included), and Bernstein et al., "High-speed high-security signatures", section 4 for the table; pitfall: the digits of a secret must never pick a branch or an address.

proc finish(r: var Point, S: var Scratch, withT: static bool) {.inline.} =
  ## r/S: the last step that adding and doubling share. T is left out where
  ## the next step is a doubling, which does not read it.
  feMul(r.x, S.e, S.f)
  feMul(r.y, S.g, S.h)
  feMul(r.z, S.f, S.g)
  when withT:
    feMul(r.t, S.e, S.h)

proc pointAdd(r: var Point, p, q: Point, S: var Scratch) =
  ## r = p + q. `r` may be `p`.
  feSub(S.e, p.y, p.x)
  feSub(S.f, q.y, q.x)
  feMul(S.a, S.e, S.f)
  feAdd(S.e, p.y, p.x)
  feAdd(S.f, q.y, q.x)
  feMul(S.b, S.e, S.f)
  feMul(S.c, p.t, q.t)
  feMul(S.c, S.c, fieldD2)
  feMul(S.d, p.z, q.z)
  feAdd(S.d, S.d, S.d)
  feSub(S.e, S.b, S.a)
  feSub(S.f, S.d, S.c)
  feAdd(S.g, S.d, S.c)
  feAdd(S.h, S.b, S.a)
  finish(r, S, true)

proc addTablePoint(r: var Point, q: TablePoint, S: var Scratch) =
  ## r = r + q, two multiplications less than `pointAdd`.
  feSub(S.e, r.y, r.x)
  feMul(S.a, S.e, q.yMinusX)
  feAdd(S.e, r.y, r.x)
  feMul(S.b, S.e, q.yPlusX)
  feMul(S.c, r.t, q.xy2d)
  feAdd(S.d, r.z, r.z)
  feSub(S.e, S.b, S.a)
  feSub(S.f, S.d, S.c)
  feAdd(S.g, S.d, S.c)
  feAdd(S.h, S.b, S.a)
  finish(r, S, true)

proc pointDouble(r: var Point, S: var Scratch, withT: static bool) =
  ## r = r + r.
  feSq(S.a, r.x)
  feSq(S.b, r.y)
  feSq(S.c, r.z)
  feAdd(S.c, S.c, S.c)
  feAdd(S.h, S.a, S.b)
  feAdd(S.d, r.x, r.y)
  feSq(S.d, S.d)
  feSub(S.e, S.h, S.d)
  feSub(S.g, S.a, S.b)
  feAdd(S.f, S.c, S.g)
  finish(r, S, withT)

proc neutralPoint(): Point {.inline.} =
  ## The point that changes nothing when it is added: (0, 1).
  fe1(result.y)
  fe1(result.z)

proc negated(p: Point): Point {.inline.} =
  ## p: the point that cancels it, (-x, y).
  result = p
  feNeg(result.x, p.x)
  feNeg(result.t, p.t)

proc isNeutral(p: Point): bool =
  ## p: public point; true for (0, 1).
  var
    d: Field25519 = default(Field25519)
  feSub(d, p.y, p.z)
  result = feIsZero(p.x) and feIsZero(d)

## ╭⟢ bytes

proc pointEncode*(p: Point): array[32, byte] =
  ## p: y in 255 bits, and "x is odd" in the top bit.
  var
    zi, x, y: Field25519 = default(Field25519)
  feInvert(zi, p.z)
  feMul(x, p.x, zi)
  feMul(y, p.y, zi)
  result = feToBytes(y)
  result[31] = result[31] or (byte(feIsNegative(x)) shl 7)
  wipePod(zi)

proc pointDecode*(p: var Point, s: array[32, byte]): bool =
  ## p/s: public bytes -> point. False for bytes that are no point, for y of p
  ## or more (a second spelling of a small y), and for "x = 0 and odd".
  ##
  ##   x^2 = u / v,  u = y^2 - 1,  v = d y^2 + 1
  ##   x   = u v^3 (u v^7)^((p-5)/8)    the root, or sqrt(-1) times off
  var
    y, u, v, v3, x, check, t: Field25519 = default(Field25519)
    yBytes: array[32, byte] = s
    odd: bool = (s[31] shr 7) == 1'u8
  yBytes[31] = yBytes[31] and 0x7f'u8
  feFromBytes(y, yBytes)
  if feToBytes(y) != yBytes:
    return false
  fe1(t)
  feSq(u, y)
  feMul(v, u, fieldD)
  feSub(u, u, t)
  feAdd(v, v, t)
  feSq(v3, v)
  feMul(v3, v3, v)
  feSq(x, v3)
  feMul(x, x, v)
  feMul(x, x, u)
  fePowRoot(x, x)
  feMul(x, x, v3)
  feMul(x, x, u)
  feSq(check, x)
  feMul(check, check, v)
  feSub(t, check, u)
  if not feIsZero(t):
    feAdd(t, check, u)
    if not feIsZero(t):
      return false
    feMul(x, x, fieldSqrtM1)
  if odd and feIsZero(x):
    return false
  if feIsNegative(x) != odd:
    feNeg(x, x)
  p.x = x
  p.y = y
  fe1(p.z)
  feMul(p.t, x, y)
  result = true

## ╭⟢ the table of B

proc basePoint(): Point =
  ## B: y = 4/5 and x even.
  var
    s: array[32, byte] = default(array[32, byte])
  s[0] = 0x58'u8
  for i in 1 .. 31:
    s[i] = 0x66'u8
  doAssert pointDecode(result, s)

proc toTablePoint(p: Point, zi: Field25519): TablePoint =
  ## p/zi: point and 1 / its Z.
  var
    x, y: Field25519 = default(Field25519)
  feMul(x, p.x, zi)
  feMul(y, p.y, zi)
  feAdd(result.yPlusX, y, x)
  feSub(result.yMinusX, y, x)
  feMul(result.xy2d, x, y)
  feMul(result.xy2d, result.xy2d, fieldD2)

proc makeBaseTable(): BaseTable =
  ## Runs while compiling. 256 points need 256 times 1/Z; they are divided
  ## together: one division of the product of all Z, then multiplied apart.
  var
    P: array[256, Point] = default(array[256, Point])
    before: array[256, Field25519] = default(array[256, Field25519])
    row: Point = basePoint()
    all, zi: Field25519 = default(Field25519)
    S: Scratch = default(Scratch)
    i: int = 0
  while i < 256:
    P[i] = row
    if (i and 7) != 0:
      pointAdd(P[i], P[i - 1], row, S)
    if (i and 7) == 7:
      for k in 0 .. 7:
        pointDouble(row, S, true)
    i = i + 1
  fe1(all)
  i = 0
  while i < 256:
    before[i] = all
    feMul(all, all, P[i].z)
    i = i + 1
  feInvert(all, all)
  i = 255
  while i >= 0:
    feMul(zi, all, before[i])
    feMul(all, all, P[i].z)
    result[i shr 3][i and 7] = toTablePoint(P[i], zi)
    i = i - 1

const
  baseTable: BaseTable = makeBaseTable()

proc pickFromRow(q: var TablePoint, row: int, digit: int8) {.inline.} =
  ## q/row/digit: [digit * 256^row] B. The row is public, the digit is not:
  ## all eight columns are read, and the sign is a masked swap.
  var
    minus: uint64 = uint64(uint8(digit) shr 7)
    size: uint64 = uint64(uint8((digit xor -int8(minus)) + int8(minus)))
    mask: uint64 = 0
    swapped: Field25519 = default(Field25519)
    j: int = 0
  fe1(q.yPlusX)
  fe1(q.yMinusX)
  fe0(q.xy2d)
  while j < 8:
    mask = ctBarrier(0'u64 - (((size xor uint64(j + 1)) - 1'u64) shr 63))
    feCmov(q.yPlusX, baseTable[row][j].yPlusX, mask)
    feCmov(q.yMinusX, baseTable[row][j].yMinusX, mask)
    feCmov(q.xy2d, baseTable[row][j].xy2d, mask)
    j = j + 1
  feCswap(q.yPlusX, q.yMinusX, uint32(minus))
  feNeg(swapped, q.xy2d)
  feCmov(q.xy2d, swapped, ctBarrier(0'u64 - minus))
  wipePod(minus)
  wipePod(size)
  wipePod(mask)
  wipePod(swapped)

proc baseTimes*(a: Scalar): Point =
  ## a: secret or public scalar below 2^255 -> [a] B, the same steps for each.
  var
    digits: Digits16 = toDigits16(a)
    q: TablePoint = default(TablePoint)
    S: Scratch = default(Scratch)
    i: int = 1
  result = neutralPoint()
  while i < 64:
    pickFromRow(q, i shr 1, digits[i])
    addTablePoint(result, q, S)
    i = i + 2
  pointDouble(result, S, false)
  pointDouble(result, S, false)
  pointDouble(result, S, false)
  pointDouble(result, S, true)
  i = 0
  while i < 64:
    pickFromRow(q, i shr 1, digits[i])
    addTablePoint(result, q, S)
    i = i + 2
  wipePod(digits)
  wipePod(q)
  wipePod(S)

## ╭⟢ two multiples of one public point

type
  Buckets = array[8, Point]
    ## bucket j collects the points that count (2j + 1) times

const
  lDigits: array[256, int8] = orderDigits()

proc putInBucket(B: var Buckets, p, pMinus: Point, digit: int8,
    S: var Scratch) {.inline.} =
  ## B/p/pMinus/digit: adds p, or -p for a negative digit, to its bucket.
  if digit > 0:
    pointAdd(B[digit shr 1], B[digit shr 1], p, S)
  elif digit < 0:
    pointAdd(B[(-digit) shr 1], B[(-digit) shr 1], pMinus, S)

proc sumOfBuckets(B: Buckets, S: var Scratch): Point =
  ## B: 1*B0 + 3*B1 + 5*B2 + ... + 15*B7, with 15 additions and a doubling.
  ## `run` is added again for every bucket below it, which is the counting.
  var
    run: Point = B[7]
    j: int = 6
  result = B[7]
  while j > 0:
    pointAdd(run, run, B[j], S)
    pointAdd(result, result, run, S)
    j = j - 1
  pointAdd(run, run, B[0], S)
  pointDouble(result, S, true)
  pointAdd(result, result, run, S)

proc timesInGroup*(r: var Point, p: Point, h: Scalar): bool =
  ## r/p/h: PUBLIC point and scalar below L -> r = [h] p. False when p is not
  ## one of the L points B leads to (then [L] p is not the neutral point).
  ##
  ##   p, 2p, 4p, 8p ...      one walk of 253 doublings
  ##      ├─ digit of h  ->  one of eight buckets for h
  ##      └─ digit of L  ->  one of eight buckets for L
  ##
  ## Both answers need the same doublings, so the second one is nearly free.
  var
    forH, forL: Buckets = default(Buckets)
    H: array[256, int8] = slidingDigits(h)
    walk: Point = p
    minus: Point = default(Point)
    S: Scratch = default(Scratch)
    i: int = 0
  for j in 0 .. 7:
    forH[j] = neutralPoint()
    forL[j] = neutralPoint()
  while i < 254:
    if (H[i] or lDigits[i]) != 0:
      minus = negated(walk)
      putInBucket(forH, walk, minus, H[i], S)
      putInBucket(forL, walk, minus, lDigits[i], S)
    pointDouble(walk, S, true)
    i = i + 1
  r = sumOfBuckets(forH, S)
  result = isNeutral(sumOfBuckets(forL, S))

proc pointMinus*(p, q: Point): Point =
  ## p - q, for public points.
  var
    S: Scratch = default(Scratch)
  pointAdd(result, p, negated(q), S)
