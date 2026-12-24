## ---------------------------------------------------------------------
## | P-256 Curve <- adding points, and multiplying a point by a secret  |
## ---------------------------------------------------------------------
##
## Def. 1 (point). A pair (x, y) with y^2 = x^3 - 3x + b, or the special point
## "infinity", which plays the part of zero: P + infinity = P.
##
## Def. 2 (projective form). A point is stored as (X : Y : Z) with x = X/Z and
## y = Y/Z, so that adding needs no division. Infinity is (0 : 1 : 0).
##
## Def. 3 (complete formula). An addition formula that is right for EVERY pair
## of points: different ones, the same one twice, and infinity. The usual
## formulas need an `if` for those cases, and the old code here had them:
## while the running total was still infinity its steps were nearly free, so
## each leading zero bit of the secret made a signature about 6 us faster.
## With a complete formula there is no case to branch on.
##
##   secret k, 256 bits = 64 digits of 4 bits, highest first
##
##   total = infinity
##   64 times:  total = 16 * total            4 doublings
##              total = total + T[digit]      1 addition, also when digit is 0
##
##   T = [0*P, 1*P, 2*P, ... 15*P]; all 16 entries are read every time and a
##   mask keeps the wanted one, so the memory cache learns nothing either.
##
## Formulas: Renes, Costello, Batina, "Complete addition formulas for prime
## order elliptic curves" (2016), algorithm 4 (add) and 6 (double), a = -3.

import runePragmas
import ../../helpers/secure_memory
import ./mod256

type
  CurvePoint* {.role: truthState.} = object
    ## Def. 2; the three numbers are in Montgomery form mod p.
    x*, y*, z*: Num256

  PointTable = array[16, CurvePoint]
    ## 0*P .. 15*P

## Curve SEED (FIPS 186-5 / SEC 2): c49d3608 86e70493 6a6678e1 139d26b7 819f7e90
## The seed is not used at runtime. It only shows `b` came out of SHA-1 over
## this SEED (where NSA got the SEED itself was never published):
##   W = SHA-1 chain over SEED (ANSI X9.62 A.3.3.1)  ->  b^2 * W == -27 (mod p)
## Checked 2026-10-16: holds for the `b` below; G lies on the curve; n*G = infinity.
const
  curveB* = toMont([0x27d2604b'u32, 0x3bce3c3e'u32, 0xcc53b0f6'u32,
    0x651d06b0'u32, 0x769886bc'u32, 0xb3ebbd55'u32, 0xaa3a93e7'u32,
    0x5ac635d8'u32], modP)
    ## the b of the curve equation, in Montgomery form
  curveInfinity* = CurvePoint(x: default(Num256), y: modP.one,
    z: default(Num256))
  curveG* = CurvePoint(
    x: toMont([0xd898c296'u32, 0xf4a13945'u32, 0x2deb33a0'u32, 0x77037d81'u32,
      0x63a440f2'u32, 0xf8bce6e5'u32, 0xe12c4247'u32, 0x6b17d1f2'u32], modP),
    y: toMont([0x37bf51f5'u32, 0xcbb64068'u32, 0x6b315ece'u32, 0x2bce3357'u32,
      0x7c0f9e16'u32, 0x8ee7eb4a'u32, 0xfe1a7f9b'u32, 0x4fe342e2'u32], modP),
    z: modP.one)
    ## the agreed starting point G

## ╭⟢ Short names for arithmetic mod p, so the formulas read like the paper

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; field arithmetic for `*`; pitfall: always modulo p, never modulo n.
template `*`(a, b: Num256): Num256 = modMul(a, b, modP)
## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; field arithmetic for `+`; pitfall: always modulo p, never modulo n.
template `+`(a, b: Num256): Num256 = modAdd(a, b, modP)
## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; field arithmetic for `-`; pitfall: always modulo p, never modulo n.
template `-`(a, b: Num256): Num256 = modSub(a, b, modP)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; complete point addition (Renes-Costello-Batina 2016, algorithm 4) for `pointAdd`; pitfall: keep the order of the steps, several names are reused.
proc pointAdd*(P, Q: CurvePoint): CurvePoint {.role: math, raises: [].} =
  ## P/Q: any two points -> P + Q. Right for every input (Def. 3).
  var
    t0: Num256 = P.x * Q.x
    t1: Num256 = P.y * Q.y
    t2: Num256 = P.z * Q.z
    t3: Num256 = (P.x + P.y) * (Q.x + Q.y) - (t0 + t1)
    t4: Num256 = (P.y + P.z) * (Q.y + Q.z) - (t1 + t2)
    y: Num256 = (P.x + P.z) * (Q.x + Q.z) - (t0 + t2)
    x: Num256 = y - curveB * t2
    z: Num256 = default(Num256)
  x = x + (x + x)
  z = t1 - x
  x = t1 + x
  t2 = t2 + (t2 + t2)
  y = curveB * y - t2 - t0
  y = y + (y + y)
  t0 = t0 + (t0 + t0) - t2
  result.x = t3 * x - t4 * y
  result.y = x * z + t0 * y
  result.z = t4 * z + t3 * t0

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; complete point doubling (Renes-Costello-Batina 2016, algorithm 6) for `pointDouble`; pitfall: keep the order of the steps, several names are reused.
proc pointDouble*(P: CurvePoint): CurvePoint {.role: math, raises: [].} =
  ## P: any point -> P + P.
  var
    t0: Num256 = P.x * P.x
    t1: Num256 = P.y * P.y
    t2: Num256 = P.z * P.z
    t3: Num256 = P.x * P.y
    z: Num256 = P.x * P.z
    y: Num256 = default(Num256)
    x: Num256 = default(Num256)
  t3 = t3 + t3
  z = z + z
  y = curveB * t2 - z
  y = y + (y + y)
  x = t1 - y
  y = x * (t1 + y)
  x = x * t3
  t2 = t2 + (t2 + t2)
  z = curveB * z - t2 - t0
  z = z + (z + z)
  t0 = t0 + (t0 + t0) - t2
  y = y + t0 * z
  t0 = P.y * P.z
  t0 = t0 + t0
  result.x = x - t0 * z
  result.y = y
  z = t0 * t1
  z = z + z
  result.z = z + z

## ╭⟢ Multiplying

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; masked table read for `pick`; pitfall: every entry is read; the secret digit is never used as an index.
proc pick(T: PointTable, digit: uint32): CurvePoint {.role: helper, raises: [].} =
  ## T/digit: the table and a secret digit 0 .. 15 -> T[digit].
  var
    d: uint32 = 0
    mask: uint32 = 0
  for i in 0 ..< 16:
    d = uint32(i) xor digit
    mask = maskOfBit(1'u32 xor ((d or (0'u32 - d)) shr 31))
    result.x = select(mask, T[i].x, result.x)
    result.y = select(mask, T[i].y, result.y)
    result.z = select(mask, T[i].z, result.z)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; fixed-schedule scalar multiplication for `scalarMul`; pitfall: avoid secret-dependent branches, indices, and unbounded secret lifetimes.
proc scalarMul*(k: Num256, P: CurvePoint): CurvePoint {.role: math, raises: [].} =
  ## k/P: any number below 2^256 (may be secret) and a point -> k * P.
  ## 64 equal rounds, whatever k is.
  var
    T: PointTable = default(PointTable)
    Q: CurvePoint = default(CurvePoint)
    i: int = 63
  T[0] = curveInfinity
  for j in 1 ..< 16:
    T[j] = pointAdd(T[j - 1], P)
  result = curveInfinity
  while i >= 0:
    for j in 0 ..< 4:
      result = pointDouble(result)
    Q = pick(T, (k[i shr 3] shr (4 * (i and 7))) and 15'u32)
    result = pointAdd(result, Q)
    i = i - 1
  secureClearPod(Q)
  secureClearPod(T)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; projective to affine conversion for `affineCoordinates`; pitfall: infinity has no coordinates; it comes out as (0, 0), so the caller tests z first.
proc affineCoordinates*(P: CurvePoint): tuple[x, y: Num256] {.role: math,
    raises: [].} =
  ## P: a point that is not infinity -> its ordinary x and y, fully reduced.
  var
    w: Num256 = modInv(P.z, modP)
  result.x = fromMont(P.x * w, modP)
  result.y = fromMont(P.y * w, modP)
  secureClearPod(w)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; curve equation test for `onCurve`; pitfall: the caller has checked that x and y are below p.
proc onCurve*(x, y: Num256): bool {.role: math, raises: [].} =
  ## x/y: ordinary coordinates below p -> whether y^2 = x^3 - 3x + b.
  ## The coordinates are public, so the answer may be an ordinary bool.
  var
    a: Num256 = toMont(x, modP)
    c: Num256 = toMont(y, modP)
    r: Num256 = a * a * a - (a + a + a) + curveB
  result = c * c == r
