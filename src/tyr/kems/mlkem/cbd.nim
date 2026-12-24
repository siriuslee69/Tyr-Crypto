## -------------------------------------------------------
## ML-KEM CBD <- centered binomial samplers for ML-KEM noise
## -------------------------------------------------------

import ./params
import ./types
import ./util

{.push boundChecks: off.}

## Reference: [FIPS-203] sections 4-7 and algorithms 1-21; noise, error, and secret sampling rules for `cbd1` (Tyr's own rank-8/16 sets, eta = 1); pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc cbd1(R: var Poly, buf: openArray[byte]) =
  ## Sample 256 coefficients from centered binomial B_1 (2 bits each, 64 bytes).
  var
    i: int = 0
    j: int = 0
    t: uint32 = 0
    a: int16 = 0
    b: int16 = 0
  i = 0
  while i < mlkemN div 16:
    t = load32Le(buf, 4 * i)
    j = 0
    while j < 16:
      a = int16((t shr (2 * j)) and 1'u32)
      b = int16((t shr (2 * j + 1)) and 1'u32)
      R.coeffs[16 * i + j] = a - b
      j = j + 1
    i = i + 1

## Reference: [FIPS-203] sections 4-7 and algorithms 1-21; noise, error, and secret sampling rules for `cbd2`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc cbd2(R: var Poly, buf: openArray[byte]) =
  var
    i: int = 0
    j: int = 0
    t: uint32 = 0
    d: uint32 = 0
    a: int16 = 0
    b: int16 = 0
  i = 0
  while i < mlkemN div 8:
    t = load32Le(buf, 4 * i)
    d = t and 0x55555555'u32
    d = d + ((t shr 1) and 0x55555555'u32)
    j = 0
    while j < 8:
      a = int16((d shr (4 * j)) and 0x3'u32)
      b = int16((d shr (4 * j + 2)) and 0x3'u32)
      R.coeffs[8 * i + j] = a - b
      j = j + 1
    i = i + 1

## Reference: [FIPS-203] sections 4-7 and algorithms 1-21; noise, error, and secret sampling rules for `cbd3`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc cbd3(R: var Poly, buf: openArray[byte]) =
  var
    i: int = 0
    j: int = 0
    t: uint32 = 0
    d: uint32 = 0
    a: int16 = 0
    b: int16 = 0
  i = 0
  while i < mlkemN div 4:
    t = load24Le(buf, 3 * i)
    d = t and 0x00249249'u32
    d = d + ((t shr 1) and 0x00249249'u32)
    d = d + ((t shr 2) and 0x00249249'u32)
    j = 0
    while j < 4:
      a = int16((d shr (6 * j)) and 0x7'u32)
      b = int16((d shr (6 * j + 3)) and 0x7'u32)
      R.coeffs[4 * i + j] = a - b
      j = j + 1
    i = i + 1

## Reference: [FIPS-203] sections 4-7 and algorithms 1-21; noise, error, and secret sampling rules for `polyCbdEta1Into`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc polyCbdEta1Into*(p: MlKemParams, r: var Poly, buf: openArray[byte]) =
  ## Sample a polynomial from the eta1 centered binomial distribution into a caller-owned polynomial.
  case p.eta1
  of 1:
    cbd1(r, buf)
  of 2:
    cbd2(r, buf)
  of 3:
    cbd3(r, buf)
  else:
    raise newException(ValueError, "unsupported ML-KEM eta1")

## Reference: [FIPS-203] sections 4-7 and algorithms 1-21; noise, error, and secret sampling rules for `polyCbdEta1`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc polyCbdEta1*(p: MlKemParams, buf: openArray[byte]): Poly =
  ## Sample a polynomial from the eta1 centered binomial distribution.
  polyCbdEta1Into(p, result, buf)

## Reference: [FIPS-203] sections 4-7 and algorithms 1-21; noise, error, and secret sampling rules for `polyCbdEta2Into`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc polyCbdEta2Into*(p: MlKemParams, r: var Poly, buf: openArray[byte]) =
  ## Sample a polynomial from the eta2 centered binomial distribution into a caller-owned polynomial.
  case p.eta2
  of 1:
    cbd1(r, buf)
  of 2:
    cbd2(r, buf)
  else:
    raise newException(ValueError, "unsupported ML-KEM eta2")

## Reference: [FIPS-203] sections 4-7 and algorithms 1-21; noise, error, and secret sampling rules for `polyCbdEta2`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc polyCbdEta2*(p: MlKemParams, buf: openArray[byte]): Poly =
  ## Sample a polynomial from the eta2 centered binomial distribution.
  polyCbdEta2Into(p, result, buf)

{.pop.}
