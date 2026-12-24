## ----------------------------------------------------------------
## X25519 Impl <- pure Nim Curve25519 Diffie-Hellman (RFC 7748)
## ----------------------------------------------------------------
##
## Flow:
##   secret (32 bytes) -> clamp -> Montgomery ladder over x1 -> shared/public
##
## This is the hardened production variant (formerly "pass 4" of the
## optimization series): split inline ladder helpers, batched field
## inversion for the SIMD lanes, and volatile wipes of every secret
## scratch value on exit.  The older pass 1-3 modules only differed
## by which of these features were switched off and were removed.

import ../../helpers/otter_support
import ../../helpers/secure_memory
import ../../helpers/field25519
import ./x25519_common
export x25519_common

when defined(amd64) or defined(i386) or defined(neon) or defined(arm64) or defined(aarch64):
  import simd_nexus/simd/base_operations
  import protocols/simd/generic_u64

when defined(avx2):
  {.passC: "-mavx2".}

const
  x25519BenchTag = "x25519"
  x25519Basepoint = [
    9'u8, 0'u8, 0'u8, 0'u8, 0'u8, 0'u8, 0'u8, 0'u8,
    0'u8, 0'u8, 0'u8, 0'u8, 0'u8, 0'u8, 0'u8, 0'u8,
    0'u8, 0'u8, 0'u8, 0'u8, 0'u8, 0'u8, 0'u8, 0'u8,
    0'u8, 0'u8, 0'u8, 0'u8, 0'u8, 0'u8, 0'u8, 0'u8
  ]

## Reference: [RFC-7748] sections 5-6, X25519 and Diffie-Hellman; implementation support for the family algorithms for `scalarBit`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc scalarBit(t: X25519Bytes32, pos: int): uint32 {.inline.} =
  result = uint32((t[pos div 8] shr (pos and 7)) and 1'u8)

## Reference: [RFC-7748] sections 5-6, X25519 and Diffie-Hellman; implementation support for the family algorithms for `initScalarmultState`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc initScalarmultState(publicKey: X25519Bytes32, x1, x2, x3, z2, z3: var X25519Field) {.inline.} =
  feFromBytes(x1, publicKey)
  fe1(x2)
  fe0(z2)
  x3 = x1
  fe1(z3)

## Reference: [RFC-7748] sections 5-6, X25519 and Diffie-Hellman; implementation support for the family algorithms for `ladderStep`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc ladderStep(x1: X25519Field, x2, x3, z2, z3, a, b, aa, bb, e, da, cb: var X25519Field) {.inline.} =
  feAdd(a, x2, z2)
  feSub(b, x2, z2)
  feSq(aa, a)
  feSq(bb, b)
  feMul(x2, aa, bb)
  feSub(e, aa, bb)
  feSub(da, x3, z3)
  feMul(da, da, a)
  feAdd(cb, x3, z3)
  feMul(cb, cb, b)
  feAdd(x3, da, cb)
  feSq(x3, x3)
  feSub(z3, da, cb)
  feSq(z3, z3)
  feMul(z3, z3, x1)
  feMul32(z2, e, 121_666'u32)
  feAdd(z2, z2, bb)
  feMul(z2, z2, e)

## Reference: [RFC-7748] sections 5-6, X25519 and Diffie-Hellman; implementation support for the family algorithms for `finalizeScalarmult`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc finalizeScalarmult(outShared: var X25519Bytes32, x2, z2: var X25519Field, outResult: var bool) {.inline.} =
  feInvert(z2, z2)
  feMul(x2, x2, z2)
  outShared = feToBytes(x2)
  outResult = not isAllZero(outShared)

## Reference: [RFC-7748] sections 5-6, X25519 and Diffie-Hellman; implementation support for the family algorithms for `x25519ScalarmultRaw`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc x25519ScalarmultRaw*(outShared: var X25519Bytes32, secretKey,
    publicKey: X25519Bytes32): bool =
  secureClearPod(outShared)
  otterSpan(x25519BenchTag & ".scalarmult"):
    var
      t: X25519Bytes32 = default(X25519Bytes32)
      x1, x2, x3, z2, z3: X25519Field = default(X25519Field)
      a, b, aa, bb, e, da, cb: X25519Field = default(X25519Field)
      pos: int = 254
      swap: uint32 = 0
      bit: uint32 = 0
    if hasSmallOrder(publicKey):
      return false
    clampScalar(t, secretKey)
    defer:
      secureClearPod(t)
      secureClearPod(x1)
      secureClearPod(x2)
      secureClearPod(x3)
      secureClearPod(z2)
      secureClearPod(z3)
      secureClearPod(a)
      secureClearPod(b)
      secureClearPod(aa)
      secureClearPod(bb)
      secureClearPod(e)
      secureClearPod(da)
      secureClearPod(cb)
    initScalarmultState(publicKey, x1, x2, x3, z2, z3)
    while pos >= 0:
      bit = scalarBit(t, pos)
      swap = swap xor bit
      feCswap(x2, x3, swap)
      feCswap(z2, z3, swap)
      swap = bit
      ladderStep(x1, x2, x3, z2, z3, a, b, aa, bb, e, da, cb)
      dec pos
    feCswap(x2, x3, swap)
    feCswap(z2, z3, swap)
    finalizeScalarmult(outShared, x2, z2, result)


include ./x25519_api
include ./x25519_simd
