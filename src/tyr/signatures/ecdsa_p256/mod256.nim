## ---------------------------------------------------------------------
## | Mod256 <- arithmetic on numbers of exactly 256 bits, always the    |
## |           same steps whatever the numbers are                      |
## ---------------------------------------------------------------------
##
## Why this file exists
## --------------------
## A private key must never decide how long a calculation takes. The general
## big-number module (`helpers/bigint`) drops leading zeros, so a secret with
## a few zero bits in front was multiplied faster, and a stranger with a
## stopwatch could work out the key. Here every number has eight parts, every
## loop runs a fixed number of times, and no `if` looks at a number.
##
## Def. 1 (limb). One 32-bit part of a number, lowest part first:
##
##   value = L[0] + L[1]*2^32 + L[2]*2^64 + ... + L[7]*2^224
##
## Def. 2 (modulus). The number everything is reduced by: after each step only
## the remainder is kept. P-256 has two of them:
##
##   modP   coordinates of points          (the "field prime")
##   modN   private keys and signatures    (the "group order")
##
## Def. 3 (Montgomery form). Instead of x we store x * 2^256 mod m. Two such
## numbers can be multiplied and reduced using multiplications and shifts
## only; no division, whose time would depend on the numbers.
##
##   ordinary x --toMont--> x*2^256 --modMul, modAdd, ...--> --fromMont--> ordinary
##
## 32-bit limbs with 64-bit intermediate results work the same on x86, ARM,
## WebAssembly and every C compiler; no 128-bit type is needed.

import runePragmas
import ../../helpers/secure_memory

type
  Num256* {.role: truthState.} = array[8, uint32]
    ## Eight limbs, lowest first (Def. 1).

  Modulus256* {.role: configurator.} = object
    ## m: the modulus (Def. 2). m0inv: -1/m mod 2^32, used by `modMul`.
    ## one: 2^256 mod m, the number 1 in Montgomery form (Def. 3).
    ## rr: 2^512 mod m, the factor that brings a number into that form.
    m*: Num256
    m0inv*: uint32
    one*: Num256
    rr*: Num256

## ╭⟢ Masks

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; fixed-width modular arithmetic for `maskOfBit`; pitfall: the mask must pass through `ctBarrier`, or a compiler may turn the select back into a branch.
proc maskOfBit*(b: uint32): uint32 {.inline, role: helper, raises: [].} =
  ## b: 0 or 1 -> 0 or all ones.
  result = ctBarrier(0'u32 - b)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; fixed-width modular arithmetic for `select`; pitfall: both inputs are read every time, never only the chosen one.
proc select*(mask: uint32, a, b: Num256): Num256 {.inline, role: helper, raises: [].} =
  ## mask/a/b: all ones picks a, 0 picks b.
  for i in 0 ..< 8:
    result[i] = (a[i] and mask) or (b[i] and not mask)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; fixed-width modular arithmetic for `isZeroBit`; pitfall: all limbs are combined before the test.
proc isZeroBit*(a: Num256): uint32 {.inline, role: helper, raises: [].} =
  ## a -> 1 when every limb is 0, else 0.
  var
    t: uint32 = 0
  for i in 0 ..< 8:
    t = t or a[i]
  result = 1'u32 xor ((t or (0'u32 - t)) shr 31)

## ╭⟢ Plain addition and subtraction

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; fixed-width modular arithmetic for `subBorrow`; pitfall: the borrow is an ordinary result, never a branch condition.
proc subBorrow*(a, b: Num256): tuple[d: Num256, borrow: uint32] {.inline, role: math,
    raises: [].} =
  ## a/b -> a - b, and 1 when b was larger (the result then wrapped round).
  var
    t: uint64 = 0
    w: uint64 = 0
  for i in 0 ..< 8:
    t = uint64(a[i]) - uint64(b[i]) - w
    result.d[i] = uint32(t and 0xffffffff'u64)
    w = (t shr 32) and 1'u64
  result.borrow = uint32(w)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; fixed-width modular arithmetic for `reduceOnce`; pitfall: only correct while the value is below twice the modulus.
proc reduceOnce*(a: Num256, top: uint32, M: Modulus256): Num256 {.inline, role: math,
    raises: [].} =
  ## a/top: a value below 2m, `top` being its bit 256. M: the modulus.
  ## -> the value mod m. The subtraction is always done; a mask picks.
  var
    s: tuple[d: Num256, borrow: uint32] = subBorrow(a, M.m)
  ## keep a only when it was already smaller: a borrow, and no bit 256
  result = select(maskOfBit(s.borrow and (1'u32 - top)), a, s.d)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; fixed-width modular arithmetic for `modAdd`; pitfall: the carry out of the top limb belongs to the reduction.
proc modAdd*(a, b: Num256, M: Modulus256): Num256 {.role: math, raises: [].} =
  ## a/b/M: two numbers below the modulus -> their sum mod m.
  var
    t: uint64 = 0
    s: Num256 = default(Num256)
  for i in 0 ..< 8:
    t = uint64(a[i]) + uint64(b[i]) + (t shr 32)
    s[i] = uint32(t and 0xffffffff'u64)
  result = reduceOnce(s, uint32(t shr 32), M)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; fixed-width modular arithmetic for `modSub`; pitfall: the modulus is always added, masked to zero when it is not needed.
proc modSub*(a, b: Num256, M: Modulus256): Num256 {.role: math, raises: [].} =
  ## a/b/M: two numbers below the modulus -> a - b mod m.
  var
    s: tuple[d: Num256, borrow: uint32] = subBorrow(a, b)
    mask: uint32 = maskOfBit(s.borrow)
    t: uint64 = 0
  for i in 0 ..< 8:
    t = uint64(s.d[i]) + uint64(M.m[i] and mask) + (t shr 32)
    result[i] = uint32(t and 0xffffffff'u64)

## ╭⟢ Multiplication

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; fixed-width modular arithmetic for `addRow`; pitfall: limb + limb*limb + carry fills 64 bits exactly and cannot overflow.
proc addRow(T: var array[10, uint32], a: Num256, w: uint32) {.inline, role: math,
    raises: [].} =
  ## T/a/w: T = T + a * w, one row of a multiplication on paper.
  var
    t: uint64 = 0
  for j in 0 ..< 8:
    t = uint64(T[j]) + uint64(a[j]) * uint64(w) + (t shr 32)
    T[j] = uint32(t and 0xffffffff'u64)
  t = uint64(T[8]) + (t shr 32)
  T[8] = uint32(t and 0xffffffff'u64)
  T[9] = uint32(t shr 32)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; fixed-width modular arithmetic for `dropLimb`; pitfall: the multiple of the modulus is chosen so that the lowest limb becomes zero before it is dropped.
proc dropLimb(T: var array[10, uint32], M: Modulus256) {.inline, role: math,
    raises: [].} =
  ## T/M: add the multiple of m that makes the lowest limb 0, then move all
  ## limbs down by one. That is a division by 2^32 with no remainder.
  var
    w: uint32 = T[0] * M.m0inv
    t: uint64 = uint64(T[0]) + uint64(w) * uint64(M.m[0])
  for j in 1 ..< 8:
    t = uint64(T[j]) + uint64(w) * uint64(M.m[j]) + (t shr 32)
    T[j - 1] = uint32(t and 0xffffffff'u64)
  t = uint64(T[8]) + (t shr 32)
  T[7] = uint32(t and 0xffffffff'u64)
  T[8] = T[9] + uint32(t shr 32)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; fixed-width modular arithmetic for `modMul`; pitfall: the result carries a factor 2^-256, which cancels only between numbers in Montgomery form.
proc modMul*(a, b: Num256, M: Modulus256): Num256 {.role: math, raises: [].} =
  ## a/b/M: two numbers below the modulus -> a * b / 2^256 mod m.
  ## In Montgomery form (Def. 3) that is exactly the product.
  var
    T: array[10, uint32] = default(array[10, uint32])
    s: Num256 = default(Num256)
  for i in 0 ..< 8:
    addRow(T, a, b[i])
    dropLimb(T, M)
  for i in 0 ..< 8:
    s[i] = T[i]
  result = reduceOnce(s, T[8], M)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; fixed-width modular arithmetic for `toMont`; pitfall: accepts any value below 2^256, also one above the modulus.
proc toMont*(a: Num256, M: Modulus256): Num256 {.inline, role: math, raises: [].} =
  ## a/M: an ordinary number below 2^256 -> its Montgomery form.
  result = modMul(a, M.rr, M)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; fixed-width modular arithmetic for `fromMont`; pitfall: the result is fully reduced, so equal values have equal limbs.
proc fromMont*(a: Num256, M: Modulus256): Num256 {.inline, role: math, raises: [].} =
  ## a/M: a number in Montgomery form -> the ordinary number.
  result = modMul(a, [1'u32, 0, 0, 0, 0, 0, 0, 0], M)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; fixed-width modular arithmetic for `modInv`; pitfall: the branch looks at the bits of m - 2, a public constant, never at the number that is inverted.
proc modInv*(a: Num256, M: Modulus256): Num256 {.role: math, raises: [].} =
  ## a/M: a number in Montgomery form -> 1/a in Montgomery form (0 -> 0).
  ## Computed as a^(m-2): for a prime m that is the inverse (Fermat).
  var
    e: Num256 = subBorrow(M.m, [2'u32, 0, 0, 0, 0, 0, 0, 0]).d
    i: int = 255
  result = M.one
  while i >= 0:
    result = modMul(result, result, M)
    if ((e[i shr 5] shr (i and 31)) and 1'u32) == 1'u32:
      result = modMul(result, a, M)
    i = i - 1

## ╭⟢ Bytes

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; fixed-width modular arithmetic for `numFromBytes`; pitfall: exactly 32 bytes, highest byte first.
proc numFromBytes*(A: array[32, byte]): Num256 {.role: parser, raises: [].} =
  ## A: 32 bytes, highest first -> the limbs, lowest first.
  for i in 0 ..< 8:
    result[i] = uint32(A[31 - 4 * i]) or (uint32(A[30 - 4 * i]) shl 8) or
      (uint32(A[29 - 4 * i]) shl 16) or (uint32(A[28 - 4 * i]) shl 24)

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; fixed-width modular arithmetic for `numToBytes`; pitfall: leading zero bytes are kept, so the length never depends on the value.
proc numToBytes*(a: Num256): array[32, byte] {.role: dataWriter, raises: [].} =
  ## a -> its 32 bytes, highest first.
  for i in 0 ..< 32:
    result[31 - i] = byte((a[i shr 2] shr (8 * (i and 3))) and 0xff'u32)

## ╭⟢ The two moduli of P-256

## Reference: [FIPS-186-5] section 6 and appendix D.1.2, ECDSA over P-256; fixed-width modular arithmetic for `buildModulus`; pitfall: runs while compiling; the helper values are derived, not typed in.
proc buildModulus(m: Num256): Modulus256 {.role: truthBuilder.} =
  ## m: an odd modulus above 2^255 -> the record with its helper values.
  var
    x: uint32 = 1
  result.m = m
  ## each round doubles the number of correct low bits of 1/m: 1 2 4 8 16 32
  for i in 0 ..< 5:
    x = x * (2'u32 - m[0] * x)
  result.m0inv = 0'u32 - x
  ## 2^256 - m is 2^256 mod m, because m is above 2^255
  result.one = subBorrow(default(Num256), m).d
  result.rr = result.one
  for i in 0 ..< 256:
    result.rr = modAdd(result.rr, result.rr, result)

const
  modP* = buildModulus([0xffffffff'u32, 0xffffffff'u32, 0xffffffff'u32, 0,
    0, 0, 1, 0xffffffff'u32])
    ## 2^256 - 2^224 + 2^192 + 2^96 - 1
  modN* = buildModulus([0xfc632551'u32, 0xf3b9cac2'u32, 0xa7179e84'u32,
    0xbce6faad'u32, 0xffffffff'u32, 0xffffffff'u32, 0, 0xffffffff'u32])
    ## how many points the curve has
