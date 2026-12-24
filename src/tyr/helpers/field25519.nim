## ------------------------------------------------------------------------
## Field25519 <- the numbers X25519 and Ed25519 both calculate with
## ------------------------------------------------------------------------
##
## A "field element" here is a whole number from 0 up to (not including)
##
##   p = 2^255 - 19
##
## and every result is taken modulo p (only the rest after dividing by p is
## kept). Such a number needs 255 bits. We store it in five pieces of 51 bits:
##
##   piece      f[0]      f[1]       f[2]        f[3]        f[4]
##   worth      x 1       x 2^51     x 2^102     x 2^153     x 2^204
##
##   uint64:  [ 13 spare bits | 51 bits of the number ]
##
## The spare bits are why adding needs no carry: a few sums fit on top before
## the next multiplication tidies up.
##
## Why 19 turns up everywhere: 2^255 = p + 19, so modulo p a piece that lands
## at 2^255 is worth 19 at the bottom.
##
## Multiplying two 64-bit numbers gives 128 bits:
##
##   machine               how                                   speed
##   ────────────────────  ────────────────────────────────────  ─────────
##   64-bit, GCC / clang   `unsigned __int128`, one instruction   1
##   anything else, and    four 32 x 32 bit multiplications       about 1/4
##   while compiling
##
## Nothing here branches on a value or uses one as an index, so all of it may
## be used on secrets. (`feIsZero` and `feIsNegative` give a bool: what the
## caller does with it is the caller's business.)

import ./secure_memory

const
  feMask* = 0x7ffffffffffff'u64
    ## the lowest 51 bits
  hasWideMul = (defined(gcc) or defined(clang) or defined(llvm_gcc)) and
    sizeof(int) == 8 and not defined(js) and not defined(wasm32) and
    not defined(emscripten)

type
  Field25519* = array[5, uint64]

## Reference: [RFC-7748] section 4.1 and [RFC-8032] section 5.1 for the prime, pieces of 51 bits after Bernstein et al., "High-speed high-security signatures", section 3; pitfall: an input piece of `feMul` must stay under 2^54.

proc wipePod*[T](v: var T) {.inline.} =
  ## v: secret value to overwrite. Does nothing while compiling, where tables
  ## are built with the same routines and nothing is secret.
  when nimvm:
    discard
  else:
    secureClearPod(v)

proc load64Le*(A: openArray[byte], o: int): uint64 {.inline.} =
  ## A/o: eight bytes at `o`, the lowest one first.
  result = uint64(A[o]) or (uint64(A[o + 1]) shl 8) or
    (uint64(A[o + 2]) shl 16) or (uint64(A[o + 3]) shl 24) or
    (uint64(A[o + 4]) shl 32) or (uint64(A[o + 5]) shl 40) or
    (uint64(A[o + 6]) shl 48) or (uint64(A[o + 7]) shl 56)

proc store64Le*(A: var openArray[byte], o: int, v: uint64) {.inline.} =
  ## A/o/v: writes `v` as eight bytes at `o`, the lowest one first.
  A[o] = byte(v and 0xff'u64)
  A[o + 1] = byte((v shr 8) and 0xff'u64)
  A[o + 2] = byte((v shr 16) and 0xff'u64)
  A[o + 3] = byte((v shr 24) and 0xff'u64)
  A[o + 4] = byte((v shr 32) and 0xff'u64)
  A[o + 5] = byte((v shr 40) and 0xff'u64)
  A[o + 6] = byte((v shr 48) and 0xff'u64)
  A[o + 7] = byte((v shr 56) and 0xff'u64)

## ╭⟢ 64 x 64 -> 128 bits

proc add64To128*(lo, hi: var uint64, v: uint64) {.inline.} =
  ## lo/hi/v: adds `v` to the 128-bit number (hi, lo).
  lo = lo + v
  hi = hi + uint64(lo < v)

proc addMulSplit(lo, hi: var uint64, a, b: uint64) {.inline.} =
  ## lo/hi/a/b: (hi, lo) += a * b, out of four 32-bit halves.
  var
    a0: uint64 = a and 0xffff_ffff'u64
    a1: uint64 = a shr 32
    b0: uint64 = b and 0xffff_ffff'u64
    b1: uint64 = b shr 32
    p00: uint64 = a0 * b0
    p01: uint64 = a0 * b1
    p10: uint64 = a1 * b0
    middle: uint64 = (p00 shr 32) + (p01 and 0xffff_ffff'u64) +
      (p10 and 0xffff_ffff'u64)
  add64To128(lo, hi, (p00 and 0xffff_ffff'u64) or (middle shl 32))
  hi = hi + a1 * b1 + (p01 shr 32) + (p10 shr 32) + (middle shr 32)

when hasWideMul:
  proc addMulWide(lo, hi: var uint64, a, b: uint64) {.inline.} =
    ## lo/hi/a/b: (hi, lo) += a * b, with the processor's own wide product.
    var
      l: uint64 = lo
      h: uint64 = hi
    {.emit: ["{ unsigned __int128 tyrP = (((unsigned __int128)", h,
      ") << 64 | ", l, ") + (unsigned __int128)", a, " * ", b, "; ",
      l, " = (NU64)tyrP; ", h, " = (NU64)(tyrP >> 64); }"].}
    lo = l
    hi = h

proc addMul*(lo, hi: var uint64, a, b: uint64) {.inline.} =
  ## lo/hi/a/b: (hi, lo) += a * b. The sum must stay under 2^128.
  when nimvm:
    addMulSplit(lo, hi, a, b)
  else:
    when hasWideMul:
      addMulWide(lo, hi, a, b)
    else:
      addMulSplit(lo, hi, a, b)

## ╭⟢ adding, choosing

proc fe0*(h: var Field25519) {.inline.} =
  ## h: becomes 0.
  h = [0'u64, 0, 0, 0, 0]

proc fe1*(h: var Field25519) {.inline.} =
  ## h: becomes 1.
  h = [1'u64, 0, 0, 0, 0]

proc feAdd*(h: var Field25519, f, g: Field25519) {.inline.} =
  ## h = f + g, without a carry.
  h[0] = f[0] + g[0]
  h[1] = f[1] + g[1]
  h[2] = f[2] + g[2]
  h[3] = f[3] + g[3]
  h[4] = f[4] + g[4]

proc feSub*(h: var Field25519, f, g: Field25519) {.inline.} =
  ## h = f - g. `g` is tidied first, and 2p is added so that no piece can go
  ## below zero.
  var
    h0: uint64 = g[0]
    h1: uint64 = g[1]
    h2: uint64 = g[2]
    h3: uint64 = g[3]
    h4: uint64 = g[4]
  h1 = h1 + (h0 shr 51)
  h0 = h0 and feMask
  h2 = h2 + (h1 shr 51)
  h1 = h1 and feMask
  h3 = h3 + (h2 shr 51)
  h2 = h2 and feMask
  h4 = h4 + (h3 shr 51)
  h3 = h3 and feMask
  h0 = h0 + 19'u64 * (h4 shr 51)
  h4 = h4 and feMask
  h[0] = (f[0] + 0xfffffffffffda'u64) - h0
  h[1] = (f[1] + 0xffffffffffffe'u64) - h1
  h[2] = (f[2] + 0xffffffffffffe'u64) - h2
  h[3] = (f[3] + 0xffffffffffffe'u64) - h3
  h[4] = (f[4] + 0xffffffffffffe'u64) - h4

proc feNeg*(h: var Field25519, f: Field25519) {.inline.} =
  ## h = -f.
  var
    z: Field25519 = default(Field25519)
  feSub(h, z, f)

proc feCmov*(f: var Field25519, g: Field25519, mask: uint64) {.inline.} =
  ## f/g/mask: f = g where the mask is all ones, unchanged where it is zero.
  f[0] = f[0] xor (mask and (f[0] xor g[0]))
  f[1] = f[1] xor (mask and (f[1] xor g[1]))
  f[2] = f[2] xor (mask and (f[2] xor g[2]))
  f[3] = f[3] xor (mask and (f[3] xor g[3]))
  f[4] = f[4] xor (mask and (f[4] xor g[4]))

proc feCswap*(f, g: var Field25519, b: uint32) {.inline.} =
  ## f/g/b: swapped when b is 1, unchanged when it is 0.
  var
    mask: uint64 = 0'u64 - uint64(b)
    x: uint64 = 0
    i: int = 0
  while i < 5:
    x = (f[i] xor g[i]) and mask
    f[i] = f[i] xor x
    g[i] = g[i] xor x
    i = i + 1

## ╭⟢ multiplying

proc shift51(lo, hi: uint64): uint64 {.inline.} =
  ## lo/hi: the 128-bit number without its lowest 51 bits.
  result = (lo shr 51) or (hi shl 13)

proc reduceWide(h: var Field25519, r0lo, r0hi: uint64, r1lo, r1hi, r2lo, r2hi,
    r3lo, r3hi, r4lo, r4hi: var uint64) {.inline.} =
  ## h/r: five 128-bit sums back into pieces of 51 bits. What runs over the top
  ## comes back at the bottom, times 19.
  var
    h0: uint64 = r0lo and feMask
    h1: uint64 = 0
  add64To128(r1lo, r1hi, shift51(r0lo, r0hi))
  add64To128(r2lo, r2hi, shift51(r1lo, r1hi))
  add64To128(r3lo, r3hi, shift51(r2lo, r2hi))
  add64To128(r4lo, r4hi, shift51(r3lo, r3hi))
  h0 = h0 + 19'u64 * shift51(r4lo, r4hi)
  h1 = (r1lo and feMask) + (h0 shr 51)
  h[0] = h0 and feMask
  h[1] = h1
  h[2] = r2lo and feMask
  h[3] = r3lo and feMask
  h[4] = r4lo and feMask

proc feMul*(h: var Field25519, f, g: Field25519) {.inline.} =
  ## h = f * g. `h` may be the same variable as `f` or `g`.
  var
    f0: uint64 = f[0]
    f1: uint64 = f[1]
    f2: uint64 = f[2]
    f3: uint64 = f[3]
    f4: uint64 = f[4]
    g0: uint64 = g[0]
    g1: uint64 = g[1]
    g2: uint64 = g[2]
    g3: uint64 = g[3]
    g4: uint64 = g[4]
    g1x19: uint64 = 19'u64 * g1
    g2x19: uint64 = 19'u64 * g2
    g3x19: uint64 = 19'u64 * g3
    g4x19: uint64 = 19'u64 * g4
    r0lo, r0hi, r1lo, r1hi, r2lo, r2hi, r3lo, r3hi, r4lo, r4hi: uint64 = 0'u64
  addMul(r0lo, r0hi, f0, g0)
  addMul(r0lo, r0hi, f1, g4x19)
  addMul(r0lo, r0hi, f2, g3x19)
  addMul(r0lo, r0hi, f3, g2x19)
  addMul(r0lo, r0hi, f4, g1x19)
  addMul(r1lo, r1hi, f0, g1)
  addMul(r1lo, r1hi, f1, g0)
  addMul(r1lo, r1hi, f2, g4x19)
  addMul(r1lo, r1hi, f3, g3x19)
  addMul(r1lo, r1hi, f4, g2x19)
  addMul(r2lo, r2hi, f0, g2)
  addMul(r2lo, r2hi, f1, g1)
  addMul(r2lo, r2hi, f2, g0)
  addMul(r2lo, r2hi, f3, g4x19)
  addMul(r2lo, r2hi, f4, g3x19)
  addMul(r3lo, r3hi, f0, g3)
  addMul(r3lo, r3hi, f1, g2)
  addMul(r3lo, r3hi, f2, g1)
  addMul(r3lo, r3hi, f3, g0)
  addMul(r3lo, r3hi, f4, g4x19)
  addMul(r4lo, r4hi, f0, g4)
  addMul(r4lo, r4hi, f1, g3)
  addMul(r4lo, r4hi, f2, g2)
  addMul(r4lo, r4hi, f3, g1)
  addMul(r4lo, r4hi, f4, g0)
  reduceWide(h, r0lo, r0hi, r1lo, r1hi, r2lo, r2hi, r3lo, r3hi, r4lo, r4hi)

proc feSq*(h: var Field25519, f: Field25519) {.inline.} =
  ## h = f * f. Equal products are taken once and doubled: 15 instead of 25.
  var
    f0: uint64 = f[0]
    f1: uint64 = f[1]
    f2: uint64 = f[2]
    f3: uint64 = f[3]
    f4: uint64 = f[4]
    f0x2: uint64 = 2'u64 * f0
    f1x2: uint64 = 2'u64 * f1
    f1x38: uint64 = 38'u64 * f1
    f2x38: uint64 = 38'u64 * f2
    f3x38: uint64 = 38'u64 * f3
    f3x19: uint64 = 19'u64 * f3
    f4x19: uint64 = 19'u64 * f4
    r0lo, r0hi, r1lo, r1hi, r2lo, r2hi, r3lo, r3hi, r4lo, r4hi: uint64 = 0'u64
  addMul(r0lo, r0hi, f0, f0)
  addMul(r0lo, r0hi, f1x38, f4)
  addMul(r0lo, r0hi, f2x38, f3)
  addMul(r1lo, r1hi, f0x2, f1)
  addMul(r1lo, r1hi, f2x38, f4)
  addMul(r1lo, r1hi, f3x19, f3)
  addMul(r2lo, r2hi, f0x2, f2)
  addMul(r2lo, r2hi, f1, f1)
  addMul(r2lo, r2hi, f3x38, f4)
  addMul(r3lo, r3hi, f0x2, f3)
  addMul(r3lo, r3hi, f1x2, f2)
  addMul(r3lo, r3hi, f4x19, f4)
  addMul(r4lo, r4hi, f0x2, f4)
  addMul(r4lo, r4hi, f1x2, f3)
  addMul(r4lo, r4hi, f2, f2)
  reduceWide(h, r0lo, r0hi, r1lo, r1hi, r2lo, r2hi, r3lo, r3hi, r4lo, r4hi)

proc feMul32*(h: var Field25519, f: Field25519, n: uint32) {.inline.} =
  ## h = f * n for a small number n.
  var
    m: uint64 = uint64(n)
    r0lo, r0hi, r1lo, r1hi, r2lo, r2hi, r3lo, r3hi, r4lo, r4hi: uint64 = 0'u64
  addMul(r0lo, r0hi, f[0], m)
  addMul(r1lo, r1hi, f[1], m)
  addMul(r2lo, r2hi, f[2], m)
  addMul(r3lo, r3hi, f[3], m)
  addMul(r4lo, r4hi, f[4], m)
  reduceWide(h, r0lo, r0hi, r1lo, r1hi, r2lo, r2hi, r3lo, r3hi, r4lo, r4hi)

proc feSqRepeat*(h: var Field25519, count: int) {.inline.} =
  ## h/count: squared `count` times in a row.
  var
    i: int = 0
  while i < count:
    feSq(h, h)
    i = i + 1

## ╭⟢ powers
##
## Both powers below share their long part: z^(2^250 - 1). A power of a number
## with 250 one-bits would need 250 multiplications bit by bit. Doubling the
## run of ones each time needs 11:
##
##   ones   5 -> 10 -> 20 -> 40 -> 50 -> 100 -> 200 -> 250

proc fePowOnes(ones, z11: var Field25519, z: Field25519) =
  ## ones/z11/z: ones = z^(2^250 - 1) and, on the way, z11 = z^11.
  var
    z9, a, b: Field25519 = default(Field25519)
  feSq(a, z)
  feSq(b, a)
  feSq(b, b)
  feMul(z9, z, b)
  feMul(z11, a, z9)
  feSq(a, z11)
  feMul(a, z9, a)
  b = a
  feSqRepeat(b, 5)
  feMul(a, b, a)
  b = a
  feSqRepeat(b, 10)
  feMul(b, b, a)
  z9 = b
  feSqRepeat(z9, 20)
  feMul(b, z9, b)
  feSqRepeat(b, 10)
  feMul(a, b, a)
  b = a
  feSqRepeat(b, 50)
  feMul(b, b, a)
  z9 = b
  feSqRepeat(z9, 100)
  feMul(b, z9, b)
  feSqRepeat(b, 50)
  feMul(ones, b, a)
  wipePod(z9)
  wipePod(a)
  wipePod(b)

proc feInvert*(h: var Field25519, z: Field25519) =
  ## h = 1 / z = z^(p - 2) = z^(2^255 - 21). Zero stays zero.
  var
    ones, z11: Field25519 = default(Field25519)
  fePowOnes(ones, z11, z)
  feSqRepeat(ones, 5)
  feMul(h, ones, z11)
  wipePod(ones)
  wipePod(z11)

proc fePowRoot*(h: var Field25519, z: Field25519) =
  ## h = z^((p - 5) / 8) = z^(2^252 - 3), the power square roots are made from.
  var
    ones, z11: Field25519 = default(Field25519)
  fePowOnes(ones, z11, z)
  feSqRepeat(ones, 2)
  feMul(h, ones, z)
  wipePod(ones)
  wipePod(z11)

## ╭⟢ bytes

proc feFromBytes*(h: var Field25519, s: array[32, byte]) {.inline.} =
  ## h/s: 32 bytes, lowest first; the top bit of the last byte is ignored.
  h[0] = load64Le(s, 0) and feMask
  h[1] = (load64Le(s, 6) shr 3) and feMask
  h[2] = (load64Le(s, 12) shr 6) and feMask
  h[3] = (load64Le(s, 19) shr 1) and feMask
  h[4] = (load64Le(s, 24) shr 12) and feMask

proc feCarry(t: var Field25519) {.inline.} =
  ## t: every piece hands what is over 51 bits to the next one.
  t[1] = t[1] + (t[0] shr 51)
  t[0] = t[0] and feMask
  t[2] = t[2] + (t[1] shr 51)
  t[1] = t[1] and feMask
  t[3] = t[3] + (t[2] shr 51)
  t[2] = t[2] and feMask
  t[4] = t[4] + (t[3] shr 51)
  t[3] = t[3] and feMask

proc feCarryRound(t: var Field25519) {.inline.} =
  ## t: `feCarry`, and the last piece hands its rest back to the first.
  feCarry(t)
  t[0] = t[0] + 19'u64 * (t[4] shr 51)
  t[4] = t[4] and feMask

proc feToBytes*(f: Field25519): array[32, byte] {.inline.} =
  ## f: the one number from 0 to p - 1 it stands for, lowest byte first.
  ##
  ##   tidy twice -> 0 .. 2^255 - 1, which may still be p .. p + 18
  ##   add 19     -> runs over 2^255 exactly when it was p or more
  ##   add 2^255 - 19 and drop bit 255 -> the 19 is gone again
  var
    t: Field25519 = f
  feCarryRound(t)
  feCarryRound(t)
  t[0] = t[0] + 19'u64
  feCarryRound(t)
  t[0] = t[0] + 0x8000000000000'u64 - 19'u64
  t[1] = t[1] + 0x8000000000000'u64 - 1'u64
  t[2] = t[2] + 0x8000000000000'u64 - 1'u64
  t[3] = t[3] + 0x8000000000000'u64 - 1'u64
  t[4] = t[4] + 0x8000000000000'u64 - 1'u64
  feCarry(t)
  t[4] = t[4] and feMask
  store64Le(result, 0, t[0] or (t[1] shl 51))
  store64Le(result, 8, (t[1] shr 13) or (t[2] shl 38))
  store64Le(result, 16, (t[2] shr 26) or (t[3] shl 25))
  store64Le(result, 24, (t[3] shr 39) or (t[4] shl 12))
  wipePod(t)

proc feIsZero*(f: Field25519): bool {.inline.} =
  ## f: true when it stands for 0 (0 itself, p or 2p).
  var
    B: array[32, byte] = feToBytes(f)
    folded: byte = 0
  for b in B:
    folded = folded or b
  result = folded == 0

proc feIsNegative*(f: Field25519): bool {.inline.} =
  ## f: true when it is odd. RFC 8032 calls the odd root the negative one.
  result = (feToBytes(f)[0] and 1'u8) == 1'u8
