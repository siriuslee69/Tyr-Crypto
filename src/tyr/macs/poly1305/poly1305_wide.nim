## ------------------------------------------------------------------------
## Poly1305 with 128-bit products <- the way for 64-bit machines
## ------------------------------------------------------------------------
##
## Poly1305 reads the message as numbers of 16 bytes and keeps one sum:
##
##   h = (h + block) * r   modulo 2^130 - 5,     tag = h + pad
##
## `h` has 130 bits. Here it is kept in three pieces instead of five, so one
## block takes 9 multiplications instead of 25:
##
##   piece    h0          h1           h2
##   bits     44          44           42
##   worth    x 1         x 2^44       x 2^88
##
## What lands at 2^132 is worth 20 at the bottom (4 * 5), hence `s1`, `s2`.
## Machines without 128-bit products use the five pieces in poly1305_api.nim.

import ../../helpers/[secure_memory, wide_mul]

const
  mask44 = 0xfffffffffff'u64
  mask42 = 0x3ffffffffff'u64

type
  WideState = object
    r0, r1, r2, s1, s2, h0, h1, h2: uint64

## Reference: [RFC-8439] section 2.5; pitfall: the final comparison with 2^130 - 5 must be a mask, never a branch.

proc addBlock(h0, h1, h2: var uint64, S: WideState, t0, t1, top: uint64) {.inline.} =
  ## h/S/t0/t1/top: h = (h + block) * r. `top` is the 1 after a whole block.
  var
    a0: uint64 = h0 + (t0 and mask44)
    a1: uint64 = h1 + (((t0 shr 44) or (t1 shl 20)) and mask44)
    a2: uint64 = h2 + (((t1 shr 24) and mask42) or top)
    d0lo, d0hi, d1lo, d1hi, d2lo, d2hi: uint64 = 0
  addMul(d0lo, d0hi, a0, S.r0)
  addMul(d0lo, d0hi, a1, S.s2)
  addMul(d0lo, d0hi, a2, S.s1)
  addMul(d1lo, d1hi, a0, S.r1)
  addMul(d1lo, d1hi, a1, S.r0)
  addMul(d1lo, d1hi, a2, S.s2)
  addMul(d2lo, d2hi, a0, S.r2)
  addMul(d2lo, d2hi, a1, S.r1)
  addMul(d2lo, d2hi, a2, S.r0)
  add64To128(d1lo, d1hi, (d0lo shr 44) or (d0hi shl 20))
  add64To128(d2lo, d2hi, (d1lo shr 44) or (d1hi shl 20))
  a0 = (d0lo and mask44) + 5'u64 * ((d2lo shr 42) or (d2hi shl 22))
  h0 = a0 and mask44
  h1 = (d1lo and mask44) + (a0 shr 44)
  h2 = d2lo and mask42

proc addWholeBlocks(S: var WideState, msg: openArray[byte]) =
  ## S/msg: every whole block of 16 bytes. The sum lives in plain variables
  ## meanwhile, so the compiler can keep it in registers.
  var
    h0: uint64 = S.h0
    h1: uint64 = S.h1
    h2: uint64 = S.h2
    K: WideState = S
    i: int = 0
  while i + 16 <= msg.len:
    addBlock(h0, h1, h2, K, load64Le(msg, i), load64Le(msg, i + 8),
      1'u64 shl 40)
    i = i + 16
  S.h0 = h0
  S.h1 = h1
  S.h2 = h2
  secureClearPod(K)

proc carryRound(S: var WideState) {.inline.} =
  ## S: every piece back to its own width; the rest over 2^130 comes back
  ## times 5.
  S.h2 = S.h2 + (S.h1 shr 44)
  S.h1 = S.h1 and mask44
  S.h0 = S.h0 + 5'u64 * (S.h2 shr 42)
  S.h2 = S.h2 and mask42
  S.h1 = S.h1 + (S.h0 shr 44)
  S.h0 = S.h0 and mask44

proc finish(S: var WideState, pad0, pad1: uint64): array[16, byte] =
  ## S/pad0/pad1: the one value of h below 2^130 - 5, plus the pad.
  var
    g0, g1, g2, mask, lo, hi: uint64 = 0
  carryRound(S)
  carryRound(S)
  g0 = S.h0 + 5'u64
  g1 = S.h1 + (g0 shr 44)
  g2 = S.h2 + (g1 shr 44) - (1'u64 shl 42)
  mask = ctBarrier((g2 shr 63) - 1'u64)
  S.h0 = S.h0 xor (mask and (S.h0 xor (g0 and mask44)))
  S.h1 = S.h1 xor (mask and (S.h1 xor (g1 and mask44)))
  S.h2 = S.h2 xor (mask and (S.h2 xor (g2 and mask42)))
  lo = S.h0 or (S.h1 shl 44)
  hi = (S.h1 shr 20) or (S.h2 shl 24)
  add64To128(lo, hi, pad0)
  store64Le(result, 0, lo)
  store64Le(result, 8, hi + pad1)
  secureClearPod(lo)
  secureClearPod(hi)

proc poly1305Wide*(key, msg: openArray[byte]): array[16, byte] =
  ## key/msg: 32-byte ONE-TIME key and the whole message -> the tag.
  var
    S: WideState = default(WideState)
    t0: uint64 = load64Le(key, 0)
    t1: uint64 = load64Le(key, 8)
    last: array[16, byte] = default(array[16, byte])
    whole: int = msg.len - msg.len mod 16
    i: int = 0
  S.r0 = t0 and 0xffc0fffffff'u64
  S.r1 = ((t0 shr 44) or (t1 shl 20)) and 0xfffffc0ffff'u64
  S.r2 = (t1 shr 24) and 0x00ffffffc0f'u64
  S.s1 = S.r1 * 20'u64
  S.s2 = S.r2 * 20'u64
  addWholeBlocks(S, msg)
  i = whole
  if whole < msg.len:
    while i < msg.len:
      last[i - whole] = msg[i]
      i = i + 1
    last[msg.len - whole] = 1'u8
    addBlock(S.h0, S.h1, S.h2, S, load64Le(last, 0), load64Le(last, 8), 0'u64)
  result = finish(S, load64Le(key, 16), load64Le(key, 24))
  secureClearPod(S)
  secureClearPod(t0)
  secureClearPod(t1)
  secureClearBytes(last)
