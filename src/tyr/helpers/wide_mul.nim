## ------------------------------------------------------------------------
## Wide products <- 64 x 64 bits give 128, and reading numbers from bytes
## ------------------------------------------------------------------------
##
##   machine               how                                   speed
##   ────────────────────  ────────────────────────────────────  ─────────
##   64-bit, GCC / clang   `unsigned __int128`, one instruction   1
##   anything else, and    four 32 x 32 bit multiplications       about 1/4
##   while compiling
##
## Used by Field25519 (X25519, Ed25519) and Poly1305. No branch depends on a
## value, so all of it may be used on secrets.

import std/endians

const
  hasWideMul* = (defined(gcc) or defined(clang) or defined(llvm_gcc)) and
    sizeof(int) == 8 and not defined(js) and not defined(wasm32) and
    not defined(emscripten)
    ## The compiler knows 128-bit numbers. Without them, code that has a way
    ## with 32-bit products should take that one.

proc load64Le*(A: openArray[byte], o: int): uint64 {.inline.} =
  ## A/o: eight bytes at `o`, the lowest one first.
  when nimvm:
    for i in 0 .. 7:
      result = result or (uint64(A[o + i]) shl (8 * i))
  else:
    doAssert o >= 0 and o <= A.len - 8
    littleEndian64(addr result, unsafeAddr A[o])

proc store64Le*(A: var openArray[byte], o: int, v: uint64) {.inline.} =
  ## A/o/v: writes `v` as eight bytes at `o`, the lowest one first.
  when nimvm:
    for i in 0 .. 7:
      A[o + i] = byte((v shr (8 * i)) and 0xff'u64)
  else:
    doAssert o >= 0 and o <= A.len - 8
    littleEndian64(addr A[o], unsafeAddr v)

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
