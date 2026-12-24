## ------------------------------------------------------------------
## ChaCha20, eight blocks at once <- AVX2, found when the program runs
## ------------------------------------------------------------------
##
## The state of one block is 16 numbers. Eight blocks differ in number 12, the
## counter, only. So register i holds number i of all eight blocks, and one step
## of the cipher works on eight blocks:
##
##   x0  = | n0 of block 0 | n0 of block 1 | … | n0 of block 7 |
##   x12 = | counter       | counter + 1   | … | counter + 7   |
##
## At the end the 16 registers are turned by 90 degrees (rows become columns), which
## gives the bytes of block 0, block 1, … in order.

import ../../helpers/[cpu_ways, secure_memory]

const
  wideBytes* = 512
    ## Eight blocks of 64.

when cpuWaysBuilt:
  {.pragma: withAvx2, codegenDecl: avx2Only.}
  type
    V {.importc: "__m256i", header: "<immintrin.h>", bycopy.} = object
    Part = ptr UncheckedArray[uint8]

  {.push header: "<immintrin.h>".}
  proc load(p: pointer): V {.importc: "_mm256_loadu_si256".}
  proc store(p: pointer, v: V) {.importc: "_mm256_storeu_si256".}
  proc all(x: cint): V {.importc: "_mm256_set1_epi32".}
  proc add(a, b: V): V {.importc: "_mm256_add_epi32".}
  proc mix(a, b: V): V {.importc: "_mm256_xor_si256".}
  proc both(a, b: V): V {.importc: "_mm256_or_si256".}
  proc up(a: V, n: cint): V {.importc: "_mm256_slli_epi32".}
  proc down(a: V, n: cint): V {.importc: "_mm256_srli_epi32".}
  proc order(a, b: V): V {.importc: "_mm256_shuffle_epi8".}
  proc low32(a, b: V): V {.importc: "_mm256_unpacklo_epi32".}
  proc high32(a, b: V): V {.importc: "_mm256_unpackhi_epi32".}
  proc low64(a, b: V): V {.importc: "_mm256_unpacklo_epi64".}
  proc high64(a, b: V): V {.importc: "_mm256_unpackhi_epi64".}
  proc halves(a, b: V, n: cint): V {.importc: "_mm256_permute2x128_si256".}
  {.pop.}

  template quarter(a, b, c, d: untyped) =
    ## Turning by 16 and by 8 bits is a move of whole bytes: one step, not three.
    x[a] = add(x[a], x[b])
    x[d] = order(mix(x[d], x[a]), by16)
    x[c] = add(x[c], x[d])
    t = mix(x[b], x[c])
    x[b] = both(up(t, 12), down(t, 20))
    x[a] = add(x[a], x[b])
    x[d] = order(mix(x[d], x[a]), by8)
    x[c] = add(x[c], x[d])
    t = mix(x[b], x[c])
    x[b] = both(up(t, 7), down(t, 25))

  template turnHalf(o: int, into: untyped) =
    ## Registers o .. o+7 as an 8 x 8 square, rows become columns.
    a0 = low32(x[o], x[o + 1])
    a1 = high32(x[o], x[o + 1])
    a2 = low32(x[o + 2], x[o + 3])
    a3 = high32(x[o + 2], x[o + 3])
    a4 = low32(x[o + 4], x[o + 5])
    a5 = high32(x[o + 4], x[o + 5])
    a6 = low32(x[o + 6], x[o + 7])
    a7 = high32(x[o + 6], x[o + 7])
    b0 = low64(a0, a2)
    b1 = high64(a0, a2)
    b2 = low64(a1, a3)
    b3 = high64(a1, a3)
    b4 = low64(a4, a6)
    b5 = high64(a4, a6)
    b6 = low64(a5, a7)
    b7 = high64(a5, a7)
    into[0] = halves(b0, b4, 0x20)
    into[1] = halves(b1, b5, 0x20)
    into[2] = halves(b2, b6, 0x20)
    into[3] = halves(b3, b7, 0x20)
    into[4] = halves(b0, b4, 0x31)
    into[5] = halves(b1, b5, 0x31)
    into[6] = halves(b2, b6, 0x31)
    into[7] = halves(b3, b7, 0x31)

  {.push overflowChecks: off, rangeChecks: off, boundChecks: off, stackTrace: off,
    lineTrace: off.}
  proc xorWide(S: array[16, uint32], p: Part, rounds: int) {.withAvx2.} =
    ## S: the state of the first block. p: rounds * 512 bytes, changed in place.
    const
      turn16: array[32, uint8] = [2'u8, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13]
      turn8: array[32, uint8] = [3'u8, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14]
      steps: array[8, uint32] = [0'u32, 1, 2, 3, 4, 5, 6, 7]
    var
      s {.noinit.}, x {.noinit.}: array[16, V]
      L {.noinit.}, H {.noinit.}: array[8, V]
      a0 {.noinit.}, a1 {.noinit.}, a2 {.noinit.}, a3 {.noinit.}: V
      a4 {.noinit.}, a5 {.noinit.}, a6 {.noinit.}, a7 {.noinit.}: V
      b0 {.noinit.}, b1 {.noinit.}, b2 {.noinit.}, b3 {.noinit.}: V
      b4 {.noinit.}, b5 {.noinit.}, b6 {.noinit.}, b7 {.noinit.}: V
      t {.noinit.}: V
      M16: array[32, uint8] = turn16
      M8: array[32, uint8] = turn8
      M: array[8, uint32] = steps
      by16: V = load(addr M16[0])
      by8: V = load(addr M8[0])
      q: Part = p
    for i in 0 .. 15:
      s[i] = all(cast[cint](S[i]))
    s[12] = add(s[12], load(addr M[0]))
    for r in 0 ..< rounds:
      for i in 0 .. 15:
        x[i] = s[i]
      for i in 0 .. 9:
        quarter(0, 4, 8, 12)
        quarter(1, 5, 9, 13)
        quarter(2, 6, 10, 14)
        quarter(3, 7, 11, 15)
        quarter(0, 5, 10, 15)
        quarter(1, 6, 11, 12)
        quarter(2, 7, 8, 13)
        quarter(3, 4, 9, 14)
      for i in 0 .. 15:
        x[i] = add(x[i], s[i])
      turnHalf(0, L)
      turnHalf(8, H)
      for i in 0 .. 7:
        store(addr q[i * 64], mix(load(addr q[i * 64]), L[i]))
        store(addr q[i * 64 + 32], mix(load(addr q[i * 64 + 32]), H[i]))
      s[12] = add(s[12], all(8))
      q = cast[Part](addr q[wideBytes])
    secureClearPod(s)
    secureClearPod(x)
    secureClearPod(L)
    secureClearPod(H)
  {.pop.}

proc wideXor*(S: array[16, uint32], A: var openArray[byte]): int =
  ## S: the state of the first block. A: changed in place, as far as whole groups of
  ## eight blocks go. Hands back how many bytes that was: 0 on a CPU without AVX2.
  when cpuWaysBuilt:
    if cpuHasAvx2 and A.len >= wideBytes:
      xorWide(S, cast[Part](addr A[0]), A.len div wideBytes)
      result = A.len - A.len mod wideBytes
