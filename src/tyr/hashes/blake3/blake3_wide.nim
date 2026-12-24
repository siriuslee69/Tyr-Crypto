## ------------------------------------------------------------------
## BLAKE3, eight chunks at once <- AVX2, found when the program runs
## ------------------------------------------------------------------
##
## Def. 1 (chunk): BLAKE3 cuts its input into pieces of 1024 bytes and hashes each
##   one alone, 16 blocks of 64 bytes after each other. Only the answers (32 bytes a
##   chunk) are then joined, two by two. So eight chunks can run side by side:
##
##   chunk 0   b0 ─▶ b1 ─▶ … ─▶ b15 ─▶ 32 bytes
##   chunk 1   b0 ─▶ b1 ─▶ … ─▶ b15 ─▶ 32 bytes       one step works on all eight
##   …
##   chunk 7   b0 ─▶ b1 ─▶ … ─▶ b15 ─▶ 32 bytes
##
## Register i holds number i of all eight chunks (as in ciphers/chacha/chacha20_wide).

import ../../helpers/[cpu_ways, secure_memory]

const
  wideChunks* = 8
  wideInputBytes* = wideChunks * 1024
  blake3Schedule*: array[7, array[16, int]] = block:
    ## Which word of the block each step of each round takes; round r + 1 is round r
    ## read through one fixed exchange.
    const next: array[16, int] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
    var t: array[7, array[16, int]] = default(array[7, array[16, int]])
    for i in 0 .. 15:
      t[0][i] = i
    for r in 1 .. 6:
      for i in 0 .. 15:
        t[r][i] = t[r - 1][next[i]]
    t

type
  ChunkAnswers* = array[wideChunks, array[8, uint32]]
    ## One row of 32 bytes (8 numbers) per chunk.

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

  template quarter(a, b, c, d, x, y: untyped) =
    v[a] = add(add(v[a], v[b]), m[x])
    v[d] = order(mix(v[d], v[a]), by16)
    v[c] = add(v[c], v[d])
    t = mix(v[b], v[c])
    v[b] = both(down(t, 12), up(t, 20))
    v[a] = add(add(v[a], v[b]), m[y])
    v[d] = order(mix(v[d], v[a]), by8)
    v[c] = add(v[c], v[d])
    t = mix(v[b], v[c])
    v[b] = both(down(t, 7), up(t, 25))

  template turnSquare(r: untyped, o: int, into: untyped, k: int) =
    ## Registers r[o .. o+7] as an 8 x 8 square, rows become columns into[k .. k+7].
    a0 = low32(r[o], r[o + 1])
    a1 = high32(r[o], r[o + 1])
    a2 = low32(r[o + 2], r[o + 3])
    a3 = high32(r[o + 2], r[o + 3])
    a4 = low32(r[o + 4], r[o + 5])
    a5 = high32(r[o + 4], r[o + 5])
    a6 = low32(r[o + 6], r[o + 7])
    a7 = high32(r[o + 6], r[o + 7])
    b0 = low64(a0, a2)
    b1 = high64(a0, a2)
    b2 = low64(a1, a3)
    b3 = high64(a1, a3)
    b4 = low64(a4, a6)
    b5 = high64(a4, a6)
    b6 = low64(a5, a7)
    b7 = high64(a5, a7)
    into[k] = halves(b0, b4, 0x20)
    into[k + 1] = halves(b1, b5, 0x20)
    into[k + 2] = halves(b2, b6, 0x20)
    into[k + 3] = halves(b3, b7, 0x20)
    into[k + 4] = halves(b0, b4, 0x31)
    into[k + 5] = halves(b1, b5, 0x31)
    into[k + 6] = halves(b2, b6, 0x31)
    into[k + 7] = halves(b3, b7, 0x31)

  {.push overflowChecks: off, rangeChecks: off, boundChecks: off, stackTrace: off,
    lineTrace: off.}
  proc chunksWide(p: Part, key: array[8, uint32], counter: uint64, flags, first,
      last: uint32, R: var ChunkAnswers) {.withAvx2.} =
    ## p: 8 chunks. key: the start value. counter: the number of the first chunk.
    ## flags: for every block; first/last: added for block 0 and block 15.
    const
      turn16: array[32, uint8] = [2'u8, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13]
      turn8: array[32, uint8] = [1'u8, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12,
        1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12]
      start: array[4, uint32] = [0x6a09e667'u32, 0xbb67ae85'u32, 0x3c6ef372'u32,
        0xa54ff53a'u32]
    var
      v {.noinit.}, m {.noinit.}: array[16, V]
      cv {.noinit.}, rows {.noinit.}: array[8, V]
      a0 {.noinit.}, a1 {.noinit.}, a2 {.noinit.}, a3 {.noinit.}: V
      a4 {.noinit.}, a5 {.noinit.}, a6 {.noinit.}, a7 {.noinit.}: V
      b0 {.noinit.}, b1 {.noinit.}, b2 {.noinit.}, b3 {.noinit.}: V
      b4 {.noinit.}, b5 {.noinit.}, b6 {.noinit.}, b7 {.noinit.}: V
      t {.noinit.}: V
      M16: array[32, uint8] = turn16
      M8: array[32, uint8] = turn8
      by16: V = load(addr M16[0])
      by8: V = load(addr M8[0])
      low {.noinit.}, high {.noinit.}: array[8, uint32]
      f: uint32 = 0
    for i in 0 .. 7:
      low[i] = uint32((counter + uint64(i)) and 0xffff_ffff'u64)
      high[i] = uint32((counter + uint64(i)) shr 32)
      cv[i] = all(cast[cint](key[i]))
    for b in 0 .. 15:
      for i in 0 .. 7:
        rows[i] = load(addr p[i * 1024 + b * 64])
      turnSquare(rows, 0, m, 0)
      for i in 0 .. 7:
        rows[i] = load(addr p[i * 1024 + b * 64 + 32])
      turnSquare(rows, 0, m, 8)
      f = flags
      if b == 0:
        f = f or first
      if b == 15:
        f = f or last
      for i in 0 .. 7:
        v[i] = cv[i]
      for i in 0 .. 3:
        v[8 + i] = all(cast[cint](start[i]))
      v[12] = load(addr low[0])
      v[13] = load(addr high[0])
      v[14] = all(64)
      v[15] = all(cast[cint](f))
      for r in blake3Schedule:
        quarter(0, 4, 8, 12, r[0], r[1])
        quarter(1, 5, 9, 13, r[2], r[3])
        quarter(2, 6, 10, 14, r[4], r[5])
        quarter(3, 7, 11, 15, r[6], r[7])
        quarter(0, 5, 10, 15, r[8], r[9])
        quarter(1, 6, 11, 12, r[10], r[11])
        quarter(2, 7, 8, 13, r[12], r[13])
        quarter(3, 4, 9, 14, r[14], r[15])
      for i in 0 .. 7:
        cv[i] = mix(v[i], v[i + 8])
    turnSquare(cv, 0, rows, 0)
    for i in 0 .. 7:
      store(addr R[i][0], rows[i])
    secureClearPod(v)
    secureClearPod(m)
    secureClearPod(cv)
    secureClearPod(rows)
  {.pop.}

proc wideChunkAnswers*(A: openArray[byte], key: array[8, uint32], counter: uint64,
    flags, first, last: uint32, R: var ChunkAnswers): bool =
  ## A: at least 8 whole chunks, of which the first 8 are hashed into R.
  ## key/counter/flags: as in `chunksWide`. False, and R untouched, on a CPU without
  ## AVX2 or when A is too short.
  when cpuWaysBuilt:
    if cpuHasAvx2 and A.len >= wideInputBytes:
      chunksWide(cast[Part](unsafeAddr A[0]), key, counter, flags, first, last, R)
      result = true

proc wideChunksReady*(): bool {.inline.} =
  ## True when `wideChunkAnswers` can work on this CPU, asked before input is
  ## copied together for it.
  result = cpuHasAvx2
