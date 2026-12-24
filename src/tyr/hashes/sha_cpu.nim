## ---------------------------------------------------------------------
## SHA CPU <- SHA-1 and SHA-256 with the processor's own SHA instructions
## ---------------------------------------------------------------------
##
##   32-byte or 20-byte state ──▶ blocks of 64 bytes, as many as there are ──▶ state
##
## Intel since 2019 and AMD since 2017 do four rounds of SHA-1 or two of SHA-256 in one
## instruction. Whether THIS processor can is asked when the program starts
## (helpers/cpu_ways); sha1.nim and sha256.nim call these only behind `if cpuHasSha:`.
##
##   rounds of SHA-1     80 = 20 groups of 4; the mixing rule changes every 5 groups
##   rounds of SHA-256   64 = 16 groups of 4
##
##   Def. 1 (schedule): the block is 16 words, four to a register, W[0] … W[3]. Group r
##   (4 and later) needs new words, made of the four groups before it; they overwrite the
##   oldest, so four registers are enough:
##
##       W[r] ◀── W[r-4], W[r-3], W[r-2], W[r-1]        kept at place r and 3
##
## The same steps for every input: nothing here depends on secret bytes but the result.

import runePragmas
import ../helpers/[cpu_ways, secure_memory]

when cpuWaysBuilt:
  type
    M128i {.importc: "__m128i", header: "immintrin.h", bycopy.} = object
    Bytes64 = ptr UncheckedArray[byte]

  {.push header: "immintrin.h", nodecl.}
  proc mm_loadu_si128(p: pointer): M128i {.importc: "_mm_loadu_si128".}
  proc mm_storeu_si128(p: pointer, a: M128i) {.importc: "_mm_storeu_si128".}
  proc mm_set_epi64x(a, b: int64): M128i {.importc: "_mm_set_epi64x".}
  proc mm_set_epi32(a, b, c, d: cint): M128i {.importc: "_mm_set_epi32".}
  proc mm_shuffle_epi8(a, b: M128i): M128i {.importc: "_mm_shuffle_epi8".}
  proc mm_shuffle_epi32(a: M128i, k: cint): M128i {.importc: "_mm_shuffle_epi32".}
  proc mm_alignr_epi8(a, b: M128i, k: cint): M128i {.importc: "_mm_alignr_epi8".}
  proc mm_blend_epi16(a, b: M128i, k: cint): M128i {.importc: "_mm_blend_epi16".}
  proc mm_extract_epi32(a: M128i, k: cint): cint {.importc: "_mm_extract_epi32".}
  proc mm_add_epi32(a, b: M128i): M128i {.importc: "_mm_add_epi32".}
  proc mm_xor_si128(a, b: M128i): M128i {.importc: "_mm_xor_si128".}
  proc mm_sha1rnds4_epu32(a, b: M128i, k: cint): M128i {.importc: "_mm_sha1rnds4_epu32".}
  proc mm_sha1nexte_epu32(a, b: M128i): M128i {.importc: "_mm_sha1nexte_epu32".}
  proc mm_sha1msg1_epu32(a, b: M128i): M128i {.importc: "_mm_sha1msg1_epu32".}
  proc mm_sha1msg2_epu32(a, b: M128i): M128i {.importc: "_mm_sha1msg2_epu32".}
  proc mm_sha256rnds2_epu32(a, b, k: M128i): M128i {.importc: "_mm_sha256rnds2_epu32".}
  proc mm_sha256msg1_epu32(a, b: M128i): M128i {.importc: "_mm_sha256msg1_epu32".}
  proc mm_sha256msg2_epu32(a, b: M128i): M128i {.importc: "_mm_sha256msg2_epu32".}
  {.pop.}

  {.pragma: withSha, codegenDecl: shaOnly.}

  {.push checks: off, stackTrace: off, lineTrace: off.}

  template sha1Words(W: untyped, r: int): M128i =
    ## Def. 1 for SHA-1.
    W[r and 3] = mm_sha1msg2_epu32(mm_xor_si128(mm_sha1msg1_epu32(W[r and 3],
      W[(r + 1) and 3]), W[(r + 2) and 3]), W[(r + 3) and 3])
    W[r and 3]

  template sha1Group(rule: cint, words: M128i) =
    ## Four rounds. e: the fifth letter, which the instruction keeps apart.
    t = abcd
    abcd = mm_sha1rnds4_epu32(abcd, mm_sha1nexte_epu32(e, words), rule)
    e = t

  proc sha1BlocksCpu*(state: var array[5, uint32], A: ptr UncheckedArray[byte],
      n: int) {.withSha, role: math.} =
    ## state: mixed in place. A/n: n blocks of 64 bytes.
    var
      order: M128i = mm_set_epi64x(0x0001020304050607, 0x08090a0b0c0d0e0f)
      abcd: M128i = mm_shuffle_epi32(mm_loadu_si128(addr state[0]), 0x1b)
      e: M128i = mm_set_epi32(cast[cint](state[4]), 0, 0, 0)
      W {.noinit.}: array[4, M128i]
      abcd0, e0, t {.noinit.}: M128i
      p: int = 0
      r: int = 0
    while p < n * 64:
      abcd0 = abcd
      e0 = e
      r = 0
      while r < 4:
        W[r] = mm_shuffle_epi8(mm_loadu_si128(addr A[p + r * 16]), order)
        r = r + 1
      # the first group adds the fifth letter as it is, without turning it
      t = abcd
      abcd = mm_sha1rnds4_epu32(abcd, mm_add_epi32(e, W[0]), 0)
      e = t
      sha1Group(0, W[1])
      sha1Group(0, W[2])
      sha1Group(0, W[3])
      sha1Group(0, sha1Words(W, 4))
      for i in 5 .. 9:
        sha1Group(1, sha1Words(W, i))
      for i in 10 .. 14:
        sha1Group(2, sha1Words(W, i))
      for i in 15 .. 19:
        sha1Group(3, sha1Words(W, i))
      e = mm_sha1nexte_epu32(e, e0)
      abcd = mm_add_epi32(abcd, abcd0)
      p = p + 64
    mm_storeu_si128(addr state[0], mm_shuffle_epi32(abcd, 0x1b))
    state[4] = cast[uint32](mm_extract_epi32(e, 3))
    secureClearPod(W)

  template sha256Words(W: untyped, r: int): M128i =
    ## Def. 1 for SHA-256.
    W[r and 3] = mm_sha256msg2_epu32(mm_add_epi32(mm_sha256msg1_epu32(W[r and 3],
      W[(r + 1) and 3]), mm_alignr_epi8(W[(r + 3) and 3], W[(r + 2) and 3], 4)),
      W[(r + 3) and 3])
    W[r and 3]

  proc sha256BlocksCpu*(state: var array[8, uint32], K: array[64, uint32],
      A: ptr UncheckedArray[byte], n: int) {.withSha, role: math.} =
    ## state: mixed in place. K: the round numbers of the standard. A/n: n blocks of 64
    ## bytes. The instruction wants the letters as (a b e f) and (c d g h).
    var
      order: M128i = mm_set_epi64x(0x0c0d0e0f08090a0b, 0x0405060700010203)
      t: M128i = mm_shuffle_epi32(mm_loadu_si128(addr state[0]), 0xb1)
      cdgh: M128i = mm_shuffle_epi32(mm_loadu_si128(addr state[4]), 0x1b)
      abef: M128i = mm_alignr_epi8(t, cdgh, 8)
      W {.noinit.}: array[4, M128i]
      abef0, cdgh0 {.noinit.}: M128i
      p: int = 0
      r: int = 0
    cdgh = mm_blend_epi16(cdgh, t, 0xf0)
    while p < n * 64:
      abef0 = abef
      cdgh0 = cdgh
      r = 0
      while r < 16:
        if r < 4:
          W[r] = mm_shuffle_epi8(mm_loadu_si128(addr A[p + r * 16]), order)
          t = W[r]
        else:
          t = sha256Words(W, r)
        t = mm_add_epi32(t, mm_loadu_si128(unsafeAddr K[r * 4]))
        cdgh = mm_sha256rnds2_epu32(cdgh, abef, t)
        abef = mm_sha256rnds2_epu32(abef, cdgh, mm_shuffle_epi32(t, 0x0e))
        r = r + 1
      abef = mm_add_epi32(abef, abef0)
      cdgh = mm_add_epi32(cdgh, cdgh0)
      p = p + 64
    t = mm_shuffle_epi32(abef, 0x1b)
    cdgh = mm_shuffle_epi32(cdgh, 0xb1)
    mm_storeu_si128(addr state[0], mm_blend_epi16(t, cdgh, 0xf0))
    mm_storeu_si128(addr state[4], mm_alignr_epi8(cdgh, t, 8))
    secureClearPod(W)

  {.pop.}
