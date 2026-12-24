## ------------------------------------------------------------------
## AES-256 bulk <- many blocks at once, in constant time
## ------------------------------------------------------------------
##
## Def. 1 (S-box): the one step of AES that swaps each byte for another by a
##   fixed table of 256 entries. Reading a table at a secret place shows, in the
##   time it takes, which place was read.
## Def. 2 (bitsliced): the bits of 64 bytes are sorted into 8 words, word 0 has
##   all lowest bits, word 7 all highest. The S-box is then 113 and/xor steps on
##   whole words: no table, no secret place, and 4 blocks for the price of one.
##
##   64 bytes = 4 blocks      8 words of 64 bits
##   b0 b1 b2 … b63     ─▶    w0 = bit 0 of b0, b1, b2 …
##                            w7 = bit 7 of b0, b1, b2 …
##
## Two ways to one answer:
##
##   …Ni          x86 with AES instructions, 8 blocks in flight; asked of the CPU
##                when the program runs, no build switch needed
##   bitsliced    every other CPU
##
## The bitsliced rounds follow BearSSL's aes_ct64 (Thomas Pornin, MIT licence,
## see THIRD_PARTY_LICENSES.md); the S-box circuit is by Boyar and Peralta.

import ../../helpers/[cpu_ways, secure_memory]

const
  rounds256 = 14

type
  Aes256Sliced* = array[(rounds256 + 1) * 8, uint64]
    ## The round keys in the order of Def. 2.
  Words = array[8, uint64]
  BytePtr* = ptr UncheckedArray[uint8]

{.push overflowChecks: off, rangeChecks: off, boundChecks: off, stackTrace: off,
  lineTrace: off.}

## ----------------------------- bitsliced ------------------------------

proc sboxSliced(q: var Words) {.inline.} =
  ## The S-box on 64 bytes, as and/xor steps.
  var
    x0 = q[7]
    x1 = q[6]
    x2 = q[5]
    x3 = q[4]
    x4 = q[3]
    x5 = q[2]
    x6 = q[1]
    x7 = q[0]
    # the bits mixed before the non-linear part
    y14 = x3 xor x5
    y13 = x0 xor x6
    y9 = x0 xor x3
    y8 = x0 xor x5
    t0 = x1 xor x2
    y1 = t0 xor x7
    y4 = y1 xor x3
    y12 = y13 xor y14
    y2 = y1 xor x0
    y5 = y1 xor x6
    y3 = y5 xor y8
    t1 = x4 xor y12
    y15 = t1 xor x5
    y20 = t1 xor x1
    y6 = y15 xor x7
    y10 = y15 xor t0
    y11 = y20 xor y9
    y7 = x7 xor y11
    y17 = y10 xor y11
    y19 = y10 xor y8
    y16 = t0 xor y11
    y21 = y13 xor y16
    y18 = x0 xor y16
    # the non-linear part: one inversion
    t2 = y12 and y15
    t3 = y3 and y6
    t4 = t3 xor t2
    t5 = y4 and x7
    t6 = t5 xor t2
    t7 = y13 and y16
    t8 = y5 and y1
    t9 = t8 xor t7
    t10 = y2 and y7
    t11 = t10 xor t7
    t12 = y9 and y11
    t13 = y14 and y17
    t14 = t13 xor t12
    t15 = y8 and y10
    t16 = t15 xor t12
    t17 = t4 xor t14
    t18 = t6 xor t16
    t19 = t9 xor t14
    t20 = t11 xor t16
    t21 = t17 xor y20
    t22 = t18 xor y19
    t23 = t19 xor y21
    t24 = t20 xor y18
    t25 = t21 xor t22
    t26 = t21 and t23
    t27 = t24 xor t26
    t28 = t25 and t27
    t29 = t28 xor t22
    t30 = t23 xor t24
    t31 = t22 xor t26
    t32 = t31 and t30
    t33 = t32 xor t24
    t34 = t23 xor t33
    t35 = t27 xor t33
    t36 = t24 and t35
    t37 = t36 xor t34
    t38 = t27 xor t36
    t39 = t29 and t38
    t40 = t25 xor t39
    t41 = t40 xor t37
    t42 = t29 xor t33
    t43 = t29 xor t40
    t44 = t33 xor t37
    t45 = t42 xor t41
    z0 = t44 and y15
    z1 = t37 and y6
    z2 = t33 and x7
    z3 = t43 and y16
    z4 = t40 and y1
    z5 = t29 and y7
    z6 = t42 and y11
    z7 = t45 and y17
    z8 = t41 and y10
    z9 = t44 and y12
    z10 = t37 and y3
    z11 = t33 and y4
    z12 = t43 and y13
    z13 = t40 and y5
    z14 = t29 and y2
    z15 = t42 and y9
    z16 = t45 and y14
    z17 = t41 and y8
    # the bits mixed back
    t46 = z15 xor z16
    t47 = z10 xor z11
    t48 = z5 xor z13
    t49 = z9 xor z10
    t50 = z2 xor z12
    t51 = z2 xor z5
    t52 = z7 xor z8
    t53 = z0 xor z3
    t54 = z6 xor z7
    t55 = z16 xor z17
    t56 = z12 xor t48
    t57 = t50 xor t53
    t58 = z4 xor t46
    t59 = z3 xor t54
    t60 = t46 xor t57
    t61 = z14 xor t57
    t62 = t52 xor t58
    t63 = t49 xor t58
    t64 = z4 xor t59
    t65 = t61 xor t62
    t66 = z1 xor t63
    t67 = t64 xor t65
    s3 = t53 xor t66
  q[7] = t59 xor t63
  q[6] = t64 xor not s3
  q[5] = t55 xor not t67
  q[4] = s3
  q[3] = t51 xor t66
  q[2] = t47 xor t65
  q[1] = t56 xor not t62
  q[0] = t48 xor not t60

template swapBits(x, y: var uint64, low, high: uint64, s: int) =
  ## Trades the `high` bits of x for the `low` bits of y.
  t = x
  x = (t and low) or ((y and low) shl s)
  y = ((t and high) shr s) or (y and high)

proc ortho(q: var Words) {.inline.} =
  ## Bytes in order <-> Def. 2; doing it twice gives the start back.
  var t: uint64 = 0
  swapBits(q[0], q[1], 0x5555555555555555'u64, 0xAAAAAAAAAAAAAAAA'u64, 1)
  swapBits(q[2], q[3], 0x5555555555555555'u64, 0xAAAAAAAAAAAAAAAA'u64, 1)
  swapBits(q[4], q[5], 0x5555555555555555'u64, 0xAAAAAAAAAAAAAAAA'u64, 1)
  swapBits(q[6], q[7], 0x5555555555555555'u64, 0xAAAAAAAAAAAAAAAA'u64, 1)
  swapBits(q[0], q[2], 0x3333333333333333'u64, 0xCCCCCCCCCCCCCCCC'u64, 2)
  swapBits(q[1], q[3], 0x3333333333333333'u64, 0xCCCCCCCCCCCCCCCC'u64, 2)
  swapBits(q[4], q[6], 0x3333333333333333'u64, 0xCCCCCCCCCCCCCCCC'u64, 2)
  swapBits(q[5], q[7], 0x3333333333333333'u64, 0xCCCCCCCCCCCCCCCC'u64, 2)
  swapBits(q[0], q[4], 0x0F0F0F0F0F0F0F0F'u64, 0xF0F0F0F0F0F0F0F0'u64, 4)
  swapBits(q[1], q[5], 0x0F0F0F0F0F0F0F0F'u64, 0xF0F0F0F0F0F0F0F0'u64, 4)
  swapBits(q[2], q[6], 0x0F0F0F0F0F0F0F0F'u64, 0xF0F0F0F0F0F0F0F0'u64, 4)
  swapBits(q[3], q[7], 0x0F0F0F0F0F0F0F0F'u64, 0xF0F0F0F0F0F0F0F0'u64, 4)

proc load32(p: BytePtr, o: int): uint64 {.inline.} =
  ## 4 bytes, lowest first.
  result = uint64(p[o]) or (uint64(p[o + 1]) shl 8) or (uint64(p[o + 2]) shl 16) or
    (uint64(p[o + 3]) shl 24)

proc spread(x: uint64): uint64 {.inline.} =
  ## 4 bytes side by side -> with an empty byte behind each.
  result = (x or (x shl 16)) and 0x0000FFFF0000FFFF'u64
  result = (result or (result shl 8)) and 0x00FF00FF00FF00FF'u64

proc close(x: uint64): uint64 {.inline.} =
  ## The way back from `spread`.
  result = x and 0x00FF00FF00FF00FF'u64
  result = (result or (result shr 8)) and 0x0000FFFF0000FFFF'u64
  result = (result or (result shr 16)) and 0xFFFFFFFF'u64

proc takeBlock(q: var Words, lane: int, p: BytePtr) {.inline.} =
  ## p: 16 bytes, placed as block `lane` (0..3).
  q[lane] = spread(load32(p, 0)) or (spread(load32(p, 8)) shl 8)
  q[lane + 4] = spread(load32(p, 4)) or (spread(load32(p, 12)) shl 8)

proc giveBlock(q: Words, lane: int, p: BytePtr) {.inline.} =
  ## The 16 bytes of block `lane`.
  var
    W: array[4, uint64] = [close(q[lane]), close(q[lane + 4]),
      close(q[lane] shr 8), close(q[lane + 4] shr 8)]
  for i in 0 ..< 16:
    p[i] = uint8((W[i shr 2] shr ((i and 3) * 8)) and 0xff)

proc shiftRowsSliced(q: var Words) {.inline.} =
  for i in 0 .. 7:
    q[i] = (q[i] and 0x000000000000FFFF'u64) or
      ((q[i] and 0x00000000FFF00000'u64) shr 4) or
      ((q[i] and 0x00000000000F0000'u64) shl 12) or
      ((q[i] and 0x0000FF0000000000'u64) shr 8) or
      ((q[i] and 0x000000FF00000000'u64) shl 8) or
      ((q[i] and 0xF000000000000000'u64) shr 12) or
      ((q[i] and 0x0FFF000000000000'u64) shl 4)

template turn(x: uint64, n: int): uint64 =
  (x shr n) or (x shl (64 - n))

proc mixColumnsSliced(q: var Words) {.inline.} =
  var
    a: Words = q
    r: Words = [turn(q[0], 16), turn(q[1], 16), turn(q[2], 16), turn(q[3], 16),
      turn(q[4], 16), turn(q[5], 16), turn(q[6], 16), turn(q[7], 16)]
    top: uint64 = q[7] xor r[7]
  q[0] = top xor r[0] xor turn(a[0] xor r[0], 32)
  q[1] = a[0] xor r[0] xor top xor r[1] xor turn(a[1] xor r[1], 32)
  q[2] = a[1] xor r[1] xor r[2] xor turn(a[2] xor r[2], 32)
  q[3] = a[2] xor r[2] xor top xor r[3] xor turn(a[3] xor r[3], 32)
  q[4] = a[3] xor r[3] xor top xor r[4] xor turn(a[4] xor r[4], 32)
  q[5] = a[4] xor r[4] xor r[5] xor turn(a[5] xor r[5], 32)
  q[6] = a[5] xor r[5] xor r[6] xor turn(a[6] xor r[6], 32)
  q[7] = a[6] xor r[6] xor r[7] xor turn(a[7] xor r[7], 32)

proc addKey(q: var Words, k: Aes256Sliced, round: int) {.inline.} =
  for i in 0 .. 7:
    q[i] = q[i] xor k[round * 8 + i]

proc cipherSliced(q: var Words, k: Aes256Sliced) =
  ## Four blocks, already in the order of Def. 2.
  addKey(q, k, 0)
  for r in 1 ..< rounds256:
    sboxSliced(q)
    shiftRowsSliced(q)
    mixColumnsSliced(q)
    addKey(q, k, r)
  sboxSliced(q)
  shiftRowsSliced(q)
  addKey(q, k, rounds256)

proc sboxBytes*(A: var array[4, uint8]) =
  ## The S-box on 4 bytes, for the key expansion.
  var q: Words = default(Words)
  q[0] = uint64(A[0]) or (uint64(A[1]) shl 8) or (uint64(A[2]) shl 16) or
    (uint64(A[3]) shl 24)
  ortho(q)
  sboxSliced(q)
  ortho(q)
  for i in 0 .. 3:
    A[i] = uint8((q[0] shr (i * 8)) and 0xff)
  secureClearPod(q)

proc sliceKeys*(K: array[(rounds256 + 1) * 16, uint8]): Aes256Sliced =
  ## K: the 15 round keys as bytes -> each one four times over, sliced.
  var q: Words = default(Words)
  for r in 0 .. rounds256:
    for lane in 0 .. 3:
      takeBlock(q, lane, cast[BytePtr](unsafeAddr K[r * 16]))
    ortho(q)
    for i in 0 .. 7:
      result[r * 8 + i] = q[i]
  secureClearPod(q)

proc blockSliced*(k: Aes256Sliced, p: BytePtr) =
  ## One block in place.
  var q: Words = default(Words)
  takeBlock(q, 0, p)
  ortho(q)
  cipherSliced(q, k)
  ortho(q)
  giveBlock(q, 0, p)
  secureClearPod(q)

proc putCounter(p: BytePtr, high, low: uint64) {.inline.} =
  ## A 128-bit number, highest byte first.
  for i in 0 .. 7:
    p[i] = uint8((high shr (56 - i * 8)) and 0xff)
    p[8 + i] = uint8((low shr (56 - i * 8)) and 0xff)

proc ctrSliced(k: Aes256Sliced, high, low: uint64, p: BytePtr, blocks: int) =
  ## p: `blocks` blocks, each xored with the cipher of its counter.
  var
    q: Words = default(Words)
    ks: array[64, uint8] = default(array[64, uint8])
    h: uint64 = high
    l: uint64 = low
    done: int = 0
    n: int = 0
  while done < blocks:
    n = min(4, blocks - done)
    for lane in 0 ..< n:
      putCounter(cast[BytePtr](addr ks[lane * 16]), h, l)
      takeBlock(q, lane, cast[BytePtr](addr ks[lane * 16]))
      l = l + 1
      h = h + uint64(l == 0)
    ortho(q)
    cipherSliced(q, k)
    ortho(q)
    for lane in 0 ..< n:
      giveBlock(q, lane, cast[BytePtr](addr ks[lane * 16]))
    for i in 0 ..< n * 16:
      p[done * 16 + i] = p[done * 16 + i] xor ks[i]
    done = done + n
  secureClearPod(q)
  secureClearBytes(ks)

proc ecbSliced(k: Aes256Sliced, src, dst: BytePtr, blocks: int) =
  ## src/dst: `blocks` independent 16-byte blocks encrypted four at a time.
  var
    q: Words = default(Words)
    done: int = 0
    n: int = 0
  while done < blocks:
    n = min(4, blocks - done)
    for lane in 0 ..< n:
      takeBlock(q, lane, cast[BytePtr](addr src[(done + lane) * 16]))
    ortho(q)
    cipherSliced(q, k)
    ortho(q)
    for lane in 0 ..< n:
      giveBlock(q, lane, cast[BytePtr](addr dst[(done + lane) * 16]))
    done = done + n
  secureClearPod(q)

## ------------------------- AES instructions ---------------------------

when cpuWaysBuilt:
  {.pragma: withAes, codegenDecl: aesOnly.}
  type
    Vec {.importc: "__m128i", header: "<wmmintrin.h>", bycopy.} = object

  proc load(p: pointer): Vec {.importc: "_mm_loadu_si128", header: "<emmintrin.h>".}
  proc store(p: pointer, v: Vec) {.importc: "_mm_storeu_si128", header: "<emmintrin.h>".}
  proc xorV(a, b: Vec): Vec {.importc: "_mm_xor_si128", header: "<emmintrin.h>".}
  proc aesRound(a, k: Vec): Vec {.importc: "_mm_aesenc_si128", header: "<wmmintrin.h>".}
  proc aesLast(a, k: Vec): Vec {.importc: "_mm_aesenclast_si128", header: "<wmmintrin.h>".}

  proc blockNi*(K: array[(rounds256 + 1) * 16, uint8], p: BytePtr) {.withAes.} =
    ## One block in place.
    var v: Vec = xorV(load(p), load(unsafeAddr K[0]))
    for r in 1 ..< rounds256:
      v = aesRound(v, load(unsafeAddr K[r * 16]))
    store(p, aesLast(v, load(unsafeAddr K[rounds256 * 16])))

  proc ctrNi(K: array[(rounds256 + 1) * 16, uint8], high, low: uint64, p: BytePtr,
      blocks: int) {.withAes.} =
    ## Eight blocks run through the rounds side by side: the CPU starts a new round
    ## step each tick and has the answer some ticks later.
    var
      k {.noinit.}: array[rounds256 + 1, Vec]
      v {.noinit.}: array[8, Vec]
      c {.noinit.}: array[128, uint8]
      h: uint64 = high
      l: uint64 = low
      done: int = 0
      n: int = 0
    for r in 0 .. rounds256:
      k[r] = load(unsafeAddr K[r * 16])
    while done < blocks:
      n = min(8, blocks - done)
      for i in 0 ..< n:
        putCounter(cast[BytePtr](addr c[i * 16]), h, l)
        l = l + 1
        h = h + uint64(l == 0)
      for i in 0 .. 7:
        v[i] = xorV(load(addr c[i * 16]), k[0])
      for r in 1 ..< rounds256:
        v[0] = aesRound(v[0], k[r])
        v[1] = aesRound(v[1], k[r])
        v[2] = aesRound(v[2], k[r])
        v[3] = aesRound(v[3], k[r])
        v[4] = aesRound(v[4], k[r])
        v[5] = aesRound(v[5], k[r])
        v[6] = aesRound(v[6], k[r])
        v[7] = aesRound(v[7], k[r])
      for i in 0 ..< n:
        store(addr p[(done + i) * 16], xorV(load(addr p[(done + i) * 16]),
          aesLast(v[i], k[rounds256])))
      done = done + n
    secureClearPod(k)
    secureClearPod(v)
    secureClearBytes(c)

  proc ecbNi(K: array[(rounds256 + 1) * 16, uint8], src, dst: BytePtr,
      blocks: int) {.withAes.} =
    ## Eight independent ECB blocks in flight with AES-NI (for Frodo matrix A).
    var
      k {.noinit.}: array[rounds256 + 1, Vec]
      v {.noinit.}: array[8, Vec]
      done: int = 0
      n: int = 0
    for r in 0 .. rounds256:
      k[r] = load(unsafeAddr K[r * 16])
    while done < blocks:
      n = min(8, blocks - done)
      for i in 0 ..< n:
        v[i] = xorV(load(addr src[(done + i) * 16]), k[0])
      for i in n .. 7:
        v[i] = v[0]
      for r in 1 ..< rounds256:
        v[0] = aesRound(v[0], k[r])
        v[1] = aesRound(v[1], k[r])
        v[2] = aesRound(v[2], k[r])
        v[3] = aesRound(v[3], k[r])
        v[4] = aesRound(v[4], k[r])
        v[5] = aesRound(v[5], k[r])
        v[6] = aesRound(v[6], k[r])
        v[7] = aesRound(v[7], k[r])
      for i in 0 ..< n:
        store(addr dst[(done + i) * 16], aesLast(v[i], k[rounds256]))
      done = done + n
    secureClearPod(k)
    secureClearPod(v)

{.pop.}

proc ctrBlocks*(K: array[(rounds256 + 1) * 16, uint8], S: Aes256Sliced,
    high, low: uint64, p: BytePtr, blocks: int, instructions: bool) =
  ## K/S: the round keys, as bytes and sliced. high/low: the first counter.
  ## p: whole blocks, changed in place. instructions: use the CPU's AES when it has it.
  when cpuWaysBuilt:
    if instructions and cpuHasAes:
      ctrNi(K, high, low, p, blocks)
      return
  ctrSliced(S, high, low, p, blocks)

proc ecbBlocks*(K: array[(rounds256 + 1) * 16, uint8], S: Aes256Sliced,
    src, dst: BytePtr, blocks: int, instructions: bool = true) =
  ## K/S: AES-256 round keys. src/dst: `blocks` independent 16-byte blocks.
  when cpuWaysBuilt:
    if instructions and cpuHasAes:
      ecbNi(K, src, dst, blocks)
      return
  ecbSliced(S, src, dst, blocks)
