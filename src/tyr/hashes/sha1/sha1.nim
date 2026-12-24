## ---------------------------------------------------------------------
## SHA-1 <- incremental FIPS 180-4 hash, for old formats only
## ---------------------------------------------------------------------
##
##   S = initSha1()          five start numbers
##   S.updateSha1(bytes)     as often as wanted; whole 64-byte blocks are read
##   S.updateSha1(more)        straight from the input, only a rest is kept
##   d = S.finishSha1()      20 bytes; S itself is not changed
##
## Example 1: sha1Hash("abc") = a9993e36 4706816a ba3e2571 7850c26c 9cd0d89d

import std/bitops
import runePragmas
import ../../helpers/[cpu_ways, secure_memory]
import ../sha_cpu

const
  sha1BlockBytes* = 64
  sha1DigestBytes* = 20
  sha1Initial: array[5, uint32] = [0x67452301'u32, 0xefcdab89'u32,
    0x98badcfe'u32, 0x10325476'u32, 0xc3d2e1f0'u32]

type
  Sha1Digest* = array[sha1DigestBytes, byte]
  Sha1Context* = object
    state: array[5, uint32]
    buffer: array[sha1BlockBytes, byte]
    bufferLen: int
    totalBytes: uint64
    initialized: bool

{.push checks: off.}

template load32Be(A: openArray[byte], o: int): uint32 =
  (uint32(A[o]) shl 24) or (uint32(A[o + 1]) shl 16) or
    (uint32(A[o + 2]) shl 8) or uint32(A[o + 3])

template nextWord(W: var array[16, uint32], i: int): uint32 =
  ## The word of round i (16 and later), kept in a ring of 16.
  W[i and 15] = rotateLeftBits(W[(i + 13) and 15] xor W[(i + 8) and 15] xor
    W[(i + 2) and 15] xor W[i and 15], 1)
  W[i and 15]

template step(f, k, w: uint32) =
  ## One round: every letter moves one place on.
  t = rotateLeftBits(a, 5) + f + e + k + w
  e = d
  d = c
  c = rotateLeftBits(b, 30)
  b = a
  a = t

proc compressSha1(S: var Sha1Context, A: openArray[byte], o: int) {.role: {math}.} =
  ## S: state to mix into. A/o: 64 bytes from place o. The caller has checked
  ## that they are there; nothing here checks again.
  var
    W: array[16, uint32]
    a: uint32 = S.state[0]
    b: uint32 = S.state[1]
    c: uint32 = S.state[2]
    d: uint32 = S.state[3]
    e: uint32 = S.state[4]
    t: uint32 = 0
    i: int = 0
  while i < 16:
    W[i] = load32Be(A, o + i * 4)
    step(d xor (b and (c xor d)), 0x5a827999'u32, W[i])
    i = i + 1
  while i < 20:
    step(d xor (b and (c xor d)), 0x5a827999'u32, nextWord(W, i))
    i = i + 1
  while i < 40:
    step(b xor c xor d, 0x6ed9eba1'u32, nextWord(W, i))
    i = i + 1
  while i < 60:
    step((b and c) or (d and (b or c)), 0x8f1bbcdc'u32, nextWord(W, i))
    i = i + 1
  while i < 80:
    step(b xor c xor d, 0xca62c1d6'u32, nextWord(W, i))
    i = i + 1
  S.state[0] = S.state[0] + a
  S.state[1] = S.state[1] + b
  S.state[2] = S.state[2] + c
  S.state[3] = S.state[3] + d
  S.state[4] = S.state[4] + e

proc mixBlocks(S: var Sha1Context, A: openArray[byte], o, n: int) {.role: {math}.} =
  ## n whole blocks of A from place o on. The caller has checked that they are there.
  var i: int = 0
  if n == 0:
    return
  when cpuWaysBuilt:
    if cpuHasSha:
      sha1BlocksCpu(S.state, cast[ptr UncheckedArray[byte]](unsafeAddr A[o]), n)
      return
  while i < n:
    compressSha1(S, A, o + i * sha1BlockBytes)
    i = i + 1

{.pop.}

proc initSha1*(): Sha1Context {.role: {helper}.} =
  ## Reusable incremental SHA-1 state.
  result.state = sha1Initial
  result.initialized = true

proc updateSha1*(S: var Sha1Context, A: openArray[byte]) {.role: {math}.} =
  ## S: hash state to mutate. A: next message bytes.
  var
    o: int = 0
    n: int = 0
  if not S.initialized:
    raise newException(ValueError, "SHA-1 context is not initialized")
  if S.totalBytes > uint64.high div 8'u64 or
      uint64(A.len) > (uint64.high div 8'u64 - S.totalBytes):
    raise newException(ValueError, "SHA-1 input length overflow")
  S.totalBytes = S.totalBytes + uint64(A.len)
  if S.bufferLen > 0 and A.len > 0:
    n = min(sha1BlockBytes - S.bufferLen, A.len)
    copyMem(addr S.buffer[S.bufferLen], unsafeAddr A[0], n)
    S.bufferLen = S.bufferLen + n
    o = n
  if S.bufferLen == sha1BlockBytes:
    mixBlocks(S, S.buffer, 0, 1)
    S.bufferLen = 0
  n = (A.len - o) div sha1BlockBytes
  mixBlocks(S, A, o, n)
  o = o + n * sha1BlockBytes
  if o < A.len:
    n = A.len - o
    copyMem(addr S.buffer[S.bufferLen], unsafeAddr A[o], n)
    S.bufferLen = S.bufferLen + n

proc finishSha1*(S: Sha1Context): Sha1Digest {.role: {math}.} =
  ## Finalize a copy, so a caller may go on with S.
  var
    T: Sha1Context = S
    bitLen: uint64 = 0
    i: int = 0
  if not S.initialized:
    raise newException(ValueError, "SHA-1 context is not initialized")
  bitLen = T.totalBytes * 8'u64
  T.buffer[T.bufferLen] = 0x80'u8
  i = T.bufferLen + 1
  while i < sha1BlockBytes:
    T.buffer[i] = 0'u8
    i = i + 1
  if T.bufferLen >= 56:
    mixBlocks(T, T.buffer, 0, 1)
    zeroMem(addr T.buffer[0], sha1BlockBytes)
  i = 0
  while i < 8:
    T.buffer[63 - i] = byte((bitLen shr (i * 8)) and 0xff'u64)
    i = i + 1
  mixBlocks(T, T.buffer, 0, 1)
  i = 0
  while i < sha1DigestBytes:
    result[i] = byte((T.state[i shr 2] shr (24 - (i and 3) * 8)) and 0xff'u32)
    i = i + 1
  secureClearPod(T)

proc sha1Hash*(A: openArray[byte]): Sha1Digest {.role: {math}.} =
  ## A: complete message to hash.
  var S: Sha1Context = initSha1()
  S.updateSha1(A)
  result = S.finishSha1()
  secureClearPod(S)
