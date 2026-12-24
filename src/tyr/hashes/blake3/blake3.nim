## ------------------------------------------------------------------
## BLAKE3 <- hash, keyed hash and key derivation
## ------------------------------------------------------------------
##
##   call                               for
##   ---------------------------------  ------------------------------------------
##   blake3Hash(bytes)                  one piece of input
##   initBlake3Hasher, updateBlake3,    input that comes in parts
##     finalBlake3
##   blake3KeyedHash(key, bytes)        a tag only the owner of the key can make
##   blake3DeriveKey(context, secret)   a key for one purpose, named by context
##   blake3Context(text), then          the same, when one context is used often
##     blake3DeriveKey(context, ..)
##
## Long input runs eight chunks at a time where the CPU has AVX2 (./blake3_wide).

import std/bitops
import ../../helpers/secure_memory
import ./blake3_wide

when defined(amd64) or defined(i386) or defined(neon) or defined(arm64) or defined(aarch64):
  import ./blake3_simd
  export blake3_simd

const
  blockLen = 64
  chunkLen = 1024
  outLenDefault* = 32
  iv: array[8, uint32] = [
    0x6a09e667'u32, 0xbb67ae85'u32, 0x3c6ef372'u32, 0xa54ff53a'u32,
    0x510e527f'u32, 0x9b05688c'u32, 0x1f83d9ab'u32, 0x5be0cd19'u32
  ]
  flagChunkStart = 1'u32
  flagChunkEnd   = 2'u32
  flagParent     = 4'u32
  flagRoot       = 8'u32
  flagKeyedHash  = 16'u32
  flagDeriveKeyContext = 32'u32
  flagDeriveKeyMaterial = 64'u32

type
  Blake3Mode* = enum
    b3mHash = 0'u32
    b3mKeyedHash = flagKeyedHash
    b3mDeriveKeyContext = flagDeriveKeyContext
    b3mDeriveKeyMaterial = flagDeriveKeyMaterial

  Output = object
    inputCv: array[8, uint32]
    blockWords: array[16, uint32]
    blockLen: uint32
    flags: uint32
    counter: uint64

  Blake3Hasher* = object
    ## key: where every chunk starts. cv: the state of the open chunk. buffer/held: its
    ## bytes not worked in yet. blocksDone: how many blocks of it are.
    ## waiting/waits: finished left halves of the tree (see "the tree" below); 54 levels
    ## are enough for 2^64 bytes.
    key, cv: array[8, uint32]
    buffer: array[blockLen, byte]
    held, blocksDone: int
    baseFlags: uint32
    chunkIndex: uint64
    waiting: array[54, array[8, uint32]]
    waits: int
    initialized: bool

  Blake3CompressBackend* = enum
    bcbAuto
    bcbScalar
    bcbSse2
    bcbNeon
    bcbAvx2

when not declared(Blake3Cv):
  type
    Blake3Cv* = array[8, uint32]
    Blake3Block* = array[16, uint32]
    Blake3Out* = array[16, uint32]

proc store32(outBuf: var openArray[byte], offset: int, w: uint32) {.inline.} =
  outBuf[offset] = byte(w and 0xff)
  outBuf[offset + 1] = byte((w shr 8) and 0xff)
  outBuf[offset + 2] = byte((w shr 16) and 0xff)
  outBuf[offset + 3] = byte((w shr 24) and 0xff)

proc load32(input: openArray[byte], offset: int): uint32 {.inline.} =
  result =
    uint32(input[offset]) or
    (uint32(input[offset + 1]) shl 8) or
    (uint32(input[offset + 2]) shl 16) or
    (uint32(input[offset + 3]) shl 24)

proc g(v: var array[16, uint32], a, b, c, d: int, x, y: uint32) {.inline.} =
  v[a] = v[a] + v[b] + x
  v[d] = rotateRightBits(v[d] xor v[a], 16)
  v[c] = v[c] + v[d]
  v[b] = rotateRightBits(v[b] xor v[c], 12)
  v[a] = v[a] + v[b] + y
  v[d] = rotateRightBits(v[d] xor v[a], 8)
  v[c] = v[c] + v[d]
  v[b] = rotateRightBits(v[b] xor v[c], 7)

{.push overflowChecks: off, rangeChecks: off, boundChecks: off.}

template roundOf(r: static int) =
  ## One of the seven rounds; `blake3Schedule` says which words it takes.
  g(state, 0, 4, 8, 12, words[blake3Schedule[r][0]], words[blake3Schedule[r][1]])
  g(state, 1, 5, 9, 13, words[blake3Schedule[r][2]], words[blake3Schedule[r][3]])
  g(state, 2, 6, 10, 14, words[blake3Schedule[r][4]], words[blake3Schedule[r][5]])
  g(state, 3, 7, 11, 15, words[blake3Schedule[r][6]], words[blake3Schedule[r][7]])
  g(state, 0, 5, 10, 15, words[blake3Schedule[r][8]], words[blake3Schedule[r][9]])
  g(state, 1, 6, 11, 12, words[blake3Schedule[r][10]], words[blake3Schedule[r][11]])
  g(state, 2, 7, 8, 13, words[blake3Schedule[r][12]], words[blake3Schedule[r][13]])
  g(state, 3, 4, 9, 14, words[blake3Schedule[r][14]], words[blake3Schedule[r][15]])

proc compress(cv: array[8, uint32], words: array[16, uint32], counter: uint64, blkLen, flags: uint32): array[16, uint32] =
  ## The one step everything is built from: 32 bytes of state and a block of 64 bytes
  ## become 64 bytes, of which the first 32 are the next state.
  var
    state: array[16, uint32] = [cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
      iv[0], iv[1], iv[2], iv[3], uint32(counter and 0xffffffff'u64),
      uint32(counter shr 32), blkLen, flags]
  roundOf(0)
  roundOf(1)
  roundOf(2)
  roundOf(3)
  roundOf(4)
  roundOf(5)
  roundOf(6)
  for i in 0 ..< 8:
    result[i] = state[i] xor state[i + 8]
    result[i + 8] = state[i + 8] xor cv[i]

{.pop.}

proc blake3Compress*(cv: array[8, uint32], words: array[16, uint32], counter: uint64, blkLen, flags: uint32): array[16, uint32] =
  ## cv: chaining value words.
  ## words: input message block words.
  ## counter: chunk counter.
  ## blkLen: block length.
  ## flags: BLAKE3 flags.
  if blkLen > uint32(blockLen):
    raise newException(ValueError, "BLAKE3 block length exceeds 64 bytes")
  result = compress(cv, words, counter, blkLen, flags)

proc resolveBackend(b: Blake3CompressBackend): Blake3CompressBackend =
  when defined(avx2):
    if b == bcbAuto:
      return bcbAvx2
  else:
    if b == bcbAvx2:
      return bcbScalar
  when defined(sse2):
    if b == bcbAuto:
      return bcbSse2
  else:
    if b == bcbSse2:
      return bcbScalar
  when defined(neon) or defined(arm64) or defined(aarch64):
    if b == bcbAuto:
      return bcbNeon
  else:
    if b == bcbNeon:
      return bcbScalar
  if b == bcbAuto:
    return bcbScalar
  result = b

proc compressLanes[N: static int](cvs: openArray[Blake3Cv], blocks: openArray[Blake3Block],
    o: int, counter: uint64, blkLen, flags: uint32, R: var seq[Blake3Out]) {.inline.} =
  ## cvs/blocks/o: inputs and the first lane index. R: results, written at o.
  ## N = 8 uses the AVX2 kernel, N = 4 the SSE2/NEON kernel.
  var
    cv: array[N, Blake3Cv] = default(array[N, Blake3Cv])
    bl: array[N, Blake3Block] = default(array[N, Blake3Block])
    outs: array[N, Blake3Out] = default(array[N, Blake3Out])
    j: int = 0
  while j < N:
    cv[j] = cvs[o + j]
    bl[j] = blocks[o + j]
    j = j + 1
  when N == 8:
    outs = blake3CompressAvx8(cv, bl, counter, blkLen, flags)
  else:
    outs = blake3CompressSse4(cv, bl, counter, blkLen, flags)
  j = 0
  while j < N:
    R[o + j] = outs[j]
    j = j + 1

proc blake3CompressBatch*(
    cvs: openArray[Blake3Cv],
    blocks: openArray[Blake3Block],
    counter: uint64,
    blkLen, flags: uint32,
    b: Blake3CompressBackend = bcbAuto
  ): seq[Blake3Out] =
  ## Batch compression where counter/blkLen/flags are shared across all lanes.
  if cvs.len != blocks.len:
    raise newException(ValueError, "BLAKE3 batch inputs must have equal lengths")
  if blkLen > uint32(blockLen):
    raise newException(ValueError, "BLAKE3 block length exceeds 64 bytes")
  result = newSeq[Blake3Out](cvs.len)
  var
    backend: Blake3CompressBackend
    i: int = 0
  backend = resolveBackend(b)
  when defined(avx2):
    if backend == bcbAvx2:
      while i + 8 <= cvs.len:
        compressLanes[8](cvs, blocks, i, counter, blkLen, flags, result)
        i = i + 8
  when defined(sse2) or defined(neon) or defined(arm64) or defined(aarch64):
    if backend == bcbSse2 or backend == bcbNeon or backend == bcbAvx2:
      while i + 4 <= cvs.len:
        compressLanes[4](cvs, blocks, i, counter, blkLen, flags, result)
        i = i + 4
  while i < cvs.len:
    result[i] = blake3Compress(cvs[i], blocks[i], counter, blkLen, flags)
    i = i + 1

## ------------------------------ the tree ------------------------------
##
##   input    | chunk 0 | chunk 1 | chunk 2 | chunk 3 | chunk 4 (not full) |
##                 └────┬────┘         └────┬────┘              │
##                   parent               parent                │
##                      └────────┬──────────┘                   │
##                             parent                           │
##                                └───────────┬─────────────────┘
##                                          root ─▶ as many bytes as wanted
##
## The left side is joined as soon as both halves are there, so at most one answer per
## level of the tree waits in `waiting`. The last chunk is never closed while more input
## may come: whether it is the root is known at the end only.

proc chainingValue(outWords: array[16, uint32]): Blake3Cv {.inline.} =
  for i in 0 ..< 8:
    result[i] = outWords[i]

proc loadBlock(A: openArray[byte], o, n: int): Blake3Block {.inline.} =
  ## A/o/n: n bytes of A from o; what is missing to 64 counts as zero.
  when cpuEndian == littleEndian:
    if n > 0:
      copyMem(addr result[0], unsafeAddr A[o], n)
  else:
    for i in 0 ..< n:
      result[i shr 2] = result[i shr 2] or (uint32(A[o + i]) shl (8 * (i and 3)))

proc answerOf(n: Output): Blake3Cv {.inline.} =
  ## n: a node that is not the root -> its 32 bytes.
  result = chainingValue(compress(n.inputCv, n.blockWords, n.counter, n.blockLen, n.flags))

proc outputBytes(n: Output, dst: var openArray[byte]) =
  ## n: the root. dst: filled, 64 bytes a step.
  var
    words: array[16, uint32] = default(array[16, uint32])
    done: int = 0
    at: uint64 = 0
  while done < dst.len:
    words = compress(n.inputCv, n.blockWords, at, n.blockLen, n.flags or flagRoot)
    for i in 0 ..< min(blockLen, dst.len - done):
      dst[done + i] = byte((words[i shr 2] shr (8 * (i and 3))) and 0xff)
    done = done + blockLen
    at = at + 1
  secureClearPod(words)

proc parentOutput(left, right, key: Blake3Cv, baseFlags: uint32): Output =
  ## left/right: the answers of two neighbours -> the node above them.
  result = Output(inputCv: key, blockLen: blockLen.uint32, flags: baseFlags or flagParent)
  for i in 0 ..< 8:
    result.blockWords[i] = left[i]
    result.blockWords[8 + i] = right[i]

proc chunkFlags(s: Blake3Hasher): uint32 {.inline.} =
  ## The flags of the block that comes next in the open chunk.
  result = s.baseFlags or (if s.blocksDone == 0: flagChunkStart else: 0'u32)

proc feedChunk(s: var Blake3Hasher, A: openArray[byte], o, n: int) =
  ## A/o/n: n bytes that fit into the open chunk. A full block waits until another byte
  ## comes, because the last block of a chunk is marked.
  var
    at: int = o
    left: int = n
    take: int = 0
    words: Blake3Block = default(Blake3Block)
  while left > 0:
    if s.held == blockLen:
      words = loadBlock(s.buffer, 0, blockLen)
      s.cv = chainingValue(compress(s.cv, words, s.chunkIndex, blockLen.uint32,
        s.chunkFlags))
      s.blocksDone = s.blocksDone + 1
      s.held = 0
    if s.held == 0 and left > blockLen:
      words = loadBlock(A, at, blockLen)
      s.cv = chainingValue(compress(s.cv, words, s.chunkIndex, blockLen.uint32,
        s.chunkFlags))
      s.blocksDone = s.blocksDone + 1
      at = at + blockLen
      left = left - blockLen
      continue
    take = min(blockLen - s.held, left)
    copyMem(addr s.buffer[s.held], unsafeAddr A[at], take)
    s.held = s.held + take
    at = at + take
    left = left - take
  secureClearPod(words)

proc chunkOutput(s: Blake3Hasher): Output =
  ## The open chunk, closed with what it holds.
  result = Output(inputCv: s.cv, blockWords: loadBlock(s.buffer, 0, s.held),
    blockLen: uint32(s.held), flags: s.chunkFlags or flagChunkEnd,
    counter: s.chunkIndex)

proc keepAnswer(s: var Blake3Hasher, cv: Blake3Cv) =
  ## cv: the answer of chunk `chunkIndex`, joined with every neighbour that waits for it:
  ## as often as the count of finished chunks can be halved.
  var
    t: Blake3Cv = cv
    n: uint64 = s.chunkIndex + 1
  while (n and 1) == 0:
    s.waits = s.waits - 1
    t = answerOf(parentOutput(s.waiting[s.waits], t, s.key, s.baseFlags))
    n = n shr 1
  s.waiting[s.waits] = t
  s.waits = s.waits + 1
  s.chunkIndex = s.chunkIndex + 1

proc openChunk(s: var Blake3Hasher) {.inline.} =
  s.cv = s.key
  s.blocksDone = 0
  s.held = 0

proc initBlake3HasherFor(key: Blake3Cv, baseFlags: uint32): Blake3Hasher =
  result = Blake3Hasher(key: key, baseFlags: baseFlags, cv: key, initialized: true)

proc initBlake3Hasher*(): Blake3Hasher =
  ## A hasher for input that comes in parts: `updateBlake3` as often as needed, then
  ## `finalBlake3`.
  result = initBlake3HasherFor(iv, 0'u32)

proc takeWideRest(s: var Blake3Hasher, bs: openArray[byte], o: int): int =
  ## bs/o: less than eight chunks are left. From two whole ones on it is still
  ## faster to work on eight at once and to drop the answers of the empty lanes:
  ##
  ##   lanes   | chunk 0 | chunk 1 | chunk 2 | zeros | zeros | zeros | zeros | zeros |
  ##   answers     kept      kept      kept     dropped ...
  var
    R: ChunkAnswers = default(ChunkAnswers)
    whole: int = (bs.len - o - 1) div chunkLen
    B {.noinit.}: array[wideInputBytes, byte]
  if whole < 2 or not wideChunksReady():
    return
  copyMem(addr B[0], unsafeAddr bs[o], whole * chunkLen)
  zeroMem(addr B[whole * chunkLen], B.len - whole * chunkLen)
  if wideChunkAnswers(B, s.key, s.chunkIndex, s.baseFlags, flagChunkStart,
      flagChunkEnd, R):
    for i in 0 ..< whole:
      s.keepAnswer(R[i])
    result = whole * chunkLen
  secureClearBytes(B.toOpenArray(0, whole * chunkLen - 1))
  secureClearPod(R)

proc takeWide(s: var Blake3Hasher, bs: openArray[byte], o: int): int =
  ## bs/o: input that starts a new chunk. Hands back how many bytes were taken, eight
  ## chunks at a time; 0 where the CPU cannot. One byte at least stays for later.
  var
    R: ChunkAnswers = default(ChunkAnswers)
  while bs.len - o - result > wideInputBytes and
      wideChunkAnswers(bs.toOpenArray(o + result, bs.len - 1), s.key, s.chunkIndex,
        s.baseFlags, flagChunkStart, flagChunkEnd, R):
    for cv in R:
      s.keepAnswer(cv)
    result = result + wideInputBytes
  result = result + s.takeWideRest(bs, o + result)
  secureClearPod(R)

proc updateBlake3*(s: var Blake3Hasher, bs: openArray[byte]) =
  ## s/bs: the next bytes of the input.
  var
    i: int = 0
    take: int = 0
    filled: int = 0
  if not s.initialized:
    raise newException(ValueError, "BLAKE3 hasher is not initialized")
  while i < bs.len:
    filled = s.blocksDone * blockLen + s.held
    if filled == chunkLen:
      s.keepAnswer(answerOf(s.chunkOutput))
      s.openChunk
      filled = 0
    if filled == 0:
      i = i + s.takeWide(bs, i)
    take = min(chunkLen - filled, bs.len - i)
    s.feedChunk(bs, i, take)
    i = i + take

proc clearBlake3*(s: var Blake3Hasher) {.raises: [], gcsafe.} =
  ## Wipe buffered input, keyed state, and what waits in the tree. Rows that were never
  ## used hold nothing.
  secureClearPod(s.key)
  secureClearPod(s.cv)
  secureClearPod(s.buffer)
  if s.chunkIndex > 0:
    secureClearPod(s.waiting)
  s = default(Blake3Hasher)

proc finishInto(s: var Blake3Hasher, dst: var openArray[byte]) =
  ## The root from the open chunk and everything that waits, written to dst.
  var
    n: Output = s.chunkOutput
    i: int = s.waits
  while i > 0:
    i = i - 1
    n = parentOutput(s.waiting[i], answerOf(n), s.key, s.baseFlags)
  outputBytes(n, dst)
  secureClearPod(n)

proc finalBlake3*(s: var Blake3Hasher, outLen: int = outLenDefault): seq[byte] =
  ## The answer; the hasher is wiped and cannot be used again.
  if not s.initialized:
    raise newException(ValueError, "BLAKE3 hasher is not initialized")
  if outLen <= 0:
    raise newException(ValueError, "output length must be positive")
  result = newSeq[byte](outLen)
  s.finishInto(result)
  clearBlake3(s)

proc blake3HashFile*(p: string, outLen: int = outLenDefault): seq[byte] =
  ## Computes a BLAKE3 hash for a file path using streaming updates.
  var
    s: Blake3Hasher
    f: File
    buf: seq[byte] = @[]
    readLen: int = 0
  defer:
    clearBlake3(s)
    secureClearBytes(buf)
  s = initBlake3Hasher()
  buf.setLen(64 * 1024)
  f = open(p, fmRead)
  defer: f.close()
  while true:
    readLen = f.readBytes(buf, 0, buf.len)
    if readLen <= 0:
      break
    updateBlake3(s, buf.toOpenArray(0, readLen - 1))
  result = finalBlake3(s, outLen)

proc hashShort(input: openArray[byte], key: Blake3Cv, baseFlags: uint32,
    dst: var openArray[byte]) =
  ## input: at most one chunk (1024 bytes), so there is no tree to build and no
  ## hasher to set up and wipe. Key derivation asks for many of these.
  var
    n: Output = Output(inputCv: key, flags: baseFlags or flagChunkStart)
    o: int = 0
  while input.len - o > blockLen:
    n.blockWords = loadBlock(input, o, blockLen)
    n.blockLen = blockLen.uint32
    n.inputCv = answerOf(n)
    n.flags = baseFlags
    o = o + blockLen
  n.blockWords = loadBlock(input, o, input.len - o)
  n.blockLen = uint32(input.len - o)
  n.flags = n.flags or flagChunkEnd
  outputBytes(n, dst)
  secureClearPod(n)

proc hashInternal(input: openArray[byte], key: array[8, uint32], baseFlags: uint32,
    outLen: int): seq[byte] =
  var
    s: Blake3Hasher = default(Blake3Hasher)
  if outLen <= 0:
    raise newException(ValueError, "output length must be positive")
  if input.len <= chunkLen:
    result = newSeq[byte](outLen)
    hashShort(input, key, baseFlags, result)
    return
  s = initBlake3HasherFor(key, baseFlags)
  updateBlake3(s, input)
  result = finalBlake3(s, outLen)

proc keyWords(key: openArray[byte]): array[8, uint32] =
  if key.len != 32:
    raise newException(ValueError, "BLAKE3 keyed mode requires a 32-byte key")
  for i in 0 ..< result.len:
    result[i] = load32(key, i * 4)

proc modeFlags(mode: Blake3Mode): uint32 =
  case mode
  of b3mHash:
    result = 0'u32
  of b3mKeyedHash:
    result = flagKeyedHash
  of b3mDeriveKeyContext:
    result = flagDeriveKeyContext
  of b3mDeriveKeyMaterial:
    result = flagDeriveKeyMaterial

proc blake3Digest*(input: openArray[byte], mode: Blake3Mode = b3mHash,
    key: openArray[byte] = [], outLen: int = outLenDefault): seq[byte] =
  ## input: bytes to hash.
  ## mode: BLAKE3 mode selector.
  ## key: 32-byte key required in keyed-hash and derive-key-material modes.
  ## outLen: output length.
  case mode
  of b3mHash:
    if key.len != 0:
      raise newException(ValueError, "plain blake3 hash does not accept a key")
    result = hashInternal(input, iv, modeFlags(mode), outLen)
  of b3mKeyedHash:
    result = hashInternal(input, keyWords(key), modeFlags(mode), outLen)
  of b3mDeriveKeyContext:
    if key.len != 0:
      raise newException(ValueError, "blake3 derive-key context mode does not accept a key")
    result = hashInternal(input, iv, modeFlags(mode), outLen)
  of b3mDeriveKeyMaterial:
    result = hashInternal(input, keyWords(key), modeFlags(mode), outLen)

proc blake3Hash*(input: openArray[byte], outLen: int = outLenDefault): seq[byte] =
  ## Computes an unkeyed BLAKE3 hash with configurable output length (default 32 bytes).
  result = blake3Digest(input, b3mHash, [], outLen)

proc blake3KeyedHash*(key, input: openArray[byte],
    outLen: int = outLenDefault): seq[byte] =
  ## Computes a keyed BLAKE3 hash for MAC/KDF-style use.
  result = blake3Digest(input, b3mKeyedHash, key, outLen)

proc blake3DeriveKey*(context, material: openArray[byte],
    outLen: int = outLenDefault): seq[byte] =
  ## Derives key material using the standard two-phase BLAKE3 derive-key mode.
  var
    contextKey: seq[byte] =
      blake3Digest(context, b3mDeriveKeyContext, [], outLenDefault)
  defer:
    secureClearBytes(contextKey)
  result = blake3Digest(material, b3mDeriveKeyMaterial, contextKey, outLen)

type
  Blake3Context* = object
    ## A context text, already worked in. It is public, not a secret.
    key: array[8, uint32]

proc blake3Context*(context: string): Blake3Context =
  ## context: one fixed text per purpose, for example "MyApp 2026 session keys".
  var
    t: seq[byte] = blake3Digest(context.toOpenArrayByte(0, context.len - 1),
      b3mDeriveKeyContext)
  result.key = keyWords(t)

proc blake3DeriveKey*(context: Blake3Context, material: openArray[byte],
    outLen: int = outLenDefault): seq[byte] =
  ## The same bytes as with the text, one hash cheaper.
  result = hashInternal(material, context.key, flagDeriveKeyMaterial, outLen)

proc blake3DeriveKey*(context: string, material: openArray[byte],
    outLen: int = outLenDefault): seq[byte] =
  ## Convenience overload for BLAKE3's recommended textual context string.
  result = blake3DeriveKey(blake3Context(context), material, outLen)

when isMainModule:
  var emptyHash = blake3Hash(@[])
  var emptyExpected: array[32, byte] = [
    byte 0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6,
    0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc, 0xc9, 0x49,
    0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7,
    0xcc, 0x9a, 0x93, 0xca, 0xe4, 0x1f, 0x32, 0x62
  ]
  doAssert emptyHash == emptyExpected

  var abcHash = blake3Hash(@['a'.byte, 'b'.byte, 'c'.byte])
  var abcExpected: array[32, byte] = [
    byte 0x64, 0x37, 0xb3, 0xac, 0x38, 0x46, 0x51, 0x33,
    0xff, 0xb6, 0x3b, 0x75, 0x27, 0x3a, 0x8d, 0xb5,
    0x48, 0xc5, 0x58, 0x46, 0x5d, 0x79, 0xdb, 0x03,
    0xfd, 0x35, 0x9c, 0x6c, 0xd5, 0xbd, 0x9d, 0x85
  ]
  doAssert abcHash == abcExpected
