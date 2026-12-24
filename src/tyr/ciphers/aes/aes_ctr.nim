## ------------------------------------------------------------------
## AES-256 in counter mode <- a stream of bytes from a key and a counter
## ------------------------------------------------------------------
##
##   counter      ─▶ AES ─▶ 16 stream bytes ─▶ xor with bytes  0..15
##   counter + 1  ─▶ AES ─▶ 16 stream bytes ─▶ xor with bytes 16..31
##
## The counter is one 128-bit number, highest byte first. It may never come round
## to a value it already had: that is refused before a byte is written.

import ./aes_core as aesCore
import ../../helpers/secure_memory

const
  aesCtrBlockLen* = 16
  aesCtrNonceLen* = 16

type
  ByteSeq = seq[uint8]

  AesCtrBackend* = enum
    ## acbAuto: the CPU's AES instructions when it has them.
    ## acbScalar: the portable way, on any CPU (the bytes are the same).
    acbAuto,
    acbScalar

  AesCtrState* = object
    ctx: Aes256Ctx
    counter: AesBlock
    keystream: AesBlock
    keystreamOffset: int
    exhausted: bool
    initialized: bool

proc initAesCtrState*(k, n: openArray[uint8]): AesCtrState {.gcsafe.}
proc clear*(s: var AesCtrState) {.inline, raises: [], gcsafe.}
proc aesCtrXorInPlace*(s: var AesCtrState, ps: var openArray[uint8],
    b: AesCtrBackend = acbAuto) {.gcsafe.}

proc initCounter(ns: openArray[uint8]): AesBlock =
  var
    c: AesBlock
    i: int = 0
  i = 0
  while i < aesCtrBlockLen:
    c[i] = ns[i]
    i = i + 1
  result = c

proc load64Be(A: openArray[uint8], o: int): uint64 {.inline.} =
  var
    i: int = 0
  while i < 8:
    result = (result shl 8) or uint64(A[o + i])
    i = i + 1

proc requireAesCtrBlocks(c: openArray[uint8], blocks: uint64) =
  ## Reject a block count before its 128-bit counter can wrap.
  var
    addend: uint64 = 0
    highWord: uint64 = 0
    lowWord: uint64 = 0
    carry: uint64 = 0
  if blocks == 0:
    return
  addend = blocks - 1'u64
  highWord = load64Be(c, 0)
  lowWord = load64Be(c, 8)
  carry = uint64(addend > uint64.high - lowWord)
  if carry != 0 and highWord == uint64.high:
    raise newException(ValueError, "aes ctr block counter would wrap")

proc requireAesCtrBlockRange(c: openArray[uint8], byteLen: int) =
  var
    blocks: uint64 = 0
  if byteLen < 0:
    raise newException(ValueError, "aes ctr length must be non-negative")
  if byteLen == 0:
    return
  blocks = (uint64(byteLen - 1) div uint64(aesCtrBlockLen)) + 1'u64
  requireAesCtrBlocks(c, blocks)

proc remainingBlockCount(s: AesCtrState, byteLen: int): int =
  var
    buffered: int = 0
    remaining: int = 0
  if byteLen <= 0:
    return 0
  if s.keystreamOffset < aesCtrBlockLen:
    buffered = aesCtrBlockLen - s.keystreamOffset
  remaining = byteLen - min(byteLen, buffered)
  if remaining <= 0:
    return 0
  result = ((remaining - 1) div aesCtrBlockLen) + 1

proc requireAesCtrStateRange(s: AesCtrState, byteLen: int) =
  var
    blocks: int = 0
  if not s.initialized:
    raise newException(ValueError, "aes ctr state is not initialized")
  if byteLen < 0:
    raise newException(ValueError, "aes ctr length must be non-negative")
  blocks = remainingBlockCount(s, byteLen)
  if blocks == 0:
    return
  if s.exhausted:
    raise newException(ValueError, "aes ctr block counter exhausted")
  requireAesCtrBlocks(s.counter, uint64(blocks))

proc xorBlockScalarInPlace(bs: var openArray[uint8], ks: openArray[uint8],
    o, l: int) =
  var
    i: int = 0
  i = 0
  while i < l:
    bs[o + i] = bs[o + i] xor ks[i]
    i = i + 1

proc aesCtrXor*(k, n, ps: openArray[uint8], b: AesCtrBackend = acbAuto): ByteSeq =
  var
    s: AesCtrState
    rs: ByteSeq = @[]
  defer:
    secureClearPod(s)
  if k.len != 32:
    raise newException(ValueError, "aes ctr requires 32-byte key")
  if n.len != aesCtrNonceLen:
    raise newException(ValueError, "aes ctr requires 16-byte nonce")
  requireAesCtrBlockRange(n, ps.len)
  s = initAesCtrState(k, n)
  rs = @ps
  aesCtrXorInPlace(s, rs, b)
  result = rs

proc initAesCtrState*(k, n: openArray[uint8]): AesCtrState {.gcsafe.} =
  ## k: AES-256 key bytes.
  ## n: 16-byte nonce/counter.
  if k.len != 32:
    raise newException(ValueError, "aes ctr requires 32-byte key")
  if n.len != aesCtrNonceLen:
    raise newException(ValueError, "aes ctr requires 16-byte nonce")
  var s: AesCtrState
  s.ctx.init(k)
  s.counter = initCounter(n)
  s.keystreamOffset = aesCtrBlockLen
  s.exhausted = false
  s.initialized = true
  result = s

proc clear*(s: var AesCtrState) {.inline, raises: [], gcsafe.} =
  ## End a streaming operation by wiping its expanded key and counter.
  secureClearPod(s)

proc advance(c: var AesBlock, blocks: int): bool =
  ## The counter moved on by `blocks`; true when it came round to 0.
  var
    high: uint64 = load64Be(c, 0)
    low: uint64 = load64Be(c, 8)
    next: uint64 = low + uint64(blocks)
    i: int = 0
  if next < low:
    high = high + 1
    result = high == 0
  while i < 8:
    c[i] = uint8((high shr (56 - i * 8)) and 0xff)
    c[8 + i] = uint8((next shr (56 - i * 8)) and 0xff)
    i = i + 1

proc aesCtrXorInPlace*(s: var AesCtrState, ps: var openArray[uint8],
    b: AesCtrBackend) {.gcsafe.} =
  ## s: the stream; the next call goes on where this one stops.
  ## ps: bytes changed in place.
  ## b: which way (see AesCtrBackend).
  var
    offset: int = 0
    blocks: int = 0
    take: int = 0
  requireAesCtrStateRange(s, ps.len)
  while offset < ps.len and s.keystreamOffset < aesCtrBlockLen:
    ps[offset] = ps[offset] xor s.keystream[s.keystreamOffset]
    s.keystreamOffset = s.keystreamOffset + 1
    offset = offset + 1
  blocks = (ps.len - offset) div aesCtrBlockLen
  if blocks > 0:
    s.ctx.ctrXorBlocks(load64Be(s.counter, 0), load64Be(s.counter, 8), ps, offset,
      blocks, b == acbAuto)
    s.exhausted = advance(s.counter, blocks) or s.exhausted
    offset = offset + blocks * aesCtrBlockLen
  take = ps.len - offset
  if take > 0:
    s.keystream = aesCore.encryptBlock(s.ctx, s.counter)
    s.exhausted = advance(s.counter, 1) or s.exhausted
    xorBlockScalarInPlace(ps, s.keystream, offset, take)
    s.keystreamOffset = take
