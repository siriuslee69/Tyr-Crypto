## ------------------------------------------------------------------------
## NuGimli Sponge <- EXPERIMENTAL forward-only XOF, stream cipher, and MAC
## ------------------------------------------------------------------------
##
## Uses ONLY the forward Cascade permutation (`cascadePermute`), avoiding
## both the 7-10x slower inverse box and the Even-Mansour related-key
## identity. Mirrors `gimli_sponge.nim` with wider states and capacities:
##
##   width       rate (r)           capacity (c)         generic collision
##   ----------  -----------------  -------------------  -----------------
##   NuGimli512   16 B (128 bits)    48 B (384 bits)     192 bits
##   NuGimli1024  64 B (512 bits)    64 B (512 bits)     256 bits
##   NuGimli2048 128 B (1024 bits)  128 B (1024 bits)    512 bits
##
## ⚠ EXPERIMENTAL: NuGimli Cascade has no published independent cryptanalysis.
##   Do not protect production data with it until externally reviewed.

import runePragmas
import ../../helpers/secure_memory
import ./types
import ./core

const
  nugimliSpongeMaxRateBytes* = 128
  nugimliTagMinBytes* = 16
  nugimliTagMaxBytes* = 64
  nugimliXofDomain: array[16, uint8] = [
    uint8('T'), uint8('Y'), uint8('R'), uint8('-'),
    uint8('N'), uint8('U'), uint8('G'), uint8('I'),
    uint8('M'), uint8('L'), uint8('I'), uint8('-'),
    uint8('X'), uint8('O'), uint8('F'), uint8('1')
  ]
  nugimliTagDomain: array[16, uint8] = [
    uint8('T'), uint8('Y'), uint8('R'), uint8('-'),
    uint8('N'), uint8('U'), uint8('G'), uint8('I'),
    uint8('M'), uint8('L'), uint8('I'), uint8('-'),
    uint8('T'), uint8('A'), uint8('G'), uint8('1')
  ]
  nugimliStreamDomain: array[16, uint8] = [
    uint8('T'), uint8('Y'), uint8('R'), uint8('-'),
    uint8('N'), uint8('U'), uint8('G'), uint8('I'),
    uint8('M'), uint8('L'), uint8('I'), uint8('-'),
    uint8('S'), uint8('T'), uint8('R'), uint8('1')
  ]

type
  NuGimliSpongeState*[N: static[int]] = object
    st: array[N, uint32]
    buf: array[nugimliSpongeMaxRateBytes, uint8]
    buffered: int
    outOffset: int ## otter:latest
    squeezing: bool

  NuGimliSponge512* = NuGimliSpongeState[16]
  NuGimliSponge1024* = NuGimliSpongeState[32]
  NuGimliSponge2048* = NuGimliSpongeState[64]

func nugimliSpongeRateBytes*(N: int): int {.role: {parser}.} =
  ## N: state width in 32-bit words -> sponge rate in bytes (16 / 64 / 128).
  case N
  of 16: 16
  of 32: 64
  of 64: 128
  else: 0

func nugimliSpongeCapacityBytes*(N: int): int {.role: {parser}.} =
  ## N: state width in 32-bit words -> sponge capacity in bytes (48 / 64 / 128).
  var r: int = nugimliSpongeRateBytes(N)
  if r > 0:
    result = N * 4 - r

proc loadU32Le(B: openArray[uint8], o: int): uint32 {.inline, role: {helper}.} =
  result = uint32(B[o]) or (uint32(B[o + 1]) shl 8) or
    (uint32(B[o + 2]) shl 16) or (uint32(B[o + 3]) shl 24)

proc absorbRateBlock[N: static[int]](st: var array[N, uint32],
    B: openArray[uint8]) {.inline, role: {math}.} =
  const rateWords = nugimliSpongeRateBytes(N) div 4
  var i: int = 0
  while i < rateWords:
    st[i] = st[i] xor loadU32Le(B, i * 4)
    i = i + 1

proc fillRateBuf[N: static[int]](st: array[N, uint32],
    B: var array[nugimliSpongeMaxRateBytes, uint8]) {.inline, role: {helper}.} =
  const rateWords = nugimliSpongeRateBytes(N) div 4
  var i: int = 0
  while i < rateWords:
    B[i * 4] = uint8(st[i] and 0xff'u32)
    B[i * 4 + 1] = uint8((st[i] shr 8) and 0xff'u32)
    B[i * 4 + 2] = uint8((st[i] shr 16) and 0xff'u32)
    B[i * 4 + 3] = uint8((st[i] shr 24) and 0xff'u32)
    i = i + 1

proc nugimliSpongeClear*[N: static[int]](s: var NuGimliSpongeState[N])
    {.inline, raises: [], role: {helper}.} =
  ## Overwrite a NuGimli sponge state with volatile zero stores.
  secureClearPod(s)

proc nugimliSpongeInit*[N: static[int]](s: var NuGimliSpongeState[N])
    {.role: {helper}.} =
  ## Reset a NuGimli sponge before absorbing a fresh message.
  requireCascadeWidth(N)
  nugimliSpongeClear(s)

proc nugimliSpongeUpdate*[N: static[int]](s: var NuGimliSpongeState[N],
    ms: openArray[uint8]) {.role: {orchestrator}.} =
  ## Absorb arbitrary bytes into the NuGimli sponge.
  const rateBytes = nugimliSpongeRateBytes(N)
  var i: int = 0
  requireCascadeWidth(N)
  if s.squeezing:
    raise newException(ValueError, "NuGimli sponge is already squeezing")
  while i < ms.len:
    s.buf[s.buffered] = ms[i]
    s.buffered = s.buffered + 1
    if s.buffered == rateBytes:
      absorbRateBlock(s.st, s.buf)
      cascadePermute(s.st)
      s.buffered = 0
    i = i + 1

proc nugimliSpongeFinal*[N: static[int]](s: var NuGimliSpongeState[N])
    {.role: {orchestrator}.} =
  ## Apply multi-rate 0x1f/0x80 padding and switch to squeeze mode.
  const rateBytes = nugimliSpongeRateBytes(N)
  var i: int = s.buffered
  requireCascadeWidth(N)
  if s.squeezing:
    return
  while i < rateBytes:
    s.buf[i] = 0'u8
    i = i + 1
  s.buf[s.buffered] = s.buf[s.buffered] xor 0x1f'u8
  s.buf[rateBytes - 1] = s.buf[rateBytes - 1] xor 0x80'u8
  absorbRateBlock(s.st, s.buf)
  cascadePermute(s.st)
  s.squeezing = true
  s.outOffset = 0
  fillRateBuf(s.st, s.buf)

proc nugimliSpongeSqueezeInto*[N: static[int]](s: var NuGimliSpongeState[N],
    ds: var openArray[uint8]) {.role: {orchestrator}.} =
  ## Squeeze `ds.len` bytes out of a finalized (or auto-finalized) sponge.
  const rateBytes = nugimliSpongeRateBytes(N)
  var i: int = 0
  requireCascadeWidth(N)
  if not s.squeezing:
    nugimliSpongeFinal(s)
  while i < ds.len:
    if s.outOffset == rateBytes:
      cascadePermute(s.st)
      fillRateBuf(s.st, s.buf)
      s.outOffset = 0
    ds[i] = s.buf[s.outOffset]
    s.outOffset = s.outOffset + 1
    i = i + 1

proc absorbU64Le[N: static[int]](s: var NuGimliSpongeState[N], n: uint64)
    {.inline, role: {helper}.} =
  var
    L: array[8, uint8] = default(array[8, uint8])
    i: int = 0
  while i < 8:
    L[i] = uint8((n shr (i * 8)) and 0xff'u64)
    i = i + 1
  nugimliSpongeUpdate(s, L)

proc absorbFramed[N: static[int]](s: var NuGimliSpongeState[N],
    domain, ks, ns, ms: openArray[uint8]) {.role: {helper}.} =
  ## Unkeyed calls absorb `ms` directly; keyed calls length-frame domain,
  ## state width, key, nonce, and message so tuples cannot alias.
  var widthTag: array[2, uint8] = [uint8((N * 32) and 0xff),
    uint8(((N * 32) shr 8) and 0xff)]
  if ks.len == 0 and ns.len == 0:
    nugimliSpongeUpdate(s, ms)
    return
  nugimliSpongeUpdate(s, domain)
  nugimliSpongeUpdate(s, widthTag)
  absorbU64Le(s, uint64(ks.len))
  nugimliSpongeUpdate(s, ks)
  absorbU64Le(s, uint64(ns.len))
  nugimliSpongeUpdate(s, ns)
  absorbU64Le(s, uint64(ms.len))
  nugimliSpongeUpdate(s, ms)

proc requireKeyAndNonce(ks, ns: openArray[uint8], what: string)
    {.role: {parser}.} =
  if ks.len != 32 and ks.len != 64:
    raise newException(ValueError, what & " requires a 32-byte or 64-byte key")
  if ns.len != 24 and ns.len != 32:
    raise newException(ValueError, what & " requires a 24-byte or 32-byte nonce")

proc nugimliXof*[N: static[int]](target: typedesc[array[N, uint32]],
    ks, ns, ms: openArray[uint8], outLen: int): seq[uint8] {.role: {orchestrator}.} =
  ## target: NuGimli512, NuGimli1024, or NuGimli2048.
  ## Computes an unkeyed (when ks & ns empty) or keyed sponge XOF of `outLen` bytes.
  var s: NuGimliSpongeState[N] = default(NuGimliSpongeState[N])
  requireCascadeWidth(N)
  defer:
    nugimliSpongeClear(s)
  if outLen < 0:
    raise newException(ValueError, "NuGimli XOF output length must not be negative")
  nugimliSpongeInit(s)
  absorbFramed(s, nugimliXofDomain, ks, ns, ms)
  nugimliSpongeFinal(s)
  result = newSeq[uint8](outLen)
  nugimliSpongeSqueezeInto(s, result)

proc nugimliTag*[N: static[int]](target: typedesc[array[N, uint32]],
    ks, ns, ms: openArray[uint8], outLen: int = 32): seq[uint8] {.role: {orchestrator}.} =
  ## Keyed authentication tag (16..64 bytes) using forward NuGimli sponge.
  var s: NuGimliSpongeState[N] = default(NuGimliSpongeState[N])
  requireCascadeWidth(N)
  defer:
    nugimliSpongeClear(s)
  requireKeyAndNonce(ks, ns, "NuGimli tag")
  if outLen < nugimliTagMinBytes or outLen > nugimliTagMaxBytes:
    raise newException(ValueError, "NuGimli tag length must be in 16..64 bytes")
  nugimliSpongeInit(s)
  absorbFramed(s, nugimliTagDomain, ks, ns, ms)
  nugimliSpongeFinal(s)
  result = newSeq[uint8](outLen)
  nugimliSpongeSqueezeInto(s, result)

proc nugimliStreamXor*[N: static[int]](target: typedesc[array[N, uint32]],
    ks, ns, input: openArray[uint8]): seq[uint8] {.role: {encryptor}.} =
  ## Forward-only sponge stream cipher (self-inverse XOR; never uses cascadeInvert).
  const rateBytes = nugimliSpongeRateBytes(N)
  var
    s: NuGimliSpongeState[N] = default(NuGimliSpongeState[N])
    chunk: array[nugimliSpongeMaxRateBytes, uint8] = default(array[nugimliSpongeMaxRateBytes, uint8])
    offset: int = 0
    take: int = 0
    i: int = 0
  requireCascadeWidth(N)
  defer:
    nugimliSpongeClear(s)
    secureClearBytes(chunk)
  requireKeyAndNonce(ks, ns, "NuGimli stream")
  nugimliSpongeInit(s)
  absorbFramed(s, nugimliStreamDomain, ks, ns, @[])
  nugimliSpongeFinal(s)
  result = newSeq[uint8](input.len)
  while offset < input.len:
    take = min(rateBytes, input.len - offset)
    nugimliSpongeSqueezeInto(s, chunk.toOpenArray(0, take - 1))
    i = 0
    while i < take:
      result[offset + i] = input[offset + i] xor chunk[i]
      i = i + 1
    offset = offset + take
