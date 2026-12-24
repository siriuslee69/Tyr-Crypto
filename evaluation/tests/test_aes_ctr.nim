## otter:vectors - the fixed keys and hex below are published test vectors.

import std/unittest
import ../../src/tyr/ciphers/aes_ctr
import ../../src/tyr/ciphers/aes/aes_core
import ./helpers
when defined(hasNimcrypto):
  import nimcrypto/rijndael
  import nimcrypto/bcmode

proc incrementCounterBe(c: var AesBlock) =
  var
    i: int = c.len - 1
    carry: uint16 = 1
    v: uint16 = 0
  while i >= 0 and carry != 0:
    v = uint16(c[i]) + carry
    c[i] = uint8(v and 0xff)
    carry = (v shr 8) and 0x1
    i = i - 1

proc patternedBytes(l, s: int): seq[byte] =
  ## l: Number of bytes to generate.
  ## s: Per-byte multiplier used to vary the input.
  var
    i: int = 0
  result = newSeq[byte](l)
  while i < l:
    result[i] = byte((i * s + 17) mod 256)
    i = i + 1

proc nearExhaustedNonce(c: int): seq[byte] =
  ## c: Number of AES counter blocks still available.
  var
    i: int = 0
  result = newSeq[byte](aesCtrNonceLen)
  while i < result.len:
    result[i] = 0xff'u8
    i = i + 1
  result[^1] = byte(256 - c)

proc checkBackendBoundaries(b: AesCtrBackend, L: openArray[int]) =
  ## b: Forced AES-CTR backend under test.
  ## L: Input lengths around that backend's SIMD width.
  var
    key = toBytes("0123456789abcdef0123456789abcdef")
    nonce = toBytes("abcdefghijklmnop")
    msg: seq[byte] = @[]
    scalarBytes: seq[byte] = @[]
    backendBytes: seq[byte] = @[]
    i: int = 0
  while i < L.len:
    msg = patternedBytes(L[i], i + 3)
    scalarBytes = aesCtrXor(key, nonce, msg, acbScalar)
    backendBytes = aesCtrXor(key, nonce, msg, b)
    check backendBytes == scalarBytes
    i = i + 1

proc checkCounterBoundary(b: AesCtrBackend, a, r, c: int) =
  ## b: Forced AES-CTR backend under test.
  ## a: Accepted byte length at the final available counter.
  ## r: Rejected byte length that would wrap the counter.
  ## c: Number of AES counter blocks still available.
  var
    key = toBytes("0123456789abcdef0123456789abcdef")
    nonce = nearExhaustedNonce(c)
    accepted = patternedBytes(a, 7)
    scalarBytes: seq[byte] = @[]
    backendBytes: seq[byte] = @[]
  scalarBytes = aesCtrXor(key, nonce, accepted, acbScalar)
  backendBytes = aesCtrXor(key, nonce, accepted, b)
  check backendBytes == scalarBytes
  expect ValueError:
    discard aesCtrXor(key, nonce, newSeq[byte](r), b)

suite "aes ctr":
  test "uninitialized and cleared contexts fail closed":
    var
      ctx128: Aes128Ctx
      ctx256: Aes256Ctx
      state: AesCtrState
      inputBlock: AesBlock
      bytes = newSeq[byte](1)
      key256 = toBytes("0123456789abcdef0123456789abcdef")
    expect ValueError:
      discard encryptBlock(ctx128, inputBlock)
    expect ValueError:
      discard encryptBlock(ctx256, inputBlock)
    expect ValueError:
      aesCtrXorInPlace(state, bytes, acbScalar)
    when defined(aesni):
      var niCtx: Aes128NiCtx
      expect ValueError:
        discard encryptBlock(niCtx, inputBlock)
    ctx256.init(key256)
    expect ValueError:
      ctx256.init(@[byte 1])
    expect ValueError:
      discard encryptBlock(ctx256, inputBlock)
    state = initAesCtrState(key256,
      toBytes("abcdefghijklmnop"))
    clear(state)
    expect ValueError:
      aesCtrXorInPlace(state, bytes, acbScalar)

  test "roundtrip":
    let key = toBytes("0123456789abcdef0123456789abcdef")
    let nonce = toBytes("abcdefghijklmnop")
    let msg = toBytes("aes ctr stream roundtrip")
    let c0 = aesCtrXor(key, nonce, msg, acbScalar)
    let p0 = aesCtrXor(key, nonce, c0, acbScalar)
    check p0 == msg

  test "zero stream vector locks nonce and counter byte order":
    let
      key = toBytes("0123456789abcdef0123456789abcdef")
      nonce = toBytes("abcdefghijklmnop")
      expected = hexToBytes("2caa03ffbc3f459f8427455a83340b7f0e70898b3be783a6d8738257bb6b32cf")
    check aesCtrXor(key, nonce, newSeq[byte](32), acbScalar) == expected

  test "counter increments as big-endian 128-bit integer":
    let
      key = toBytes("0123456789abcdef0123456789abcdef")
      nonce = toBytes("abcdefghijklmnop")
      actual = aesCtrXor(key, nonce, newSeq[byte](32), acbScalar)
    var
      ctx: Aes256Ctx
      counter0: AesBlock
      counter1: AesBlock
      block0: AesBlock
      block1: AesBlock
      expected = newSeq[byte](32)
      i: int = 0
    ctx.init(key)
    i = 0
    while i < counter0.len:
      counter0[i] = nonce[i]
      i = i + 1
    counter1 = counter0
    incrementCounterBe(counter1)
    block0 = encryptBlock(ctx, counter0)
    block1 = encryptBlock(ctx, counter1)
    i = 0
    while i < 16:
      expected[i] = block0[i]
      expected[16 + i] = block1[i]
      i = i + 1
    check actual == expected

  test "streaming state preserves partial keystream blocks":
    let
      key = toBytes("0123456789abcdef0123456789abcdef")
      nonce = toBytes("abcdefghijklmnop")
      msg = toBytes("partial calls must form one continuous AES CTR stream")
      expected = aesCtrXor(key, nonce, msg, acbScalar)
    var
      state = initAesCtrState(key, nonce)
      a = msg[0 ..< 1]
      b = msg[1 ..< 8]
      c = msg[8 ..< 29]
      d = msg[29 ..< msg.len]
    defer:
      clear(state)
    aesCtrXorInPlace(state, a, acbScalar)
    aesCtrXorInPlace(state, b, acbScalar)
    aesCtrXorInPlace(state, c, acbScalar)
    aesCtrXorInPlace(state, d, acbScalar)
    check a & b & c & d == expected

  test "counter wrap is rejected before output reuse":
    let key = toBytes("0123456789abcdef0123456789abcdef")
    var
      nonce = newSeq[byte](16)
      state: AesCtrState
      first = newSeq[byte](1)
      rest = newSeq[byte](15)
      extra = newSeq[byte](1)
    for i in 0 ..< nonce.len:
      nonce[i] = 0xff'u8
    expect ValueError:
      discard aesCtrXor(key, nonce, newSeq[byte](17), acbScalar)
    state = initAesCtrState(key, nonce)
    defer:
      clear(state)
    aesCtrXorInPlace(state, first, acbScalar)
    aesCtrXorInPlace(state, rest, acbScalar)
    expect ValueError:
      aesCtrXorInPlace(state, extra, acbScalar)

  when defined(hasNimcrypto):
    test "matches nimcrypto ctr":
      let key = toBytes("0123456789abcdef0123456789abcdef")
      let nonce = toBytes("abcdefghijklmnop")
      var msg = newSeq[uint8](64)
      for i in 0 ..< msg.len:
        msg[i] = uint8(i * 3)
      let c0 = aesCtrXor(key, nonce, msg, acbScalar)
      var ctx: CTR[aes256]
      ctx.init(key, nonce)
      var outBytes = newSeq[uint8](msg.len)
      ctx.encrypt(msg, outBytes)
      check outBytes == c0

  test "AES-256 agrees with FIPS-197 and SP 800-38A":
    var
      ctx: Aes256Ctx
      plain: AesBlock
      want: AesBlock
      i: int = 0
    ctx.init(hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
    while i < 16:
      plain[i] = hexToBytes("00112233445566778899aabbccddeeff")[i]
      want[i] = hexToBytes("8ea2b7ca516745bfeafc49904b496089")[i]
      i = i + 1
    check encryptBlock(ctx, plain) == want
    for b in AesCtrBackend:
      check aesCtrXor(
        hexToBytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
        hexToBytes("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
        hexToBytes("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51" &
          "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"), b) ==
        hexToBytes("601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5" &
          "2b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6")

  test "the CPU's instructions and the portable way give the same bytes":
    var L: seq[int] = @[]
    for l in 0 .. 300:
      L.add(l)
    checkBackendBoundaries(acbAuto, L)
    for c in [1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17]:
      checkCounterBoundary(acbAuto, c * 16, c * 16 + 1, c)
      checkCounterBoundary(acbScalar, c * 16, c * 16 + 1, c)

  test "the counter carries from its low half into its high half":
    var
      key = toBytes("0123456789abcdef0123456789abcdef")
      nonce = hexToBytes("00000000000000fffffffffffffffffb")
      whole = aesCtrXor(key, nonce, newSeq[byte](160), acbScalar)
      ctx: Aes256Ctx
      c: AesBlock
      i: int = 0
    check aesCtrXor(key, nonce, newSeq[byte](160), acbAuto) == whole
    ctx.init(key)
    while i < 16:
      c[i] = nonce[i]
      i = i + 1
    for j in 0 ..< 10:
      check @(encryptBlock(ctx, c)) == whole[j * 16 ..< j * 16 + 16]
      incrementCounterBe(c)
