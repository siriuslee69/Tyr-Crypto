## --------------------------------------------------------------------
## NuGimli Sponge Tests <- streaming, domain separation, and roundtrips
## --------------------------------------------------------------------

import std/unittest
import runePragmas
import ../../src/tyr/ciphers/nugimli

proc makeBytes(n, base: int): seq[uint8] {.role: helper.} =
  result = newSeq[uint8](n)
  for i in 0 ..< n:
    result[i] = uint8((base + i * 17) and 0xff)

template testWidth(T: typedesc, label: string, expectedRate, expectedCap: int) =
  test label & " rate, capacity, and streaming match one-shot":
    const N = len(default(T))
    check nugimliSpongeRateBytes(N) == expectedRate
    check nugimliSpongeCapacityBytes(N) == expectedCap
    var
      msg = makeBytes(expectedRate * 3 + 19, 11)
      oneShot = nugimliXof(T, @[], @[], msg, expectedRate * 2 + 13)
      s: NuGimliSpongeState[N] = default(NuGimliSpongeState[N])
      streamed = newSeq[uint8](oneShot.len)
    nugimliSpongeInit(s)
    nugimliSpongeUpdate(s, msg[0 .. 6])
    nugimliSpongeUpdate(s, msg[7 .. expectedRate + 3])
    nugimliSpongeUpdate(s, msg[expectedRate + 4 .. ^1])
    nugimliSpongeFinal(s)
    nugimliSpongeSqueezeInto(s, streamed.toOpenArray(0, 11))
    nugimliSpongeSqueezeInto(s, streamed.toOpenArray(12, streamed.high))
    nugimliSpongeClear(s)
    check streamed == oneShot
    check nugimliXof(T, @[], @[], msg, 32) == oneShot[0 .. 31]

  test label & " stream cipher roundtrips with 32 B and 64 B keys":
    var
      msg = makeBytes(300, 5)
      n24 = makeBytes(24, 3)
      n32 = makeBytes(32, 9)
    for kLen in [32, 64]:
      var k = makeBytes(kLen, 41)
      for nonce in [n24, n32]:
        var
          ct = nugimliStreamXor(T, k, nonce, msg)
          pt = nugimliStreamXor(T, k, nonce, ct)
        check ct != msg
        check pt == msg
        var k2 = k
        k2[0] = k2[0] xor 1'u8
        check nugimliStreamXor(T, k2, nonce, msg) != ct
        var n2 = nonce
        n2[^1] = n2[^1] xor 1'u8
        check nugimliStreamXor(T, k, n2, msg) != ct

  test label & " tag rejects bad key/nonce/length and separates domains":
    var
      k32 = makeBytes(32, 7)
      k64 = makeBytes(64, 7)
      n24 = makeBytes(24, 13)
      msg = makeBytes(97, 23)
      t32 = nugimliTag(T, k32, n24, msg, 32)
      t64 = nugimliTag(T, k64, n24, msg, 64)
      x32 = nugimliXof(T, k32, n24, msg, 32)
    check t32.len == 32
    check t64.len == 64
    check t32 != x32
    check t32 != t64[0 .. 31]
    expect ValueError:
      discard nugimliTag(T, makeBytes(16, 1), n24, msg, 32)
    expect ValueError:
      discard nugimliTag(T, k32, makeBytes(16, 1), msg, 32)
    expect ValueError:
      discard nugimliTag(T, k32, n24, msg, 15)
    expect ValueError:
      discard nugimliTag(T, k32, n24, msg, 65)

suite "nugimli sponge (experimental)":
  testWidth(NuGimli512, "NuGimli-512", 16, 48)
  testWidth(NuGimli1024, "NuGimli-1024", 64, 64)
  testWidth(NuGimli2048, "NuGimli-2048", 128, 128)

  test "different widths produce distinct outputs on identical inputs":
    var
      msg = makeBytes(64, 1)
      h512 = nugimliXof(NuGimli512, @[], @[], msg, 64)
      h1024 = nugimliXof(NuGimli1024, @[], @[], msg, 64)
      h2048 = nugimliXof(NuGimli2048, @[], @[], msg, 64)
    check h512 != h1024
    check h1024 != h2048
    check h512 != h2048
