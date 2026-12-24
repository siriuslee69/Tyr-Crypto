## BLAKE3, eight chunks at once: the wide way gives the bytes the plain way gives, at
## every length where a block, a chunk or a group of eight chunks starts or ends.

import std/[random, unittest]
import ../../src/tyr/hashes/blake3

proc filled(n: int): seq[byte] =
  result = newSeq[byte](n)
  for i in 0 ..< n:
    result[i] = byte((i * 31 + i shr 8) and 255)

proc bySteps(A: seq[byte], step, outLen: int): seq[byte] =
  ## Fed `step` bytes at a time. Below 8 KB a step never takes the wide way.
  var
    h: Blake3Hasher = initBlake3Hasher()
    i: int = 0
  while i < A.len:
    h.updateBlake3(A.toOpenArray(i, min(i + step, A.len) - 1))
    i = i + step
  result = h.finalBlake3(outLen)

suite "blake3 at every length":
  test "one piece and small steps agree around every border":
    var A = filled(70_000)
    for border in [0, 64, 128, 1024, 2048, 3072, 8192, 9216, 16384, 17408, 32768, 65536]:
      for d in [-1, 0, 1, 63, 65]:
        if border + d >= 0:
          var part = A[0 ..< border + d]
          check blake3Hash(part) == bySteps(part, 1000, 32)

  test "random cuts, with more output than one block":
    var
      r = initRand(7)
      A = filled(200_000)
      h: Blake3Hasher = initBlake3Hasher()
      i, n: int = 0
    for turn in 0 ..< 60:
      h = initBlake3Hasher()
      i = 0
      while i < A.len:
        n = min(r.rand(1 .. 40_000), A.len - i)
        h.updateBlake3(A.toOpenArray(i, i + n - 1))
        i = i + n
      check h.finalBlake3(131) == blake3Hash(A, 131)

  test "a context worked in once gives the same key":
    var C = blake3Context("Tyr test 2026 one purpose")
    check blake3DeriveKey(C, filled(5000), 77) ==
      blake3DeriveKey("Tyr test 2026 one purpose", filled(5000), 77)

  test "a used hasher is refused":
    var h = initBlake3Hasher()
    h.updateBlake3([byte 1, 2, 3])
    discard h.finalBlake3()
    expect ValueError:
      h.updateBlake3([byte 1])
