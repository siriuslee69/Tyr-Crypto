## SHA-1 <- published vectors, and the same answer however the input is cut

import std/[strutils, unittest]
import runePragmas
import tyr/hashes/sha1

proc hexText(D: Sha1Digest): string =
  for b in D:
    result.add(toHex(b).toLowerAscii())

suite "SHA-1":
  # {.testKind: tkUnit, covers: "sha1Hash".}
  test "FIPS 180-4 vectors":
    var
      million: string = repeat('a', 1_000_000)
    check hexText(sha1Hash([])) == "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    check hexText(sha1Hash("abc".toOpenArrayByte(0, 2))) ==
      "a9993e364706816aba3e25717850c26c9cd0d89d"
    check hexText(sha1Hash(million.toOpenArrayByte(0, million.high))) ==
      "34aa973cd4c4daa4f61eeb2bdbad27316534016f"

  # {.testKind: tkProperty, covers: "updateSha1".}
  test "any cut of the input gives the same hash":
    var
      A: seq[byte] = newSeq[byte](300)
      S: Sha1Context = initSha1()
      n: int = 0
      cut: int = 0
    while n < A.len:
      A[n] = byte(n * 7 and 255)
      n = n + 1
    n = 0
    while n <= A.len:
      cut = n div 3
      S = initSha1()
      S.updateSha1(A.toOpenArray(0, cut - 1))
      S.updateSha1(A.toOpenArray(cut, n - 1))
      check S.finishSha1() == sha1Hash(A.toOpenArray(0, n - 1))
      n = n + 1
