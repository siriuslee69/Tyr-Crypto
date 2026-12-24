## SHA ways <- the processor's SHA instructions and the plain way give the same hash
##
## This file runs twice: as it is, and built again with -d:tyrNoCpuWays, where only the
## plain way exists. Both runs are held against the same published and known values.

import std/[os, osproc, strutils, unittest]
import runePragmas
import tyr/hashes/[sha1, sha256]

proc hexText(A: openArray[byte]): string {.role: helper.} =
  for b in A:
    result.add(toHex(b).toLowerAscii())

suite "SHA-1 and SHA-256, any length and any cut":
  # {.testKind: tkUnit, covers: "sha256Hash".}
  test "FIPS 180-4 vectors of SHA-256":
    var million: string = repeat('a', 1_000_000)
    check hexText(sha256Hash([])) ==
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    check hexText(sha256Hash("abc".toOpenArrayByte(0, 2))) ==
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    check hexText(sha256Hash(million.toOpenArrayByte(0, million.high))) ==
      "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"

  # {.testKind: tkProperty, covers: "updateSha256".}
  test "SHA-256: any cut of the input gives the same hash":
    var
      A: seq[byte] = newSeq[byte](300)
      S: Sha256Context = initSha256()
      n: int = 0
    while n < A.len:
      A[n] = byte(n * 7 and 255)
      n = n + 1
    n = 0
    while n <= A.len:
      S = initSha256()
      S.updateSha256(A.toOpenArray(0, n div 3 - 1))
      S.updateSha256(A.toOpenArray(n div 3, n - 1))
      check S.finishSha256() == sha256Hash(A.toOpenArray(0, n - 1))
      n = n + 1

  # {.testKind: tkProperty, covers: "sha1Hash|sha256Hash".}
  test "a hash over the hashes of all lengths 0 to 999 is the known one":
    var
      A: seq[byte] = newSeq[byte](1000)
      S1: Sha1Context = initSha1()
      S2: Sha256Context = initSha256()
      n: int = 0
    while n < A.len:
      A[n] = byte(n * 31 and 255)
      n = n + 1
    n = 0
    while n < A.len:
      S1.updateSha1(sha1Hash(A.toOpenArray(0, n - 1)))
      S2.updateSha256(sha256Hash(A.toOpenArray(0, n - 1)))
      n = n + 1
    check hexText(S1.finishSha1()) == "a8ad3ffc29d5ab415676703fdb18b789721f9139"
    check hexText(S2.finishSha256()) == 
      "eb56e32aac7ed7bc59fccf8fb617f89004c42bb49f98592d0578ea67bd6c801b"

when not defined(tyrNoCpuWays):
  suite "the plain way":
    # {.testKind: tkProperty, covers: "sha1Hash|sha256Hash".}
    test "the same values without the CPU's instructions":
      var run: tuple[output: string, exitCode: int] = execCmdEx("nim c -r --hints:off " &
        "--warnings:off -d:tyrNoCpuWays --nimcache:" &
        quoteShell(getTempDir() / "tyr_sha_plain_cache") & " -o:" &
        quoteShell(getTempDir() / "tyr_sha_plain") & " " & quoteShell(currentSourcePath()))
      checkpoint(run.output)
      check run.exitCode == 0
