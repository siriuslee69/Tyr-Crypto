## The fast ways that use a wider multiply give the bytes the plain ways give.
##
##   Poly1305   3 pieces of 44 bits (128-bit products)   against  5 pieces of 26 bits
##   HQC        multiply without carries (PCLMULQDQ)     against  one bit at a time
##
## Built with -d:tyrNoCpuWays, or without 128-bit numbers, a part has nothing to compare
## and is left out.

import std/[random, unittest]
import ../../src/tyr/helpers/[cpu_ways, wide_mul]
import ../../src/tyr/kems/hqc/gf2x_clmul
include ../../src/tyr/macs/poly1305/poly1305

proc bitByBit(A, B: openArray[uint64]): seq[uint64] =
  ## A/B: the product without carries, one bit of A and one of B at a time.
  var
    i: int = 0
    j: int = 0
  result = newSeq[uint64](A.len + B.len)
  while i < A.len * 64:
    j = 0
    while j < B.len * 64 and ((A[i shr 6] shr (i and 63)) and 1) == 1:
      result[(i + j) shr 6] = result[(i + j) shr 6] xor
        (((B[j shr 6] shr (j and 63)) and 1) shl ((i + j) and 63))
      j = j + 1
    i = i + 1

suite "wide ways":
  when hasWideMul:
    # {.testKind: tkProperty, covers: "poly1305Wide".}
    test "poly1305: both ways give one tag, at every length to 300 and at full bytes":
      var
        r: Rand = initRand(77)
        key: seq[byte] = newSeq[byte](32)
        msg: seq[byte] = @[]
      for turn in 0 ..< 3000:
        msg.setLen(turn mod 301)
        for x in key.mitems: x = byte(r.rand(255))
        for x in msg.mitems: x = byte(r.rand(255))
        if turn mod 5 == 0:
          ## all bits set: the carries run through every piece
          for x in key.mitems: x = 255
          for x in msg.mitems: x = 255
        check poly1305Wide(key, msg) == macPieces26(key, msg)

  when cpuWaysBuilt:
    # {.testKind: tkProperty, covers: "clmulProduct".}
    test "hqc: the processor's multiply gives the product made bit by bit":
      var
        r: Rand = initRand(78)
        A, B, R: seq[uint64] = @[]
      if not cpuHasClmul:
        skip()
      else:
        for n in 1 .. 16:
          A = newSeq[uint64](n)
          B = newSeq[uint64](n)
          R = newSeq[uint64](2 * n)
          for x in A.mitems: x = r.next()
          for x in B.mitems: x = r.next()
          for x in R.mitems: x = r.next()   # old content must not shine through
          clmulProduct(addr R[0], addr A[0], addr B[0], n)
          check R == bitByBit(A, B)

  # {.testKind: tkSmoke, covers: "poly1305Mac".}
  test "poly1305: the RFC 8439 example":
    const
      key = [0x85'u8, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
        0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf, 0x41,
        0x49, 0xf5, 0x1b]
    var
      tag: Poly1305Tag = poly1305Mac(key, "Cryptographic Forum Research Group".toOpenArrayByte(0, 33))
    check tag[0] == 0xa8'u8 and tag[1] == 0x06'u8 and tag[15] == 0xa9'u8
