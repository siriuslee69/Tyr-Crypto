## ---------------------------------------------------------------------------
## ECDSA P-256 and ECDH <- is the fixed-width arithmetic right for EVERY number?
## ---------------------------------------------------------------------------
##
## Four judges, none of them the code under test:
##
##   1  textbook formulas over the general bigint, written out below: slow, with
##      an `if` for every special case, but short enough to check by eye;
##   2  the vectors printed in RFC 6979, appendix A.2.5;
##   3  Google's Wycheproof vectors (made to break ECDSA and ECDH code), read
##      from the pinned OpenSSL checkout when it is there;
##   4  OpenSSL, when it is installed: it checks our keys and derives the same
##      shared secret.
##
## The numbers tried are the ones where carries and borrows go wrong: 0, 1,
## m - 1, 2^k - 1, limbs of all ones, scalars with many leading zeros.
##
## That the time does not depend on the secret is measured by
## `evaluation/benchmarks/evaluate_p256_ladder_leakage.nim`.

import std/[json, os, osproc, strutils, unittest]

import ../paths
import ../../src/tyr/helpers/bigint
import ../../src/tyr/certs/[ec_private_key, pem_write, der_write, oid]
import ../../src/tyr/signatures/ecdsa_p256
import ../../src/tyr/signatures/ecdsa_p256/[curve, mod256]

type
  Slow = tuple[x, y: BigInt, inf: bool]
    ## judge 1: a point as plain x and y

proc bytesOf(h: string): seq[byte] =
  ## h: hex -> bytes.
  result = @[]
  for ch in parseHexStr(h):
    result.add(byte(ch))

proc hexOf(b: openArray[byte]): string =
  ## b -> lower case hex.
  result = ""
  for x in b:
    result.add(toHex(int(x), 2).toLowerAscii())

proc big(h: string): BigInt =
  ## h: hex -> the number.
  result = bigFromBytesBe(bytesOf(h))

proc numOf(b: BigInt): Num256 =
  ## b: below 2^256 -> limbs.
  var
    F: array[32, byte] = default(array[32, byte])
    B: seq[byte] = bigToBytesBe(b, 32)
  for i in 0 ..< 32:
    F[i] = B[i]
  result = numFromBytes(F)

proc bigOf(a: Num256): BigInt =
  result = bigFromBytesBe(numToBytes(a))

proc scalarOf(b: BigInt): P256Scalar =
  ## b: below 2^256 -> 32 bytes, whether or not it is a valid private scalar.
  result = numToBytes(numOf(b))

proc slowAdd(P, Q: Slow): Slow =
  ## The schoolbook addition with all its special cases.
  var
    l, t: BigInt = default(BigInt)
  if P.inf:
    return Q
  if Q.inf:
    return P
  if bigCmp(P.x, Q.x) == 0:
    if bigCmp(P.y, Q.y) != 0 or bigIsZero(P.y):
      return (bigZero(), bigZero(), true)
    t = bigMod(bigMul(P.x, P.x), p256P)
    l = bigModSub(bigMod(bigMul(t, bigFromUint32(3)), p256P), bigFromUint32(3), p256P)
    t = bigModAdd(P.y, P.y, p256P)
  else:
    l = bigModSub(Q.y, P.y, p256P)
    t = bigModSub(Q.x, P.x, p256P)
  l = bigMod(bigMul(l, bigModInv(t, p256P).value), p256P)
  result.x = bigModSub(bigModSub(bigMod(bigMul(l, l), p256P), P.x, p256P), Q.x, p256P)
  result.y = bigModSub(bigMod(bigMul(l, bigModSub(P.x, result.x, p256P)), p256P), P.y, p256P)

proc slowMul(k: BigInt, P: Slow): Slow =
  ## Double and add, highest bit first.
  var
    i: int = bigBitLen(k) - 1
  result = (bigZero(), bigZero(), true)
  while i >= 0:
    result = slowAdd(result, result)
    if bigTestBit(k, i):
      result = slowAdd(result, P)
    i = i - 1

proc edgeNumbers(m: BigInt): seq[BigInt] =
  ## m: a modulus -> numbers below it where carries go wrong.
  var
    one: BigInt = bigFromUint32(1)
  result = @[bigZero(), one, bigFromUint32(2), bigFromUint32(0xffffffff'u32),
    bigSub(m, one), bigSub(m, bigFromUint32(2)),
    big("ffffffffffffffff"), big("010000000000000000"),
    big("ffffffffffffffffffffffffffffffff"),
    big("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    big("8000000000000000000000000000000000000000000000000000000000000000"),
    big("fffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    big("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"),
    big("00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff")]

proc generator(): Slow =
  result = (p256Gx, p256Gy, false)

proc checkField(M: Modulus256, m: BigInt) =
  ## M/m: the same modulus in both forms. All pairs of edge numbers.
  for a in edgeNumbers(m):
    check bigOf(fromMont(toMont(numOf(a), M), M)) == a
    if not bigIsZero(a):
      check bigOf(fromMont(modInv(toMont(numOf(a), M), M), M)) == bigModInv(a, m).value
    for b in edgeNumbers(m):
      check bigOf(modAdd(numOf(a), numOf(b), M)) == bigModAdd(a, b, m)
      check bigOf(modSub(numOf(a), numOf(b), M)) == bigModSub(a, b, m)
      check bigOf(modMul(toMont(numOf(a), M), numOf(b), M)) == bigMod(bigMul(a, b), m)

suite "numbers of 256 bits":
  # {.testKind: tkEdgeCase, covers: "modAdd|modSub|modMul|modInv|toMont|fromMont".}
  test "every pair of edge numbers gives what the general bigint gives, for both moduli":
    check bigOf(modP.m) == big("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")
    check bigOf(modN.m) == big("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
    checkField(modP, p256P)
    checkField(modN, p256N)

  # {.testKind: tkEdgeCase, covers: "reduceOnce|isZeroBit|modInv".}
  test "zero, the modulus itself and the largest number are reduced":
    check isZeroBit(default(Num256)) == 1'u32
    check isZeroBit([0'u32, 0, 0, 0, 0, 0, 0, 0x80000000'u32]) == 0'u32
    check isZeroBit(reduceOnce(modP.m, 0, modP)) == 1'u32
    check isZeroBit(modInv(default(Num256), modP)) == 1'u32
    check bigOf(fromMont(toMont(numOf(big(repeat("ff", 32))), modN), modN)) ==
      bigMod(big(repeat("ff", 32)), p256N)

suite "points":
  # {.testKind: tkEdgeCase, covers: "pointAdd|pointDouble|scalarMul".}
  test "the one addition formula is right for equal points, opposite points and infinity":
    var
      G2: CurvePoint = pointDouble(curveG)
      minusG: CurvePoint = curveG
      a, b: tuple[x, y: Num256] = default(tuple[x, y: Num256])
    minusG.y = modSub(default(Num256), curveG.y, modP)
    a = affineCoordinates(G2)
    b = affineCoordinates(pointAdd(curveG, curveG))
    check a == b
    check affineCoordinates(pointAdd(curveG, curveInfinity)) == affineCoordinates(curveG)
    check affineCoordinates(pointAdd(curveInfinity, curveG)) == affineCoordinates(curveG)
    check affineCoordinates(pointAdd(G2, minusG)) == affineCoordinates(curveG)
    check isZeroBit(pointAdd(curveG, minusG).z) == 1'u32
    check isZeroBit(pointDouble(curveInfinity).z) == 1'u32
    check isZeroBit(pointAdd(curveInfinity, curveInfinity).z) == 1'u32
    check isZeroBit(scalarMul(modN.m, curveG).z) == 1'u32
    check isZeroBit(scalarMul(default(Num256), curveG).z) == 1'u32

  # {.testKind: tkProperty, covers: "p256PublicFromScalar".}
  test "public keys agree with the textbook formulas, also for short and for extreme scalars":
    var
      S: seq[BigInt] = @[bigFromUint32(1), bigFromUint32(2), bigFromUint32(3), bigFromUint32(15),
        bigFromUint32(16), bigFromUint32(17), bigSub(p256N, bigFromUint32(1)),
        bigSub(p256N, bigFromUint32(2)), big("ffffffffffffffffffffffffffffffff"),
        big("f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0")]
      s: Slow = default(Slow)
      p: P256AffinePoint = default(P256AffinePoint)
    for i in 0 ..< 8:
      S.add(bigFromBytesBe(p256RandomScalar()))
    for d in S:
      s = slowMul(d, generator())
      p = p256PublicFromScalar(scalarOf(d))
      check p.x == s.x and p.y == s.y
      check isOnCurve(p)

suite "signatures":
  # {.testKind: tkUnit, covers: "ecdsaSignP256", pins: "the nonce of RFC 6979".}
  test "the signatures printed in RFC 6979 A.2.5 come out, in their low-s form":
    var
      d: P256Scalar = scalarOf(big("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721"))
      pub: P256AffinePoint = p256PublicFromScalar(d)
      a: EcdsaSignResult = ecdsaSignP256(d, "sample".toOpenArrayByte(0, 5))
      b: EcdsaSignResult = ecdsaSignP256(d, "test".toOpenArrayByte(0, 3))
    check pub.x == big("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6")
    check pub.y == big("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299")
    check a.ok and b.ok
    check a.signature.r == big("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716")
    check a.signature.s == bigSub(p256N,
      big("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"))
    check b.signature.r == big("F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367")
    check b.signature.s == big("019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083")

  # {.testKind: tkProperty, covers: "ecdsaSignP256|ecdsaVerifyP256".}
  test "every signature verifies, has a low s, and fails for another message or key":
    var
      half: BigInt = bigShrBitsPublic(p256N, 1)
      d: P256Scalar = default(P256Scalar)
      pub, other: P256AffinePoint = default(P256AffinePoint)
      r: EcdsaSignResult = default(EcdsaSignResult)
      msg: seq[byte] = @[]
    other = p256PublicFromScalar(p256RandomScalar())
    for i in 0 ..< 40:
      d = p256RandomScalar()
      pub = p256PublicFromScalar(d)
      msg.add(byte(i))
      r = ecdsaSignP256(d, msg)
      check r.ok
      check bigCmp(r.signature.s, half) <= 0
      check ecdsaVerifyP256(pub, msg, r.signature)
      check not ecdsaVerifyP256(other, msg, r.signature)
      check not ecdsaVerifyP256(pub, msg & 1'u8, r.signature)

  # {.testKind: tkEdgeCase, covers: "ecdsaVerifyP256WithDigest".}
  test "a digest wider or narrower than 32 bytes is read as SEC 1 says":
    var
      d: P256Scalar = p256RandomScalar()
      pub: P256AffinePoint = p256PublicFromScalar(d)
      r: EcdsaSignResult = ecdsaSignP256(d, "abc".toOpenArrayByte(0, 2))
      h: seq[byte] = bytesOf("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    check ecdsaVerifyP256WithDigest(pub, h, r.signature)
    check ecdsaVerifyP256WithDigest(pub, h & newSeq[byte](16), r.signature)
    check not ecdsaVerifyP256WithDigest(pub, h[0 ..< 20], r.signature)
    check not ecdsaVerifyP256WithDigest(pub, @[], r.signature)

suite "private scalars from outside":
  # {.testKind: tkEdgeCase, covers: "p256ScalarFromBytes|p256ScalarInRange".}
  test "only 32 bytes in 1 .. n-1 are taken":
    check not p256ScalarFromBytes(@[]).ok
    check not p256ScalarFromBytes(newSeq[byte](31)).ok
    check not p256ScalarFromBytes(newSeq[byte](33)).ok
    check not p256ScalarFromBytes(newSeq[byte](32)).ok
    check not p256ScalarFromBytes(bigToBytesBe(p256N, 32)).ok
    check not p256ScalarFromBytes(bytesOf(repeat("ff", 32))).ok
    check p256ScalarFromBytes(newSeq[byte](31) & 1'u8).ok
    check p256ScalarFromBytes(bigToBytesBe(bigSub(p256N, bigFromUint32(1)), 32)).ok

suite "ECDH":
  # {.testKind: tkProperty, covers: "p256Ecdh".}
  test "both sides get the same 32 bytes, and they are what the textbook gives":
    var
      a: P256Scalar = p256RandomScalar()
      b: P256Scalar = p256RandomScalar()
      A: P256AffinePoint = p256PublicFromScalar(a)
      B: P256AffinePoint = p256PublicFromScalar(b)
      s: Slow = slowMul(bigFromBytesBe(a), (B.x, B.y, false))
    check p256Ecdh(a, B).ok
    check p256Ecdh(a, B).secret == p256Ecdh(b, A).secret
    check p256Ecdh(a, B).secret == bigToBytesBe(s.x, 32)
    B.y = bigModAdd(B.y, bigFromUint32(1), p256P)
    check not p256Ecdh(a, B).ok                    # not on the curve
    B.infinity = true
    check not p256Ecdh(a, B).ok

  # {.testKind: tkIntegration, covers: "p256Ecdh|encodeEcPrivateKeyPem".}
  test "OpenSSL derives the same shared secret from our key files":
    if findExe("openssl").len == 0:
      skip()
    else:
      var
        dir: string = getTempDir() / ("tyr_p256_test_" & $getCurrentProcessId())
        a: P256Scalar = p256RandomScalar()
        b: P256Scalar = scalarOf(big("ffffffffffffffffffffffff"))   # 160 leading zero bits
        B: P256AffinePoint = p256PublicFromScalar(b)
        spki: seq[byte] = derSequence([derSequence([derOid(oidEcPublicKey),
          derOid(oidPrime256v1)]), derBitString(encodeUncompressedPoint(B))])
      createDir(dir)
      writeFile(dir / "a.pem", encodeEcPrivateKeyPem(a))
      writeFile(dir / "b.pem", encodePemBlock("PUBLIC KEY", spki))
      check execCmd("openssl pkeyutl -derive -inkey " & quoteShell(dir / "a.pem") &
        " -peerkey " & quoteShell(dir / "b.pem") & " -out " & quoteShell(dir / "s.bin")) == 0
      check hexOf(readFile(dir / "s.bin").toOpenArrayByte(0, 31)) == hexOf(p256Ecdh(a, B).secret)
      check p256Ecdh(b, p256PublicFromScalar(a)).secret == p256Ecdh(a, B).secret
      removeDir(dir)

suite "Wycheproof":
  # {.testKind: tkRegression, covers: "ecdsaVerifyP256|parseEcdsaSignatureDer".}
  test "ECDSA with SHA-256: valid signatures pass, all others are refused":
    var
      path: string = repoRootFrom(currentSourcePath()) / "submodules/openssl/wycheproof" /
        "testvectors_v1/ecdsa_secp256r1_sha256_test.json"
      doc: JsonNode = nil
      pub: P256PublicKeyResult = default(P256PublicKeyResult)
      sig: tuple[ok: bool, sig: EcdsaSignature, err: string] = (false, default(EcdsaSignature), "")
      good: bool = false
      n: int = 0
    if not fileExists(path):
      skip()
    else:
      doc = parseFile(path)
      for g in doc["testGroups"]:
        pub = decodeUncompressedPoint(bytesOf(g["publicKey"]["uncompressed"].getStr()))
        check pub.ok
        for t in g["tests"]:
          sig = parseEcdsaSignatureDer(bytesOf(t["sig"].getStr()))
          good = sig.ok and ecdsaVerifyP256(pub.point, bytesOf(t["msg"].getStr()), sig.sig)
          if good != (t["result"].getStr() == "valid"):
            checkpoint("test " & $t["tcId"].getInt() & " " & t["comment"].getStr())
            fail()
          n = n + 1
      check n == doc["numberOfTests"].getInt()

  # {.testKind: tkRegression, covers: "p256Ecdh|decodeUncompressedPoint".}
  test "ECDH: valid points give the printed secret, invalid ones are refused":
    var
      path: string = repoRootFrom(currentSourcePath()) / "submodules/openssl/wycheproof" /
        "testvectors_v1/ecdh_secp256r1_ecpoint_test.json"
      doc: JsonNode = nil
      pub: P256PublicKeyResult = default(P256PublicKeyResult)
      s: tuple[ok: bool, secret: seq[byte]] = (false, @[])
      n: int = 0
    if not fileExists(path):
      skip()
    else:
      doc = parseFile(path)
      for g in doc["testGroups"]:
        for t in g["tests"]:
          pub = decodeUncompressedPoint(bytesOf(t["public"].getStr()))
          s = (false, @[])
          if pub.ok:
            s = p256Ecdh(scalarOf(big(t["private"].getStr())), pub.point)
          case t["result"].getStr()
          of "valid":
            checkpoint("test " & $t["tcId"].getInt() & " " & t["comment"].getStr())
            check s.ok and hexOf(s.secret) == t["shared"].getStr()
          of "invalid":
            check not s.ok
          else:                                    # "acceptable": compressed points; we take none
            check not s.ok or hexOf(s.secret) == t["shared"].getStr()
          n = n + 1
      check n == doc["numberOfTests"].getInt()
