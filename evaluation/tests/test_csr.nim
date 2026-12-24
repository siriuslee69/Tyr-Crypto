## ---------------------------------------------------------------------------
## CSR and EC private key <- the bytes a certificate request is made of
## ---------------------------------------------------------------------------
##
## Three judges, none of them the code under test:
##
##   1  Tyr's own DER reader: what the writer writes, the reader reads back
##      (every OID the module knows, lengths from 0 to 65 536, INTEGER edges);
##   2  the signature in the request is verified with `ecdsaVerifyP256`;
##   3  OpenSSL, when it is installed: `openssl req -verify -text` must say
##      "verify OK" and show the names, and `openssl ec -check` must accept the
##      key file and show the same public key.

import std/[os, osproc, strutils, unittest]

import ../../src/tyr/helpers/bigint
import ../../src/tyr/certs/[csr, der, der_write, ec_private_key, oid, pem, pem_write]
import ../../src/tyr/signatures/ecdsa_p256

proc hexOf(b: openArray[byte]): string =
  ## b -> lower case hex.
  result = ""
  for x in b:
    result.add(toHex(int(x), 2).toLowerAscii())

proc tool(args: string): tuple[output: string, exitCode: int] =
  ## args: an openssl command line -> what it printed and its exit code.
  result = execCmdEx("openssl " & args & " 2>&1")

suite "DER writer":
  # {.testKind: tkUnit, covers: "derLength|derTlv".}
  test "lengths are the short form under 128 and the long form above":
    check derLength(0) == @[0x00'u8]
    check derLength(127) == @[0x7f'u8]
    check derLength(128) == @[0x81'u8, 0x80]
    check derLength(255) == @[0x81'u8, 0xff]
    check derLength(256) == @[0x82'u8, 0x01, 0x00]
    check derLength(65535) == @[0x82'u8, 0xff, 0xff]
    check derLength(65536) == @[0x83'u8, 0x01, 0x00, 0x00]
    check derTlv(0x04'u8, @[1'u8, 2, 3]) == @[0x04'u8, 3, 1, 2, 3]

  # {.testKind: tkEdgeCase, covers: "derInteger|derSmallInteger".}
  test "an INTEGER is the shortest form, with a 00 only where the top bit would make it negative":
    check derInteger(newSeq[byte](0)) == @[0x02'u8, 1, 0]
    check derInteger(@[0'u8, 0, 5]) == @[0x02'u8, 1, 5]
    check derInteger(@[0x7f'u8]) == @[0x02'u8, 1, 0x7f]
    check derInteger(@[0x80'u8]) == @[0x02'u8, 2, 0x00, 0x80]
    check derInteger(@[0xff'u8, 0xff]) == @[0x02'u8, 3, 0x00, 0xff, 0xff]
    check derSmallInteger(0) == @[0x02'u8, 1, 0]
    check derSmallInteger(256) == @[0x02'u8, 2, 1, 0]
    expect ValueError:
      discard derSmallInteger(-1)

  # {.testKind: tkUnit, covers: "derOid|base128".}
  test "OIDs match known encodings, and Tyr's reader reads every OID it knows back":
    var
      encoded: seq[byte] = derOid("1.2.840.10045.4.3.2")
      back: tuple[ok: bool, value, err: string] = (false, "", "")
    check encoded == @[0x06'u8, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]
    check derOid("2.5.4.3") == @[0x06'u8, 3, 0x55, 0x04, 0x03]
    check base128(840) == @[0x86'u8, 0x48]
    for o in [oidEcPublicKey, oidPrime256v1, oidSecp384r1, oidEcdsaWithSha256,
        oidEcdsaWithSha384, oidRsaEncryption, "2.5.29.17", "1.2.840.113549.1.9.14"]:
      encoded = derOid(o)
      back = decodeDerOid(encoded, readDerElement(encoded, 0).element)
      check back.ok
      check back.value == o
    expect ValueError:
      discard derOid("1")
    expect ValueError:
      discard derOid("1.2.x")

  # {.testKind: tkUnit, covers: "derSequence|derSet|derContext|derBitString|derUtf8".}
  test "nested values are read back by Tyr's reader":
    var
      s: seq[byte] = derSequence([derSmallInteger(5), derUtf8("hi"),
        derContext(2, false, @[0x61'u8])])
      r: DerReadResult = readDerElement(s, 0)
      kids: tuple[ok: bool, children: seq[DerElement], err: string] = (false, @[], "")
    check s == @[0x30'u8, 10, 0x02, 1, 5, 0x0c, 2, 0x68, 0x69, 0x82, 1, 0x61]
    check r.ok and r.element.endOffset == s.len
    kids = readDerChildren(s, r.element)
    check kids.ok and kids.children.len == 3
    check derBitString(@[1'u8, 2]) == @[0x03'u8, 3, 0, 1, 2]
    check derContext(0, true, @[0x05'u8, 0]) == @[0xa0'u8, 2, 5, 0]
    expect ValueError:
      discard derContext(31, false, @[])

suite "PEM writer":
  # {.testKind: tkUnit, covers: "encodePemBlock".}
  test "the text has 64-character lines and Tyr's reader gets the bytes back":
    var
      der: seq[byte] = newSeq[byte](200)
      text: string = ""
      back: PemReadResult = default(PemReadResult)
    for i in 0 ..< der.len:
      der[i] = byte(i)
    text = encodePemBlock("TEST DATA", der)
    check text.startsWith("-----BEGIN TEST DATA-----\n")
    check text.endsWith("-----END TEST DATA-----\n")
    for l in text.splitLines():
      check l.len <= 64 or l.startsWith("-----")
    back = readPemBlock(text, "TEST DATA")
    check back.ok
    check back.pemBlock.der == der

suite "certificate request":
  # {.testKind: tkUnit, covers: "isCsrName".}
  test "only plain lower-case host names are names":
    check isCsrName("example.com")
    check isCsrName("a-b.c1.example.org")
    check isCsrName("localhost")
    check not isCsrName("")
    check not isCsrName("Example.com")
    check not isCsrName("*.example.com")
    check not isCsrName(".example.com")
    check not isCsrName("example.com.")
    check not isCsrName("a..b")
    check not isCsrName("a b.com")
    check not isCsrName("a_b.com")
    check not isCsrName(repeat('a', 64) & ".com")
    check isCsrName(repeat('a', 63) & ".com")

  # {.testKind: tkEdgeCase, covers: "buildCsrP256".}
  test "a request with no names, too many, a bad name, a name twice or a bad key is refused":
    var
      d: P256Scalar = p256ScalarFromBytes(newSeq[byte](31) & 7'u8).d
      many: seq[string] = @[]
    check not buildCsrP256(@[], d).ok
    for i in 0 .. maxCsrNames:
      many.add("s" & $i & ".example.com")
    check not buildCsrP256(many, d).ok
    check buildCsrP256(many[0 ..< maxCsrNames], d).ok
    check not buildCsrP256(@["Bad.com"], d).ok
    check buildCsrP256(@["a.com", "a.com"], d).err.contains("twice")
    check not buildCsrP256(@["a.com"], default(P256Scalar)).ok
    for i in 0 ..< 32:
      d[i] = 0xff
    check not buildCsrP256(@["a.com"], d).ok

  # {.testKind: tkIntegration, covers: "buildCsrP256|ecdsaSignP256".}
  test "the signature in the request verifies, and the request holds the public key and the names":
    var
      d: P256Scalar = p256RandomScalar()
      r: CsrResult = buildCsrP256(@["example.com", "www.example.com"], d)
      root: DerReadResult = default(DerReadResult)
      kids: tuple[ok: bool, children: seq[DerElement], err: string] = (false, @[], "")
      info: seq[byte] = @[]
      sigBits: seq[byte] = @[]
      sig: tuple[ok: bool, sig: EcdsaSignature, err: string] = (false, default(EcdsaSignature), "")
      pub: P256AffinePoint = p256PublicFromScalar(d)
    check r.ok
    root = readDerElement(r.der, 0)
    check root.ok and root.element.endOffset == r.der.len
    kids = readDerChildren(r.der, root.element)
    check kids.ok and kids.children.len == 3
    info = derEncoded(r.der, kids.children[0])
    sigBits = derContent(r.der, kids.children[2])
    check sigBits[0] == 0'u8                       # no unused bits
    sig = parseEcdsaSignatureDer(sigBits[1 .. ^1])
    check sig.ok
    check ecdsaVerifyP256(pub, info, sig.sig)
    info[^1] = info[^1] xor 1'u8
    check not ecdsaVerifyP256(pub, info, sig.sig)
    check hexOf(r.der).contains(hexOf(encodeUncompressedPoint(pub)))
    check hexOf(r.der).contains(hexOf("www.example.com".toOpenArrayByte(0, 14)))

  # {.testKind: tkIntegration, covers: "buildCsrP256|encodeEcPrivateKeyPem".}
  test "OpenSSL accepts the request (signature and names) and the key file, and they agree":
    if findExe("openssl").len == 0:
      skip()
    else:
      var
        dir: string = getTempDir() / ("tyr_csr_test_" & $getCurrentProcessId())
        d: P256Scalar = p256RandomScalar()
        r: CsrResult = buildCsrP256(@["example.com", "www.example.com", "mail.example.org"], d)
        shown: tuple[output: string, exitCode: int] = (output: "", exitCode: 0)
        pubHex: string = hexOf(encodeUncompressedPoint(p256PublicFromScalar(d)))
        keyText: tuple[output: string, exitCode: int] = (output: "", exitCode: 0)
      createDir(dir)
      check r.ok
      writeFile(dir / "r.csr", encodePemBlock("CERTIFICATE REQUEST", r.der))
      writeFile(dir / "k.pem", encodeEcPrivateKeyPem(d))
      shown = tool("req -in " & quoteShell(dir / "r.csr") & " -noout -verify -text")
      check shown.exitCode == 0
      check shown.output.contains("verify OK")
      check shown.output.contains("DNS:example.com, DNS:www.example.com, DNS:mail.example.org")
      check shown.output.contains("ecdsa-with-SHA256")
      check shown.output.contains("Public-Key: (256 bit)")
      check tool("ec -in " & quoteShell(dir / "k.pem") & " -noout -check").output.contains("EC Key valid")
      keyText = tool("ec -in " & quoteShell(dir / "k.pem") & " -noout -text")
      check keyText.output.replace(":", "").replace(" ", "").replace("\n", "").contains(pubHex)
      removeDir(dir)

  # {.testKind: tkProperty, covers: "p256RandomScalar".}
  test "random scalars are in range and differ":
    var
      a: P256Scalar = p256RandomScalar()
      b: P256Scalar = p256RandomScalar()
    check p256ScalarInRange(a) and p256ScalarInRange(b)
    check a != b

suite "reading an EC private key back":
  # {.testKind: tkUnit, covers: "parseEcPrivateKeyPem|parseEcPrivateKeySec1".}
  test "what encodeEcPrivateKeyPem writes is read back to the same scalar":
    var
      d: P256Scalar = p256RandomScalar()
      r: tuple[ok: bool, d: P256Scalar, err: string] = parseEcPrivateKeyPem(encodeEcPrivateKeyPem(d))
    check r.ok
    check r.d == d
    check parseEcPrivateKeySec1(encodeEcPrivateKeySec1(d)).scalar.len == 32

  # {.testKind: tkEdgeCase, covers: "parseEcPrivateKeyPem".}
  test "damaged, empty, foreign and out-of-range keys are refused with a reason":
    var
      good: string = encodeEcPrivateKeyPem(p256RandomScalar())
      zero: seq[byte] = encodeEcPrivateKeySec1(p256ScalarFromBytes(newSeq[byte](31) & 1'u8).d)
      big: seq[byte] = derSequence([derSmallInteger(1),
        derOctetString(bigToBytesBe(p256N, p256FieldBytes))])
      p384: seq[byte] = derSequence([derSmallInteger(1), derOctetString(newSeq[byte](48))])
    check not parseEcPrivateKeyPem("").ok
    check not parseEcPrivateKeyPem("garbage").ok
    check not parseEcPrivateKeyPem(good.replace("EC PRIVATE KEY", "PRIVATE KEY")).ok
    check not parseEcPrivateKeyPem(good[0 ..< good.len div 2]).ok
    check not parseEcPrivateKeyPem(encodePemBlock("EC PRIVATE KEY", big)).ok          # d = n
    check not parseEcPrivateKeyPem(encodePemBlock("EC PRIVATE KEY", p384)).ok         # 48 bytes: not P-256
    check not parseEcPrivateKeyPem(encodePemBlock("EC PRIVATE KEY", derSequence([
      derSmallInteger(1), derOctetString(newSeq[byte](32))]))).ok                     # d = 0
    check not parseEcPrivateKeySec1(@[byte 0x30, 0x03, 0x02, 0x01, 0x01]).ok          # one field
    check not parseEcPrivateKeySec1(@[]).ok
    check parseEcPrivateKeyPem(encodePemBlock("EC PRIVATE KEY", zero)).ok             # d = 1 is allowed
    # every cut of a good key either reads or says why not; none raises
    for i in 0 ..< good.len:
      discard parseEcPrivateKeyPem(good[0 ..< i])
