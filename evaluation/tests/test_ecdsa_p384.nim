## ---------------------------------------------------------------------------
## ECDSA P-384 <- verification of signatures made under NIST secp384r1 keys
## ---------------------------------------------------------------------------
##
## Two kinds of evidence, neither written by this module:
##
##   1  signatures made by OpenSSL (`openssl dgst -sha384 -sign`), checked here;
##   2  the REAL certificate chain of Let's Encrypt's staging ACME server as it
##      was served on 2026-11-26: a P-256 leaf under a P-384 intermediate (YE2)
##      under a P-384 root (Root YE) under ISRG Root X2 (P-384). Every hop is a
##      signature this module has to verify; the chain is checked offline.
##
## The certificates are public. The leaf ends on 2026-12-27, so the chain test
## names a time inside its life instead of reading the clock.

import std/[strutils, unittest]

import ../../src/tyr/helpers/bigint
import ../../src/tyr/hashes/sha256
import ../../src/tyr/hashes/sha512
import ../../src/tyr/certs/[chain, pem, x509]
import ../../src/tyr/signatures/ecdsa_p256
import ../../src/tyr/signatures/ecdsa_p384

const
  message = "Torii P-384 test message"
  timeInsideLeafLife = 1_795_200_000'i64   # 2026-11-20
  sigSha384Hex = "3065023100fa190946cf83f1f7105ab60265029af773e56f6814498d3d729d949e56152cd2514d5c799b6fc154849813421dcd98080230730a40a8338c89d8406f306c9cc5141758dbd15c7323f212a676bba1b3cdf200ec6babf15c3ff574d941065ca2b8eb8e"
  sigSha256Hex = "3065023008839953a8c82fc290e482ae751803c3e47a242249537e2fadac70472835c0415e34f6d12c1e8aedcc610a9a4c195c73023100e58822ff0f3e9f2efe91c0d9a70cc9c43d8b80fc18126b1ef2e26a5a21b3acd46839833bfc46dba1e2b9898ee04f8410"
  pubPem = """-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE/ntgbQOBXrVQfAn/PVCPU/Ibw7fFHe+a
MnJwG8+x9DvhPouQIFCL+y6AsFvDC7e3T0Z4lqdxMRbp6hdF33fKF1UgVeXQ+ecf
BDOA9D7XdvrFetgc1bo4GmQ856xZW8Wd
-----END PUBLIC KEY-----"""
  leafPem = """-----BEGIN CERTIFICATE-----
MIIDtDCCAzugAwIBAgISBpdasI1oy3YWzLeL7k/fQfbwMAoGCCqGSM49BAMDMDMx
CzAJBgNVBAYTAlVTMRYwFAYDVQQKEw1MZXQncyBFbmNyeXB0MQwwCgYDVQQDEwNZ
RTIwHhcNMjYwOTI4MDMyOTI5WhcNMjYxMjI3MDMyOTI4WjAvMS0wKwYDVQQDEyRh
Y21lLXN0YWdpbmctdjAyLmFwaS5sZXRzZW5jcnlwdC5vcmcwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAAS2XSnTGsNymSJXPx8Nxm9Jq/GP+6vKacyKFLpIgLHtHWQW
c8VCvGAGGwnJjEiwQzpYX8Z5WRM/huhM7cvVIZZvo4ICMTCCAi0wDgYDVR0PAQH/
BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMAwGA1UdEwEB/wQCMAAwHQYDVR0O
BBYEFC08BX1Wa58vbtokl5TBGDCwN5kDMB8GA1UdIwQYMBaAFLlZ8o7PIvCG0zdI
/3YUGLqC2FWHMDMGCCsGAQUFBwEBBCcwJTAjBggrBgEFBQcwAoYXaHR0cDovL3ll
Mi5pLmxlbmNyLm9yZy8wLwYDVR0RBCgwJoIkYWNtZS1zdGFnaW5nLXYwMi5hcGku
bGV0c2VuY3J5cHQub3JnMBMGA1UdIAQMMAowCAYGZ4EMAQIBMC8GA1UdHwQoMCYw
JKAioCCGHmh0dHA6Ly95ZTIuYy5sZW5jci5vcmcvMTEzLmNybDCCAQoGCisGAQQB
1nkCBAIEgfsEgfgA9gB1ANgJVTuUT3r/yBYZb5RPhauw+Pxeh1UmDxXRLnK7RUsU
AAABoOZFDAAAAAQDAEYwRAIgCaM2VFL11OR9KSUIMo1kZBcEb9n4sJAdPUF+lRjw
IqUCIBb4sRN2MbTErOjjofeYhQLPgIYDX/ocFt3cG462vBfWAH0ARq+GPTs+5Z+l
d96oJF02sNntIqIj9GF3QSKUUu6VUF8AAAGg5kUMPwAIAAAFADb5Q18EAwBGMEQC
IBYV3GQ1ceR3TP1bb4zP8YaRksRq5bkuzmB7A2mtbcrZAiAZq6ieE0REG+6oUn3r
tq4gvWFC2RLYfo7cuV9zlPkMVDAKBggqhkjOPQQDAwNnADBkAjBwAOJI1Ee9G+8+
U5Y+6PF7olfqczD+6C3CAM5NU4Ybd6E84FgLWUb5RZ9EhmWHjScCMAyyMnCrtY2R
5Cmnh0245xzR0hHEvhXag440e2NqAKT3agyJ7gvXKGmvh2OUoDx+Ew==
-----END CERTIFICATE-----"""
  ye2Pem = """-----BEGIN CERTIFICATE-----
MIICjDCCAhGgAwIBAgIQTfOxXdbAeExQfNN7WObxFTAKBggqhkjOPQQDAzAuMQsw
CQYDVQQGEwJVUzENMAsGA1UEChMESVNSRzEQMA4GA1UEAxMHUm9vdCBZRTAeFw0y
NTA5MDMwMDAwMDBaFw0yODA5MDIyMzU5NTlaMDMxCzAJBgNVBAYTAlVTMRYwFAYD
VQQKEw1MZXQncyBFbmNyeXB0MQwwCgYDVQQDEwNZRTIwdjAQBgcqhkjOPQIBBgUr
gQQAIgNiAARxmrQzkdbEEL3MqXt3dJQttYc47axkdDTHud5TPqM2z5uSD5cmk0Wr
HlWXvnlvqBLqiB34kluxIbmMyAiq3/YD6e80/vV259K8XQIdjFXloYOa0mIU71f7
HQ09PvYDlw+jge4wgeswDgYDVR0PAQH/BAQDAgGGMBMGA1UdJQQMMAoGCCsGAQUF
BwMBMBIGA1UdEwEB/wQIMAYBAf8CAQAwHQYDVR0OBBYEFLlZ8o7PIvCG0zdI/3YU
GLqC2FWHMB8GA1UdIwQYMBaAFKPIJlqOoUzQNWP8myPIOq5W809WMDIGCCsGAQUF
BwEBBCYwJDAiBggrBgEFBQcwAoYWaHR0cDovL3llLmkubGVuY3Iub3JnLzATBgNV
HSAEDDAKMAgGBmeBDAECATAnBgNVHR8EIDAeMBygGqAYhhZodHRwOi8veWUuYy5s
ZW5jci5vcmcvMAoGCCqGSM49BAMDA2kAMGYCMQDIcnw5dcZLN9ffynXnnkLD/itS
JEycJPb3sRkzeqBowup7vOsAwaqoCnNn/jh9wycCMQCJM6CPlaOC4pQYYbJtVPYb
DKrIb2EKk5NpOpE6/XttQYZV/3gilB9l+Cc/DOVwmyg=
-----END CERTIFICATE-----"""
  rootyePem = """-----BEGIN CERTIFICATE-----
MIICpjCCAiugAwIBAgIRAIchZfw0tuX7qK3Vs3BftTowCgYIKoZIzj0EAwMwTzEL
MAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2VhcmNo
IEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDIwHhcNMjYwNTEzMDAwMDAwWhcN
MzIwOTAyMjM1OTU5WjAuMQswCQYDVQQGEwJVUzENMAsGA1UEChMESVNSRzEQMA4G
A1UEAxMHUm9vdCBZRTB2MBAGByqGSM49AgEGBSuBBAAiA2IABDwS/6vhrcVqcbBo
+wgdI3fwn9x7DNJJOY/lTOti0vkwuRN87RhEhTH17E7XyFjWsPYhIPt/wzOqxTd2
b+4ZJNy9ID04YywF9U5zasDVyGSNErVNtz8uSGh5izW87j77GaOB6zCB6DAOBgNV
HQ8BAf8EBAMCAQYwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDwYDVR0TAQH/BAUwAwEB
/zAdBgNVHQ4EFgQUo8gmWo6hTNA1Y/ybI8g6rlbzT1YwHwYDVR0jBBgwFoAUfEKW
rt5LSDv6kviejM9ti6lyN5UwMgYIKwYBBQUHAQEEJjAkMCIGCCsGAQUFBzAChhZo
dHRwOi8veDIuaS5sZW5jci5vcmcvMBMGA1UdIAQMMAowCAYGZ4EMAQIBMCcGA1Ud
HwQgMB4wHKAaoBiGFmh0dHA6Ly94Mi5jLmxlbmNyLm9yZy8wCgYIKoZIzj0EAwMD
aQAwZgIxAMU19WCtmxVND8UHBZRoma49Z7jPs64Dma0eTu1OChVbB/2J7GV3nvYK
Ax54uk1G9QIxAO0miLVJu8PLNiXXXkiE/gsK3CTRTF/aeo4bMX42Zw40csRU6AC2
6hSW1/IWaas6dg==
-----END CERTIFICATE-----"""
  x2Pem = """-----BEGIN CERTIFICATE-----
MIICGzCCAaGgAwIBAgIQQdKd0XLq7qeAwSxs6S+HUjAKBggqhkjOPQQDAzBPMQsw
CQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJuZXQgU2VjdXJpdHkgUmVzZWFyY2gg
R3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBYMjAeFw0yMDA5MDQwMDAwMDBaFw00
MDA5MTcxNjAwMDBaME8xCzAJBgNVBAYTAlVTMSkwJwYDVQQKEyBJbnRlcm5ldCBT
ZWN1cml0eSBSZXNlYXJjaCBHcm91cDEVMBMGA1UEAxMMSVNSRyBSb290IFgyMHYw
EAYHKoZIzj0CAQYFK4EEACIDYgAEzZvVn4CDCuwJSvMWSj5cz3es3mcFDR0HttwW
+1qLFNvicWDEukWVEYmO6gbf9yoWHKS5xcUy4APgHoIYOIvXRdgKam7mAHf7AlF9
ItgKbppbd9/w+kHsOdx1ymgHDB/qo0IwQDAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0T
AQH/BAUwAwEB/zAdBgNVHQ4EFgQUfEKWrt5LSDv6kviejM9ti6lyN5UwCgYIKoZI
zj0EAwMDaAAwZQIwe3lORlCEwkSHRhtFcP9Ymd70/aTSVaYgLXTWNLxBo1BfASdW
tL4ndQavEi51mI38AjEAi/V3bNTIZargCyzuFJ0nN6T5U6VR5CmD1/iQMVtCnwr1
/q4AaOeMSQ+2b1tbFfLn
-----END CERTIFICATE-----"""

proc fromHex(s: string): seq[byte] =
  ## s: even-length hex -> its bytes.
  var
    i: int = 0
  result = newSeq[byte](s.len div 2)
  while i < result.len:
    result[i] = byte(parseHexInt(s[i * 2 .. i * 2 + 1]))
    i = i + 1

proc certOf(text: string): X509Certificate =
  ## text: one PEM certificate -> parsed (the test fails when it does not parse).
  var
    p: PemReadResult = readPemBlock(text, "CERTIFICATE")
    r: X509ReadResult = default(X509ReadResult)
  doAssert p.ok, p.err
  r = parseX509CertificateDer(p.pemBlock.der)
  doAssert r.ok, r.err
  result = r.certificate

suite "ECDSA P-384 verification":
  # {.testKind: tkUnit, covers: "p384Generator|isOnCurve|scalarMulPublic".}
  test "the curve constants hold: G is on the curve and n*G is the point at infinity":
    var
      g: P384AffinePoint = toAffine(p384Generator())
    check isOnCurve(g)
    check bigCmp(g.x, p384Gx) == 0
    check isInfinity(scalarMulPublic(p384N, p384Generator()))
    check not isInfinity(scalarMulPublic(bigFromUint32(2'u32), p384Generator()))

  # {.testKind: tkIntegration, covers: "ecdsaVerifyP384|parseP384PublicKeyPem".}
  test "signatures made by OpenSSL verify, and a changed message or signature does not":
    var
      key: P384PublicKeyResult = parseP384PublicKeyPem(pubPem)
      s384: tuple[ok: bool, sig: EcdsaSignature, err: string] = parseEcdsaSignatureDer(fromHex(sigSha384Hex))
      s256: tuple[ok: bool, sig: EcdsaSignature, err: string] = parseEcdsaSignatureDer(fromHex(sigSha256Hex))
      m: seq[byte] = @(message.toOpenArrayByte(0, message.high))
      changed: seq[byte] = m
      sig: EcdsaSignature = default(EcdsaSignature)
    check key.ok
    check s384.ok
    check s256.ok
    check ecdsaVerifyP384(key.point, m, s384.sig)                        # SHA-384, the usual pairing
    check ecdsaVerifyP384WithDigest(key.point, sha256Hash(m), s256.sig)   # SHA-256 under a P-384 key
    changed[0] = changed[0] xor 1'u8
    check not ecdsaVerifyP384(key.point, changed, s384.sig)
    check not ecdsaVerifyP384(key.point, m, s256.sig)                    # a signature over another digest
    sig = s384.sig
    sig.s = bigAdd(sig.s, bigFromUint32(1'u32))
    check not ecdsaVerifyP384(key.point, m, sig)

  # {.testKind: tkEdgeCase, covers: "ecdsaVerifyP384WithDigest".}
  test "r and s of zero or not below n, a point off the curve, and infinity are refused":
    var
      key: P384PublicKeyResult = parseP384PublicKeyPem(pubPem)
      s384: tuple[ok: bool, sig: EcdsaSignature, err: string] = parseEcdsaSignatureDer(fromHex(sigSha384Hex))
      m: seq[byte] = @(message.toOpenArrayByte(0, message.high))
      sig: EcdsaSignature = s384.sig
      off: P384AffinePoint = key.point
    check ecdsaVerifyP384(key.point, m, sig)
    sig.r = bigZero()
    check not ecdsaVerifyP384(key.point, m, sig)
    sig = s384.sig
    sig.s = bigZero()
    check not ecdsaVerifyP384(key.point, m, sig)
    sig = s384.sig
    sig.r = p384N
    check not ecdsaVerifyP384(key.point, m, sig)
    sig = s384.sig
    sig.s = bigAdd(p384N, bigFromUint32(1'u32))
    check not ecdsaVerifyP384(key.point, m, sig)
    off.y = bigAdd(off.y, bigFromUint32(1'u32))
    check not isOnCurve(off)
    check not ecdsaVerifyP384(off, m, s384.sig)
    off.infinity = true
    check not ecdsaVerifyP384(off, m, s384.sig)

  # {.testKind: tkEdgeCase, covers: "parseP384Spki|decodeUncompressedPoint384".}
  test "a key of another curve, a cut key and a non-canonical point are refused with a reason":
    var
      p256Leaf: X509Certificate = certOf(leafPem)         # a P-256 key
      p384Ye2: X509Certificate = certOf(ye2Pem)           # a P-384 key
      cut: seq[byte] = p384Ye2.publicKeySpki
    check not parseP384Spki(p256Leaf.publicKeySpki).ok
    check parseP384Spki(p256Leaf.publicKeySpki).err.len > 0
    check parseP384Spki(p384Ye2.publicKeySpki).ok
    check not parseP256Spki(p384Ye2.publicKeySpki).ok
    cut.setLen(cut.len - 1)
    check not parseP384Spki(cut).ok
    check not decodeUncompressedPoint384(@[byte 4, 1, 2, 3]).ok
    check not decodeUncompressedPoint384(newSeq[byte](97)).ok            # x = y = 0 is not on the curve

suite "Let's Encrypt's staging chain, offline":
  # {.testKind: tkIntegration, covers: "verifySignatureWithIssuer".}
  test "every hop verifies: P-256 leaf under P-384, P-384 under P-384, P-384 under the root":
    var
      leaf, ye2, rootYe, x2: X509Certificate = default(X509Certificate)
    leaf = certOf(leafPem)
    ye2 = certOf(ye2Pem)
    rootYe = certOf(rootyePem)
    x2 = certOf(x2Pem)
    check verifySignatureWithIssuer(leaf, ye2).ok
    check verifySignatureWithIssuer(ye2, rootYe).ok
    check verifySignatureWithIssuer(rootYe, x2).ok
    check verifySignatureWithIssuer(x2, x2).ok                           # self-signed root
    check not verifySignatureWithIssuer(leaf, rootYe).ok                 # not its issuer
    check not verifySignatureWithIssuer(ye2, leaf).ok

  # {.testKind: tkIntegration, covers: "verifyCertificateChain".}
  test "the chain verifies against ISRG Root X2 alone, for its host name, inside its life":
    var
      trust: TrustStore = initTrustStore()
      r: ChainVerifyResult = default(ChainVerifyResult)
      host: string = "acme-staging-v02.api.letsencrypt.org"
    check addTrustedRoot(trust, certOf(x2Pem)) == ""
    r = verifyCertificateChain(certOf(leafPem), @[certOf(ye2Pem), certOf(rootyePem)],
      trust, timeInsideLeafLife, host)
    check r.ok
    check r.depth == 3
    check not verifyCertificateChain(certOf(leafPem), @[certOf(ye2Pem), certOf(rootyePem)],
      trust, timeInsideLeafLife, "other.example").ok
    check not verifyCertificateChain(certOf(leafPem), @[certOf(ye2Pem), certOf(rootyePem)],
      trust, 1_900_000_000'i64, host).ok                                # after the leaf ended
    check not verifyCertificateChain(certOf(leafPem), @[certOf(ye2Pem)],
      trust, timeInsideLeafLife, host).ok                               # the root's link is missing
    check not verifyCertificateChain(certOf(leafPem), @[certOf(ye2Pem), certOf(rootyePem)],
      initTrustStore(), timeInsideLeafLife, host).ok                    # no anchor at all
