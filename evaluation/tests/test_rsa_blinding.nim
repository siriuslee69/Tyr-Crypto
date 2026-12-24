## ---------------------------------------------------------------------------
## RSA signing with blinding <- does the random detour end at the right place?
## ---------------------------------------------------------------------------
##
## The signer multiplies its input by a random number and takes that number out
## again at the end. If any step were wrong the signature would be garbage, so:
##
##   1  RSA PKCS#1 v1.5 has exactly ONE right signature per message: signing the
##      same message many times, with new random numbers each time, must give
##      the same bytes, and the bytes OpenSSL gives;
##   2  a key without its factors (no CRT) must agree with the same key with them;
##   3  a damaged key must be refused, never answered with a wrong signature.

import std/[os, osproc, unittest]

import ../../src/tyr/helpers/bigint
import ../../src/tyr/certs/rsa

var
  dir: string = getTempDir() / ("tyr_rsa_test_" & $getCurrentProcessId())

proc openssl(args: string): bool =
  ## args: an openssl command line -> whether it said yes.
  result = execCmdEx("openssl " & args).exitCode == 0

proc bytesOfFile(p: string): seq[byte] =
  result = @(readFile(p).toOpenArrayByte(0, int(getFileSize(p)) - 1))

suite "RSA blinding":
  # {.testKind: tkIntegration, covers: "rsaSignPkcs1v15Sha256|rsaSignPssSha256", pins: "unblinded secret power".}
  test "the signature is OpenSSL's, every time, with and without the factors":
    if findExe("openssl").len == 0:
      skip()
    else:
      var
        key: RsaPrivateKeyResult = default(RsaPrivateKeyResult)
        slow: RsaPrivateKey = default(RsaPrivateKey)
        pub: RsaPublicKey = default(RsaPublicKey)
        msg: seq[byte] = @[byte 1, 2, 3, 4, 5]
        want: seq[byte] = @[]
        r: RsaSignResult = default(RsaSignResult)
      createDir(dir)
      writeFile(dir / "m", msg)
      check openssl("genrsa -traditional -out " & quoteShell(dir / "k.pem") & " 2048")
      check openssl("rsa -traditional -outform DER -in " & quoteShell(dir / "k.pem") & " -out " & quoteShell(dir / "k.der"))
      check openssl("dgst -sha256 -sign " & quoteShell(dir / "k.pem") & " -out " & quoteShell(dir / "s") &
        " " & quoteShell(dir / "m"))
      want = bytesOfFile(dir / "s")
      key = parseRsaPkcs1PrivateKey(bytesOfFile(dir / "k.der"))
      check key.ok and key.key.hasCrt
      for i in 0 ..< 12:
        r = rsaSignPkcs1v15Sha256(key.key, msg)
        check r.ok and r.signature == want
      slow = key.key
      slow.hasCrt = false
      check rsaSignPkcs1v15Sha256(slow, msg).signature == want
      pub = RsaPublicKey(n: key.key.n, e: key.key.e, bits: key.key.bits)
      for i in 0 ..< 4:
        r = rsaSignPssSha256(key.key, msg)
        check r.ok and rsaVerifyPssSha256(pub, msg, r.signature)
      # one wrong bit in dp: no signature at all, a wrong one would reveal p
      slow = key.key
      slow.dp = bigAdd(slow.dp, bigFromUint32(1))
      check not rsaSignPkcs1v15Sha256(slow, msg).ok
      removeDir(dir)
