## ---------------------------------------------------------------------
## EC Private Key <- make a P-256 key and write it as a file Torii can load
## ---------------------------------------------------------------------
##
## A certificate authority signs a CERTIFICATE for a key we made; the key stays
## with us. This module makes the P-256 scalar and writes it in the SEC 1 form
## (`-----BEGIN EC PRIVATE KEY-----`), which Torii's TLS loader and OpenSSL read:
##
##   ECPrivateKey ::= SEQUENCE {
##     version        INTEGER 1,
##     privateKey     OCTET STRING  (the 32-byte scalar),
##     parameters [0] OBJECT IDENTIFIER prime256v1,
##     publicKey  [1] BIT STRING    (04 || x || y)  }
##
## The scalar is drawn from the operating system's randomness; a draw that is
## 0 or not below the group order is thrown away and drawn again.

import ./[der_write, oid, pem_write]
import ../helpers/[bigint, random]
import ../signatures/ecdsa_p256
import runePragmas

proc p256RandomScalar*(): BigInt {.role: dataFetcher.} =
  ## -> a private scalar in 1 .. n-1, uniformly (rejection sampling).
  var
    b: seq[uint8] = @[]
  result = bigZero()
  while bigIsZero(result) or bigCmp(result, p256N) >= 0:
    b = cryptoRandomBytes(p256FieldBytes)
    result = bigFromBytesBe(b)

proc encodeEcPrivateKeySec1*(d: BigInt): seq[byte] {.role: dataWriter.} =
  ## d: a private scalar in 1 .. n-1 -> the SEC 1 `ECPrivateKey` bytes.
  var
    pub: P256AffinePoint = p256PublicFromScalar(d)
  result = derSequence([
    derSmallInteger(1),
    derOctetString(bigToBytesBe(d, p256FieldBytes)),
    derContext(0, true, derOid(oidPrime256v1)),
    derContext(1, true, derBitString(encodeUncompressedPoint(pub)))])

proc encodeEcPrivateKeyPem*(d: BigInt): string {.role: dataWriter.} =
  ## d: a private scalar -> the PEM text of its SEC 1 form.
  result = encodePemBlock("EC PRIVATE KEY", encodeEcPrivateKeySec1(d))
