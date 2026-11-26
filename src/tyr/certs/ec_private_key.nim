## ---------------------------------------------------------------------
## EC Private Key <- make a P-256 key, write it as a file, read such a file back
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
##
## `parseEcPrivateKeyPem` is the way back: a saved key (an ACME account key, a
## server key) is read into the scalar again, and refused unless it is 32 bytes
## in 1 .. n-1.

import ./[der, der_write, oid, pem, pem_write]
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

proc parseEcPrivateKeySec1*(A: openArray[byte]): tuple[ok: bool,
    scalar: seq[byte], err: string] {.role: parser.} =
  ## A: DER of a SEC 1 `ECPrivateKey`: SEQUENCE { 1, OCTET STRING scalar, ... }
  ## -> the scalar bytes. Only the shape is read; whether the scalar belongs to
  ## the curve is `parseEcPrivateKeyPem`'s question (P-256 wants 32 bytes).
  var
    R: DerReadResult = readDerElement(A, 0)
    C: tuple[ok: bool, children: seq[DerElement], err: string] = (false, @[], "")
  if not R.ok or R.element.endOffset != A.len:
    result.err = "the EC private key is not one DER block"
    return
  result.err = requireDerShape(R.element, dcUniversal, derTagSequence, true)
  if result.err.len > 0:
    return
  C = readDerChildren(A, R.element)
  if not C.ok or C.children.len < 2:
    result.err = "the EC private key has too few fields"
    return
  result.err = requireDerShape(C.children[1], dcUniversal, derTagOctetString, false)
  if result.err.len > 0:
    return
  result.scalar = derContent(A, C.children[1])
  result.ok = true

proc parseEcPrivateKeyPem*(s: string): tuple[ok: bool, d: BigInt, err: string] {.
    role: parser.} =
  ## s: the text of an `EC PRIVATE KEY` file (what `encodeEcPrivateKeyPem`
  ## writes) -> the P-256 private scalar; not ok when the block is missing,
  ## damaged, or its scalar is not 32 bytes in 1 .. n-1.
  var
    p: PemReadResult = readPemBlock(s, "EC PRIVATE KEY")
    k: tuple[ok: bool, scalar: seq[byte], err: string] = (false, @[], "")
  result = (false, bigZero(), "")
  if not p.ok:
    result.err = p.err
    return
  k = parseEcPrivateKeySec1(p.pemBlock.der)
  if not k.ok:
    result.err = k.err
    return
  if k.scalar.len != p256FieldBytes:
    result.err = "the key is not a P-256 key (its scalar is not 32 bytes)"
    return
  result.d = bigFromBytesBe(k.scalar)
  if bigIsZero(result.d) or bigCmp(result.d, p256N) >= 0:
    result.err = "the key's scalar is outside 1 .. n-1"
    result.d = bigZero()
    return
  result.ok = true
