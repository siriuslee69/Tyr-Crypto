## ---------------------------------------------------------------------
## CSR <- the certificate request a certificate authority asks for (PKCS#10)
## ---------------------------------------------------------------------
##
## To get a certificate we send the names we want and our PUBLIC key, signed
## with our PRIVATE key (so the authority knows we hold it):
##
##   CertificationRequest ::= SEQUENCE {
##     info SEQUENCE {
##       version INTEGER 0,
##       subject Name           (the first name as CN, when it fits 64 bytes),
##       SubjectPublicKeyInfo   (id-ecPublicKey, prime256v1, 04 || x || y),
##       [0] attributes: extensionRequest { subjectAltName { dNSName ... } } },
##     signatureAlgorithm  ecdsa-with-SHA256,
##     signature           BIT STRING (a DER Ecdsa-Sig-Value over `info`) }
##
## The names are what matters to the authority: they are in the SAN extension.
## Only plain host names are accepted here (no wildcard: those need a different
## proof of ownership than the file-on-port-80 one Torii answers).

import std/strutils
import ./[der_write, oid]
import ../helpers/bigint
import ../signatures/ecdsa_p256
import runePragmas

const
  oidCommonName = "2.5.4.3"
  oidExtensionRequest = "1.2.840.113549.1.9.14"
  oidSubjectAltName = "2.5.29.17"
  maxCsrNames* = 100
    ## Let's Encrypt takes up to 100 names in one certificate.

type
  CsrResult* {.role: truthBuilder.} = object
    ok*: bool
    der*: seq[byte]
    err*: string

proc isCsrName*(n: string): bool {.role: sanitizer.} =
  ## n: a name from the caller -> true for a plain host name: 1 to 253 bytes of
  ## a-z, 0-9, "-" and ".", labels of 1 to 63 that do not start or end with "-".
  var
    label: int = 0
  if n.len == 0 or n.len > 253 or n[0] == '.' or n[^1] == '.':
    return false
  for ch in n:
    if ch == '.':
      if label == 0 or label > 63:
        return false
      label = 0
    elif ch in {'a' .. 'z', '0' .. '9', '-'}:
      label = label + 1
    else:
      return false
  result = label > 0 and label <= 63

proc namesProblem(names: seq[string]): string {.role: sanitizer.} =
  ## names -> "" when the list may go into a request, else why not.
  if names.len == 0 or names.len > maxCsrNames:
    return "a request needs 1 to " & $maxCsrNames & " names"
  for i in 0 ..< names.len:
    if not isCsrName(names[i]):
      return "'" & names[i] & "' is not a plain lower-case host name"
    if names[i] in names[0 ..< i]:
      return "the name " & names[i] & " is listed twice"

proc subjectName(cn: string): seq[byte] {.role: dataWriter.} =
  ## cn: the first name -> the subject: CN=<name>, or an empty subject when the
  ## name is longer than the 64 bytes a CN may hold (the authority reads the
  ## SAN, not the subject).
  if cn.len > 64:
    return derSequence([])
  result = derSequence([derSet([derSequence([derOid(oidCommonName),
    derUtf8(cn)])])])

proc altNames(names: seq[string]): seq[byte] {.role: dataWriter.} =
  ## names -> the attribute that asks for them: extensionRequest holding
  ## subjectAltName with one dNSName ([2], implicit IA5String) per name.
  var
    general: seq[seq[byte]] = @[]
    ext: seq[byte] = @[]
  for n in names:
    general.add(derTlv(0x82'u8, n.toOpenArrayByte(0, n.high)))
  ext = derSequence([derOid(oidSubjectAltName),
    derOctetString(derSequence(general))])
  result = derSequence([derOid(oidExtensionRequest),
    derSet([derSequence([ext])])])

proc buildCsrP256*(names: seq[string]; d: BigInt): CsrResult {.
    role: truthBuilder.} =
  ## names/d: the host names to ask for and the private scalar of the key the
  ## certificate is for -> the request as DER bytes, signed.
  var
    pub: P256AffinePoint = default(P256AffinePoint)
    info, spki: seq[byte] = @[]
    signed: EcdsaSignResult = default(EcdsaSignResult)
  result = CsrResult(ok: false, der: @[], err: namesProblem(names))
  if result.err.len > 0:
    return
  if bigIsZero(d) or bigCmp(d, p256N) >= 0:
    result.err = "the private scalar is out of range"
    return
  pub = p256PublicFromScalar(d)
  spki = derSequence([derSequence([derOid(oidEcPublicKey),
    derOid(oidPrime256v1)]), derBitString(encodeUncompressedPoint(pub))])
  info = derSequence([derSmallInteger(0), subjectName(names[0]), spki,
    derContext(0, true, altNames(names))])
  signed = ecdsaSignP256(d, info)
  if not signed.ok:
    result.err = signed.err
    return
  result.der = derSequence([info, derSequence([derOid(oidEcdsaWithSha256)]),
    derBitString(encodeEcdsaSignatureDer(signed.signature))])
  result.ok = true
