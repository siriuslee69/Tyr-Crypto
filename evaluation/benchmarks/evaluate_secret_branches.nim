## ---------------------------------------------------------------------------
## | Secret Branches <- does any `if`, or any memory address, see a secret?   |
## ---------------------------------------------------------------------------
##
## A secret leaks through time in two ways: the program takes another path
## because of it (an `if`), or it reads another place in memory because of it
## (a table index). This program finds both, without measuring any time.
##
## How
## ---
## Valgrind is a program that runs another program and watches every single
## step. It can be told "these bytes were never filled in", and it then reports
## every `if` and every address that depends on them, however far they were
## added, multiplied and mixed. We tell it that about the SECRET bytes:
##
##   secret key bytes --mark--> the real routine runs --> report: file, line
##                                                        of every `if` or
##                                                        address they reached
##
## It watches the finished machine code, so an `if` that only the compiler put
## there is found as well. That is why both gcc and clang are worth a run.
##
## How to run it
## -------------
##   nimble evaluate_secret_branches
##
## Valgrind is fetched by nix for that one run; nothing is installed. Built with
## -d:danger: in other builds Nim adds its own overflow and range checks, which
## read secret numbers too but always go the same way. The first
## section is a control with a planted leak, and must always be reported.
##
## Reports that are expected (each one is a fact the routine may show):
##
##   where                                what shows
##   -----------------------------------  ------------------------------------
##   p256: p256ScalarInRange, inRange     that the caller's key is a valid key
##   p256: nextNonce                      that a nonce candidate was thrown
##                                        away (once in 2^32), not the nonce
##                                        that is used
##   hqc:  generateRandomSupportKey       how MANY draws were thrown away, not
##                                        which positions were kept; the
##                                        reference implementation shows more
##   bike: parseSecretKey,                that a stored key is well formed
##         requireCanonicalRawPoly
##   bike: rotrSmall (gcc only)           nothing. Valgrind reports every shift of
##                                        a whole vector by a secret distance;
##                                        it takes the same time for all of them
##   p256: trySignWithNonce, trimBig      the finished signature, which is public

import std/os
import tyr/kems/[hqc, bike]
import tyr/kems/hqc/code
import tyr/kems/hqc/util
import tyr/signatures/ecdsa_p256

{.emit: """/*INCLUDESECTION*/
#include <valgrind/memcheck.h>
""".}

proc markSecret(A: var openArray[byte]) =
  ## A: bytes to call secret from here on.
  var
    p: pointer = addr A[0]
    n: csize_t = csize_t(A.len)
  {.emit: ["VALGRIND_MAKE_MEM_UNDEFINED(", p, ", ", n, ");"].}

proc markPublic(A: var openArray[byte]) =
  ## A: bytes that may be looked at again.
  var
    p: pointer = addr A[0]
    n: csize_t = csize_t(A.len)
  {.emit: ["VALGRIND_MAKE_MEM_DEFINED(", p, ", ", n, ");"].}

proc secretBits(A: openArray[byte]): bool =
  ## A: bytes to look at -> true when any of them is still marked secret.
  var
    p: pointer = unsafeAddr A[0]
    n: csize_t = csize_t(A.len)
    r: culong = 0
  {.emit: [r, " = VALGRIND_CHECK_MEM_IS_DEFINED(", p, ", ", n, ");"].}
  result = r != 0

proc say(s: string) =
  ## s: a heading, printed between valgrind's own lines.
  stderr.writeLine("@@ " & s)

proc pattern(n, start: int): seq[byte] =
  ## n/start: that many bytes counting up in sevens.
  result = newSeq[byte](n)
  for i in 0 ..< n:
    result[i] = byte((start + i * 7) and 255)

proc runControl() =
  ## A planted `if` and a planted table read. Both MUST be reported.
  var
    s: seq[byte] = pattern(4, 3)
    T: seq[byte] = pattern(256, 1)
  markSecret(s)
  say("control: two reports must follow")
  if s[1] == 9'u8:
    stderr.write("")
  T[0] = T[int(s[2])]

proc runP256() =
  var
    d: P256Scalar = default(P256Scalar)
    peer: P256AffinePoint = default(P256AffinePoint)
    other: P256Scalar = default(P256Scalar)
    A: tuple[ok: bool, secret: seq[byte]] = (ok: false, secret: @[])
    R: EcdsaSignResult = default(EcdsaSignResult)
  for i in 0 ..< 32:
    d[i] = byte(i * 5 + 3)
    other[i] = byte(i * 3 + 9)
  peer = p256PublicFromScalar(other)
  markSecret(d)
  say("p256 ecdh")
  A = p256Ecdh(d, peer)
  say("p256 ecdh result is still marked: " & $secretBits(A.secret))
  say("p256 sign")
  R = ecdsaSignP256(d, pattern(3, 1))

proc runHqcCode(v: HqcVariant) =
  ## v: the parameter set. The error correcting code by itself, with damage,
  ## so that every branch-free repair step has real work to do.
  var
    p: HqcParams = params(v)
    m: seq[byte] = pattern(p.messageBytes, 5)
    back: seq[byte] = newSeq[byte](p.messageBytes)
    em: HqcVec = newHqcVec(p.vecN1n2Words)
  markSecret(m)
  say("hqc code " & p.name)
  codeEncode(em, m, p, genPoly(v))
  for i in 0 ..< em.len div 3:
    em[i * 3] = em[i * 3] xor 0x8421_1248_f00f_1357'u64
  codeDecode(back, em, p)
  say("hqc code " & p.name & " result is still marked: " & $secretBits(back))
  markPublic(back)
  markPublic(m)
  doAssert back == m

proc runHqc(v: HqcVariant) =
  ## v: the parameter set. Decapsulation of a good and of a damaged
  ## ciphertext, then encapsulation with a secret message.
  var
    p: HqcParams = params(v)
    K: HqcTyrKeypair = hqcTyrKeypairDerand(v, pattern(32, 9))
    r: seq[byte] = pattern(p.encapsRandomBytes, 77)
    env: HqcTyrCipher = hqcTyrEncapsDerand(v, K.publicKey, r)
    s: seq[byte] = @[]
  markSecret(K.secretKey)
  say("hqc decaps " & p.name)
  s = hqcTyrDecaps(v, K.secretKey, env.ciphertext)
  say("hqc decaps " & p.name & " result is still marked: " & $secretBits(s))
  markPublic(s)
  doAssert s == env.sharedSecret
  env.ciphertext[7] = env.ciphertext[7] xor 1'u8
  s = hqcTyrDecaps(v, K.secretKey, env.ciphertext)
  markSecret(r.toOpenArray(0, p.messageBytes - 1))
  say("hqc encaps " & p.name)
  env = hqcTyrEncapsDerand(v, K.publicKey, r)

proc runBike() =
  var
    K: BikeTyrKeypair = bikeTyrKeypair(bikeL1, pattern(64, 9))
    env: BikeTyrCipher = bikeTyrEncaps(bikeL1, K.publicKey, pattern(64, 5))
    s: seq[byte] = @[]
  markSecret(K.secretKey)
  say("bike decaps")
  s = bikeTyrDecaps(bikeL1, K.secretKey, env.ciphertext)
  say("bike decaps result is still marked: " & $secretBits(s))
  markPublic(s)
  doAssert s == env.sharedSecret

when isMainModule:
  case (if paramCount() > 0: paramStr(1) else: "")
  of "control": runControl()
  of "p256": runP256()
  of "hqccode":
    for v in HqcVariant:
      runHqcCode(v)
  of "hqc1": runHqc(hqc1)
  of "hqc3": runHqc(hqc3)
  of "hqc5": runHqc(hqc5)
  of "bike": runBike()
  else: quit("which part? control p256 hqccode hqc1 hqc3 hqc5 bike")
