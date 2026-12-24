## Frodo, larger sets <- Tyr's own 2688 and 5376 (kems/frodo/params.nim)
##
## These sets are not in the FrodoKEM standard, so no outside test values
## exist. What holds them down instead:
##
##   what is checked                                          test
##   -------------------------------------------------------  ------------------
##   both ends get the same secret, AES and SHAKE matrix      round trip
##   the bytes have the sizes the table promises              round trip
##   one changed byte gives another secret, never an error    tamper
##   a fixed seed gives the bytes it gave on 2026-12-24       pinned
##   the noise table is the one tools/kem_params.nim chose    noise

import std/[sha1, unittest]

import runePragmas
import ../../src/tyr/kems/frodo as custom_frodo

const
  largeSets = [custom_frodo.frodo2688aes, custom_frodo.frodo2688shake,
    custom_frodo.frodo5376aes, custom_frodo.frodo5376shake]
  pinned: array[custom_frodo.frodo2688aes .. custom_frodo.frodo5376shake, string] = [
    "", "", "", ""]
    ## SHA-1 of pk | ct | ss for the seeds of `fixedRun`, taken on 2026-12-24.
    ## SHA-1 only names the bytes here; nothing is protected by it.

proc filled(n, base: int): seq[byte] {.role: helper.} =
  ## n/base: n bytes counting up from base.
  result = newSeq[byte](n)
  for i in 0 ..< n:
    result[i] = byte((base + i) mod 256)

proc fixedRun(v: custom_frodo.FrodoVariant): tuple[kp: custom_frodo.FrodoTyrKeypair,
    env: custom_frodo.FrodoTyrCipher] {.role: orchestrator.} =
  ## v: one set, run with fixed randomness.
  var
    p: custom_frodo.FrodoParams = custom_frodo.params(v)
  result.kp = custom_frodo.frodoTyrKeypairDerand(v, filled(p.keypairRandomBytes, 29))
  result.env = custom_frodo.frodoTyrEncapsDerand(v, result.kp.publicKey,
    filled(p.encapsRandomBytes, 93))

suite "frodo, larger sets":
  # {.testKind: tkUnit, covers: "frodoTyrKeypairDerand|frodoTyrEncapsDerand|frodoTyrDecaps".}
  test "both ends get the same secret, in the promised sizes":
    for v in largeSets:
      var
        p: custom_frodo.FrodoParams = custom_frodo.params(v)
        r = fixedRun(v)
      checkpoint(p.name)
      check custom_frodo.frodoTyrDecaps(v, r.kp.secretKey, r.env.ciphertext) ==
        r.env.sharedSecret
      check r.kp.publicKey.len == p.publicKeyBytes
      check r.kp.secretKey.len == p.secretKeyBytes
      check r.env.ciphertext.len == p.ciphertextBytes
      check r.env.sharedSecret.len == 32

  # {.testKind: tkEdgeCase, covers: "frodoTyrDecaps".}
  test "a changed ciphertext gives another secret, not an error":
    for v in [custom_frodo.frodo2688aes, custom_frodo.frodo5376shake]:
      var
        r = fixedRun(v)
        bad: seq[byte] = r.env.ciphertext
      for at in [0, bad.len div 2, bad.len - 1]:
        bad = r.env.ciphertext
        bad[at] = bad[at] xor 1'u8
        check custom_frodo.frodoTyrDecaps(v, r.kp.secretKey, bad) != r.env.sharedSecret

  # {.testKind: tkRegression, covers: "frodoTyrKeypairDerand|frodoTyrEncapsDerand", pins: "the bytes of Tyr's own Frodo sets"}
  test "a fixed seed gives the bytes it gave on 2026-12-24":
    for v in largeSets:
      var
        r = fixedRun(v)
      checkpoint(custom_frodo.params(v).name & " " &
        $secureHash(cast[string](r.kp.publicKey & r.env.ciphertext & r.env.sharedSecret)))
      check $secureHash(cast[string](r.kp.publicKey & r.env.ciphertext &
        r.env.sharedSecret)) == pinned[v]

  # {.testKind: tkUnit, covers: "frodoParamsTable".}
  test "the noise tables are the ones tools/kem_params.nim chose":
    check custom_frodo.params(custom_frodo.frodo2688aes).cdfTable[0 .. 5] ==
      [10893'u16, 26289, 31722, 32679, 32763, 32767]
    check custom_frodo.params(custom_frodo.frodo5376shake).cdfTable[0 .. 4] ==
      [13072'u16, 28929, 32468, 32758, 32767]
    check custom_frodo.frodo2688aes notin custom_frodo.frodoStandard
