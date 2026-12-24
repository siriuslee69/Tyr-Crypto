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

import std/[strutils, unittest]

import runePragmas
import ../../src/tyr/kems/frodo as custom_frodo
import ../../src/tyr/hashes/sha256

const
  largeSets = [custom_frodo.frodo2688aes, custom_frodo.frodo2688shake,
    custom_frodo.frodo5376aes, custom_frodo.frodo5376shake,
    custom_frodo.frodo2688s512aes, custom_frodo.frodo2688s512shake,
    custom_frodo.frodo5376s512aes, custom_frodo.frodo5376s512shake]
  pinned: array[custom_frodo.frodo2688aes .. custom_frodo.frodo5376s512shake, string] = [
    "36a93fc022f6f63314bc27255d43431a554eaee8a07994f8b51b206c805beb7a",
    "268241e25b6a6c767f46edd753ef6d57f76c3c64f00004606960d48aabf30f7d",
    "acc575b85cd1b7136d522f35715542f15f8d0c4c3d24689a462074d76f8c6ac9",
    "3f2c042d6a9b7d9da96f976078ea90f213aab008370c13908a2e64b05e8fe49d",
    "2892e1982f657c5936bfaf212ecb1890d95bf182adb3de5729fafc9645b2be2e",
    "9ad8cf5c09cc802ea5322e64604168fc230fb95eff7a6584abd72139beff9a78",
    "72aaca4b88ccefdabc3b655773c30815e30eb232f4c6a45e3965a26922d45fb4",
    "02cc3d962f295b2fb833e45b3016d35f715a2ed702de0df418029ab0a43648ea"]
    ## SHA-256 of pk | ct | ss for the seeds of `fixedRun`, taken on 2026-12-24.

proc filled(n, base: int): seq[byte] {.role: helper.} =
  ## n/base: n bytes counting up from base.
  result = newSeq[byte](n)
  for i in 0 ..< n:
    result[i] = byte((base + i) mod 256)

proc fingerprint(A: openArray[byte]): string {.role: helper.} =
  ## A: bytes -> their SHA-256, as lowercase hex.
  for b in sha256Hash(A):
    result.add(toHex(b, 2).toLowerAscii())

proc fixedRun(v: custom_frodo.FrodoVariant): tuple[kp: custom_frodo.FrodoTyrKeypair,
    env: custom_frodo.FrodoTyrCipher] {.role: orchestrator.} =
  ## v: one set, run with fixed randomness.
  var
    p: custom_frodo.FrodoParams = params(v)
  result.kp = custom_frodo.frodoTyrKeypairDerand(v, filled(p.keypairRandomBytes, 29))
  result.env = custom_frodo.frodoTyrEncapsDerand(v, result.kp.publicKey,
    filled(p.encapsRandomBytes, 93))

suite "frodo, larger sets":
  # {.testKind: tkUnit, covers: "frodoTyrKeypairDerand|frodoTyrEncapsDerand|frodoTyrDecaps".}
  test "both ends get the same secret, in the promised sizes":
    for v in largeSets:
      var
        p: custom_frodo.FrodoParams = params(v)
        r = fixedRun(v)
      checkpoint(p.name)
      check custom_frodo.frodoTyrDecaps(v, r.kp.secretKey, r.env.ciphertext) ==
        r.env.sharedSecret
      check r.kp.publicKey.len == p.publicKeyBytes
      check r.kp.secretKey.len == p.secretKeyBytes
      check r.env.ciphertext.len == p.ciphertextBytes
      check r.env.sharedSecret.len == p.sharedSecretBytes

  # {.testKind: tkEdgeCase, covers: "frodoTyrDecaps".}
  test "a changed ciphertext gives another secret, not an error":
    for v in [custom_frodo.frodo2688aes, custom_frodo.frodo5376shake,
              custom_frodo.frodo2688s512aes, custom_frodo.frodo5376s512shake]:
      var
        r = fixedRun(v)
        bad: seq[byte] = r.env.ciphertext
      for at in [0, bad.len div 2, bad.len - 1]:
        bad = r.env.ciphertext
        bad[at] = bad[at] xor 1'u8
        check custom_frodo.frodoTyrDecaps(v, r.kp.secretKey, bad) != r.env.sharedSecret
      for i in 0 ..< bad.len:
        bad[i] = 0xff'u8
      check custom_frodo.frodoTyrDecaps(v, r.kp.secretKey, bad) != r.env.sharedSecret

  # {.testKind: tkRegression, covers: "frodoTyrKeypairDerand|frodoTyrEncapsDerand", pins: "the bytes of Tyr's own Frodo sets"}
  test "a fixed seed gives the bytes it gave on 2026-12-24":
    for v in largeSets:
      var
        r = fixedRun(v)
        f: string = fingerprint(r.kp.publicKey & r.env.ciphertext & r.env.sharedSecret)
      checkpoint(params(v).name & " " & f)
      check f == pinned[v]

  # {.testKind: tkUnit, covers: "frodoParamsTable".}
  test "the noise tables are the ones tools/kem_params.nim chose":
    check params(custom_frodo.frodo2688aes).cdfTable[0 .. 5] ==
      [10893'u16, 26289, 31722, 32679, 32763, 32767]
    check params(custom_frodo.frodo5376shake).cdfTable[0 .. 4] ==
      [13072'u16, 28929, 32468, 32758, 32767]
    check params(custom_frodo.frodo2688s512aes).cdfTable[0 .. 9] ==
      [6535'u16, 18072, 26001, 30245, 32014, 32588, 32733, 32762, 32766, 32767]
    check params(custom_frodo.frodo5376s512shake).cdfTable[0 .. 7] ==
      [8169'u16, 21611, 29092, 31910, 32628, 32751, 32766, 32767]
    check params(custom_frodo.frodo2688s512aes).sharedSecretBytes == 64
    check params(custom_frodo.frodo5376s512shake).sharedSecretBytes == 64
    check custom_frodo.frodo2688aes notin custom_frodo.frodoStandard
    check custom_frodo.frodo2688s512aes notin custom_frodo.frodoStandard
