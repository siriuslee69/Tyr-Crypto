## Saber, larger sets <- Tyr's own rank-8 (saber8) and rank-16 (saber16)
##
## These sets are not in the SABER submission, so no outside test values exist.
## What holds them down instead:
##
##   what is checked                                          test
##   -------------------------------------------------------  ------------------
##   both ends get the same secret, in the promised sizes     round trip
##   a changed byte (and all-0xFF) gives another secret       tamper
##   wrong sizes are refused                                  boundary
##   a fixed seed gives the bytes it gave on 2026-12-24       pinned
##   ranks above -d:saberMaxRank are refused before indexing  rank cap

import std/[strutils, unittest]

import runePragmas
import ../../src/tyr/kems/saber as custom_saber
import ../../src/tyr/hashes/sha256

const
  largeSets = [custom_saber.saber8, custom_saber.saber16]
  pinned: array[custom_saber.saber8 .. custom_saber.saber16, string] = [
    "14a65a51c4c9e8fdcf70e7f58f2ae27cce01c50e5414f78d0f47d49b2670ace9",
    "e8c2e723ec7c710789a106417ca6bd7198ef2b692357a5c8d4cdb9f9f2a7e50a"]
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

proc fixedRun(v: custom_saber.SaberVariant): tuple[kp: custom_saber.SaberTyrKeypair,
    env: custom_saber.SaberTyrCipher] {.role: orchestrator.} =
  ## v: one set, run with fixed randomness.
  result.kp = custom_saber.saberTyrKeypairDerand(v, filled(48, 41))
  result.env = custom_saber.saberTyrEncapsDerand(v, result.kp.publicKey, filled(48, 109))

suite "saber, larger sets":
  # {.testKind: tkUnit, covers: "saberTyrKeypairDerand|saberTyrEncapsDerand|saberTyrDecaps".}
  test "both ends get the same secret, in the promised sizes":
    for v in largeSets:
      if not custom_saber.saberVariantBuilt(v):
        continue
      var
        p: custom_saber.SaberParams = params(v)
        r = fixedRun(v)
      checkpoint(p.name)
      check custom_saber.saberTyrDecaps(v, r.kp.secretKey, r.env.ciphertext) ==
        r.env.sharedSecret
      check r.kp.publicKey.len == p.publicKeyBytes
      check r.kp.secretKey.len == p.secretKeyBytes
      check r.env.ciphertext.len == p.ciphertextBytes
      check r.env.sharedSecret.len == 32

  # {.testKind: tkEdgeCase, covers: "saberTyrDecaps".}
  test "a changed or hostile ciphertext gives deterministic implicit rejection":
    for v in largeSets:
      if not custom_saber.saberVariantBuilt(v):
        continue
      var
        p: custom_saber.SaberParams = params(v)
        r = fixedRun(v)
        bad: seq[byte] = @[]
        allFf: seq[byte] = newSeq[byte](p.ciphertextBytes)
        ss0: seq[byte] = @[]
        ss1: seq[byte] = @[]
      for at in [0, p.ciphertextBytes div 2, p.ciphertextBytes - 1]:
        bad = r.env.ciphertext
        bad[at] = bad[at] xor 1'u8
        ss0 = custom_saber.saberTyrDecaps(v, r.kp.secretKey, bad)
        ss1 = custom_saber.saberTyrDecaps(v, r.kp.secretKey, bad)
        check ss0 == ss1
        check ss0 != r.env.sharedSecret
      for i in 0 ..< allFf.len:
        allFf[i] = 0xff'u8
      ss0 = custom_saber.saberTyrDecaps(v, r.kp.secretKey, allFf)
      ss1 = custom_saber.saberTyrDecaps(v, r.kp.secretKey, allFf)
      check ss0 == ss1
      check ss0 != r.env.sharedSecret
      expect ValueError:
        discard custom_saber.saberTyrDecaps(v, r.kp.secretKey,
          newSeq[byte](p.ciphertextBytes - 1))

  # {.testKind: tkRegression, covers: "saberTyrKeypairDerand|saberTyrEncapsDerand", pins: "the bytes of Tyr's own Saber sets"}
  test "a fixed seed gives the bytes it gave on 2026-12-24":
    for v in largeSets:
      if not custom_saber.saberVariantBuilt(v):
        continue
      var
        r = fixedRun(v)
        f: string = fingerprint(r.kp.publicKey & r.env.ciphertext & r.env.sharedSecret)
      checkpoint(params(v).name & " " & f)
      check f == pinned[v]

  # {.testKind: tkEdgeCase, covers: "saberVariantBuilt|requireSaberRank".}
  test "ranks above -d:saberMaxRank are refused and large sets are outside saberStandard":
    check custom_saber.saber8 notin custom_saber.saberStandard
    check custom_saber.saber16 notin custom_saber.saberStandard
    check custom_saber.saberVariantBuilt(custom_saber.saber8) ==
      (custom_saber.saberMaxRank >= 8)
    check custom_saber.saberVariantBuilt(custom_saber.saber16) ==
      (custom_saber.saberMaxRank >= 16)
    when custom_saber.saberMaxRank < 8:
      expect ValueError:
        discard custom_saber.saberTyrKeypair(custom_saber.saber8)
    when custom_saber.saberMaxRank < 16:
      expect ValueError:
        discard custom_saber.saberTyrKeypair(custom_saber.saber16)
