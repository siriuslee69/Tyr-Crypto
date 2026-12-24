## ML-KEM, larger sets <- Tyr's own rank-8 (mlkem2048) and rank-16 (mlkem4096)
##
## These sets are not in FIPS 203, so no outside test values exist.
## What holds them down instead:
##
##   what is checked                                          test
##   -------------------------------------------------------  ------------------
##   both ends get the same secret, in the promised sizes     round trip
##   a changed byte (and all-0xFF) gives another secret       tamper
##   wrong sizes and unreduced public keys are refused        boundary
##   a fixed seed gives the bytes it gave on 2026-12-24       pinned
##   ranks above -d:mlkemMaxK are refused before array access rank cap

import std/[strutils, unittest]

import runePragmas
import ../../src/tyr/kems/mlkem as custom_mlkem
import ../../src/tyr/hashes/sha256

const
  largeSets = [custom_mlkem.mlkem2048, custom_mlkem.mlkem4096]
  pinned: array[custom_mlkem.mlkem2048 .. custom_mlkem.mlkem4096, string] = [
    "b6d0f56f41869fa2046d2c5247af88a4be921f30b07a73b90aa010d5972674b7",
    "77402c41078f46f77373176d79407062ea46e47a6329d981f8b7e2e665089b83"]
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

proc fixedRun(v: custom_mlkem.MlKemVariant): tuple[kp: custom_mlkem.MlKemTyrKeypair,
    env: custom_mlkem.MlKemTyrCipher] {.role: orchestrator.} =
  ## v: one set, run with fixed randomness.
  result.kp = custom_mlkem.mlkemTyrKeypairDerand(v, filled(64, 37))
  result.env = custom_mlkem.mlkemTyrEncaps(v, result.kp.publicKey, filled(32, 101))

suite "mlkem, larger sets":
  # {.testKind: tkUnit, covers: "mlkemTyrKeypairDerand|mlkemTyrEncaps|mlkemTyrDecaps".}
  test "both ends get the same secret, in the promised sizes":
    for v in largeSets:
      if not custom_mlkem.mlkemVariantBuilt(v):
        continue
      var
        p: custom_mlkem.MlKemParams = params(v)
        r = fixedRun(v)
      checkpoint(p.name)
      check custom_mlkem.mlkemTyrDecaps(v, r.kp.secretKey, r.env.ciphertext) ==
        r.env.sharedSecret
      check r.kp.publicKey.len == p.publicKeyBytes
      check r.kp.secretKey.len == p.secretKeyBytes
      check r.env.ciphertext.len == p.ciphertextBytes
      check r.env.sharedSecret.len == 32

  # {.testKind: tkEdgeCase, covers: "mlkemTyrDecaps|mlkemTyrEncaps".}
  test "a changed or hostile ciphertext gives deterministic implicit rejection":
    for v in largeSets:
      if not custom_mlkem.mlkemVariantBuilt(v):
        continue
      var
        p: custom_mlkem.MlKemParams = params(v)
        r = fixedRun(v)
        bad: seq[byte] = @[]
        allFf: seq[byte] = newSeq[byte](p.ciphertextBytes)
        ss0: seq[byte] = @[]
        ss1: seq[byte] = @[]
      for at in [0, p.ciphertextBytes div 2, p.ciphertextBytes - 1]:
        bad = r.env.ciphertext
        bad[at] = bad[at] xor 1'u8
        ss0 = custom_mlkem.mlkemTyrDecaps(v, r.kp.secretKey, bad)
        ss1 = custom_mlkem.mlkemTyrDecaps(v, r.kp.secretKey, bad)
        check ss0 == ss1
        check ss0 != r.env.sharedSecret
      for i in 0 ..< allFf.len:
        allFf[i] = 0xff'u8
      ss0 = custom_mlkem.mlkemTyrDecaps(v, r.kp.secretKey, allFf)
      ss1 = custom_mlkem.mlkemTyrDecaps(v, r.kp.secretKey, allFf)
      check ss0 == ss1
      check ss0 != r.env.sharedSecret
      expect ValueError:
        discard custom_mlkem.mlkemTyrDecaps(v, r.kp.secretKey,
          newSeq[byte](p.ciphertextBytes - 1))
      bad = r.kp.publicKey
      bad[0] = 0xff'u8
      bad[1] = 0x0f'u8
      expect ValueError:
        discard custom_mlkem.mlkemTyrEncaps(v, bad, filled(32, 7))

  # {.testKind: tkRegression, covers: "mlkemTyrKeypairDerand|mlkemTyrEncaps", pins: "the bytes of Tyr's own ML-KEM sets"}
  test "a fixed seed gives the bytes it gave on 2026-12-24":
    for v in largeSets:
      if not custom_mlkem.mlkemVariantBuilt(v):
        continue
      var
        r = fixedRun(v)
        f: string = fingerprint(r.kp.publicKey & r.env.ciphertext & r.env.sharedSecret)
      checkpoint(params(v).name & " " & f)
      check f == pinned[v]

  # {.testKind: tkEdgeCase, covers: "mlkemVariantBuilt|requireMlKemRank".}
  test "ranks above -d:mlkemMaxK are refused and large sets are outside mlkemStandard":
    check custom_mlkem.mlkem2048 notin custom_mlkem.mlkemStandard
    check custom_mlkem.mlkem4096 notin custom_mlkem.mlkemStandard
    check custom_mlkem.mlkemVariantBuilt(custom_mlkem.mlkem1024) ==
      (custom_mlkem.mlkemMaxK >= 4)
    check custom_mlkem.mlkemVariantBuilt(custom_mlkem.mlkem2048) ==
      (custom_mlkem.mlkemMaxK >= 8)
    check custom_mlkem.mlkemVariantBuilt(custom_mlkem.mlkem4096) ==
      (custom_mlkem.mlkemMaxK >= 16)
    when custom_mlkem.mlkemMaxK < 8:
      expect ValueError:
        discard custom_mlkem.mlkemTyrKeypair(custom_mlkem.mlkem2048)
    when custom_mlkem.mlkemMaxK < 16:
      expect ValueError:
        discard custom_mlkem.mlkemTyrKeypair(custom_mlkem.mlkem4096)
