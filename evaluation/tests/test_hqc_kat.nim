## ---------------------------------------------------------------------
## | HQC KAT <- checking against the published known-answer vectors     |
## ---------------------------------------------------------------------
##
## What a known-answer test proves
## -------------------------------
## A round-trip test only proves the code agrees with itself. A
## known-answer test proves it agrees with everyone else: same seed in,
## byte-for-byte the same public key, secret key, ciphertext and shared
## secret out as the reference implementation.
##
## How the published file is made
## ------------------------------
## The HQC team publishes one text file per parameter set. This test
## rebuilds that file, byte for byte, and compares its SHA-256:
##
##   entropy 00 01 02 ... 2F
##        |  NIST AES-256-CTR generator ("root")
##        v
##   seed (48 bytes per record) --> NIST generator again ("record")
##                                    1st draw  32 bytes     the secret key
##                                    2nd draw  16, 24 or 32 the message
##                                    3rd draw  16 bytes     the salt
##
##   # HQC-1
##   (empty line)
##   count = 0
##   seed = <96 hex digits>
##   pk = ...
##   sk = ...
##   ct = ...
##   ss = ...
##   (empty line)
##   count = 1
##   ...
##
## The three draws are three separate calls. The generator renews itself after
## every call, so one draw of the same total length would give other bytes.
##
## Where the expected hashes come from
## -----------------------------------
## `kats/ref/hqc-{1,3,5}/PQCkemKAT_32.rsp` in the reference repository
## https://gitlab.com/pqc-hqc/hqc, tag v5.1.1 (the files are the same in
## v5.1.0). "all" is the SHA-256 of the whole file; "single" is the SHA-256
## of its beginning, up to and without the line `count = 1`. The liboqs copy
## under `submodules/` still carries the 2025 version of HQC, whose vectors
## differ, so its list is not used here.
##
## Reference: [HQC-20261012] published known-answer values.

import std/unittest

import runePragmas
import ./kem_kat_support
import ../../src/tyr/kems/hqc as custom_hqc

type
  HqcKatExpected = object
    single, all: string

const
  hqcKatFullCounts {.used.} = 100
    ## How many records a published file holds.
  hqcKatExpected: array[custom_hqc.HqcVariant, HqcKatExpected] = [
    HqcKatExpected(
      single: "35614f4658191f085701fc55c5168b936394c47739848ec5259cb3eac9824fa3",
      all: "c3f6ce304a00685e3aa356ef7cd81dbb35d985a1ff7123610bed9582e3638c1e"),
    HqcKatExpected(
      single: "cddabe3a1b875942138def744a5a39ff4ab302e3a8e3131d6840acccb41ea30d",
      all: "7dcb2b670d1e108c0d7dc0c88b466c63c121de5ac4f96fd2e868c7040065a4ff"),
    HqcKatExpected(
      single: "f1af4eece4adee1b8f0d64774a68a8a5d2e0ca071c209d8529e728947f4b5bdf",
      all: "e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb")]
  hqcKatTitle: array[custom_hqc.HqcVariant, string] = ["HQC-1", "HQC-3", "HQC-5"]

## Reference: [HQC-20261012] known-answer vector generation; transcript construction for `hqcTranscript`; pitfall: message and salt are two draws from the generator, and an empty line follows every record, the last one too.
proc hqcTranscript(v: custom_hqc.HqcVariant, counts: int): string
    {.role: {orchestrator}.} =
  ## v/counts: the parameter set, and how many records to produce.
  ## Rebuild the published response file and check every shared secret
  ## survives its own round trip on the way.
  var
    p: custom_hqc.HqcParams = params(v)
    entropy = default(array[kemKatSeedBytes, byte])
    root = default(PqNistDrbgState)
    record = default(PqNistDrbgState)
    seed: seq[byte] = @[]
    seedKem: seq[byte] = @[]
    coins: seq[byte] = @[]
    kp = default(custom_hqc.HqcTyrKeypair)
    env = default(custom_hqc.HqcTyrCipher)
    count: int = 0
    i: int = 0
  while i < kemKatSeedBytes:
    entropy[i] = byte(i)
    i = i + 1
  root = initNistDrbg(entropy)
  result = "# " & hqcKatTitle[v] & "\n\n"
  while count < counts:
    seed = nistDrbgRandomBytes(root, kemKatSeedBytes)
    record = initNistDrbg(seed)
    seedKem = nistDrbgRandomBytes(record, p.keypairRandomBytes)
    coins = nistDrbgRandomBytes(record, p.messageBytes)
    coins.add(nistDrbgRandomBytes(record, hqcSaltBytes))
    kp = custom_hqc.hqcTyrKeypairDerand(v, seedKem)
    env = custom_hqc.hqcTyrEncapsDerand(v, kp.publicKey, coins)
    check custom_hqc.hqcTyrDecaps(v, kp.secretKey, env.ciphertext) == env.sharedSecret
    result.add("count = " & $count & "\n")
    appendKatField(result, "seed = ", seed)
    appendKatField(result, "pk = ", kp.publicKey)
    appendKatField(result, "sk = ", kp.secretKey)
    appendKatField(result, "ct = ", env.ciphertext)
    appendKatField(result, "ss = ", env.sharedSecret)
    result.add("\n")
    count = count + 1

suite "hqc kat":
  # {.testKind: tkRegression, covers: "hqcTyrKeypairDerand|hqcTyrEncapsDerand|hqcTyrDecaps".}
  test "the first published record comes out byte for byte, for all three sets":
    for v in custom_hqc.HqcVariant:
      checkpoint(hqcKatTitle[v])
      check kemKatTranscriptHash(hqcTranscript(v, 1)) == hqcKatExpected[v].single

  when defined(tyrHqcFullKat):
    ## All hundred records per parameter set. Slow enough to want a
    ## release build, which is what the `test_hqc_kat_full` task does.
    # {.testKind: tkRegression, covers: "hqcTyrKeypairDerand|hqcTyrEncapsDerand|hqcTyrDecaps".}
    test "the whole published file, 100 records, comes out for HQC-1":
      check kemKatTranscriptHash(hqcTranscript(custom_hqc.hqc1, hqcKatFullCounts)) ==
        hqcKatExpected[custom_hqc.hqc1].all

    # {.testKind: tkRegression, covers: "hqcTyrKeypairDerand|hqcTyrEncapsDerand|hqcTyrDecaps".}
    test "the whole published file, 100 records, comes out for HQC-3":
      check kemKatTranscriptHash(hqcTranscript(custom_hqc.hqc3, hqcKatFullCounts)) ==
        hqcKatExpected[custom_hqc.hqc3].all

    # {.testKind: tkRegression, covers: "hqcTyrKeypairDerand|hqcTyrEncapsDerand|hqcTyrDecaps".}
    test "the whole published file, 100 records, comes out for HQC-5":
      check kemKatTranscriptHash(hqcTranscript(custom_hqc.hqc5, hqcKatFullCounts)) ==
        hqcKatExpected[custom_hqc.hqc5].all
