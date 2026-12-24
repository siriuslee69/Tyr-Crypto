## ---------------------------------------------------------------------
## P-256 Ladder Leakage <- does the secret-scalar ladder take longer for
##                         longer scalars?
## ---------------------------------------------------------------------
##
## ECDSA signing multiplies the curve point by a secret one-time number
## (the nonce). If the time of that step depends on how many leading
## zero bits the nonce has, a stranger who times many signatures learns
## those bits, and a lattice computation turns them into the private key
## (Minerva, 2020; TPM-Fail, 2019).
##
##   scalar bits   what a safe ladder shows    what a leaking ladder shows
##   -----------   -------------------------   ---------------------------
##   256           T                           T
##   240           T                           T - 16 x (cost of one step)
##   128           T                           about half of T
##
## `p256PublicFromScalar` runs the same ladder as signing and ECDH, so it
## is timed here. Run:
##
##   nim c -r -d:release evaluation/benchmarks/evaluate_p256_ladder_leakage.nim
##
## Measured 2026-12-24 (desktop, GCC, -d:release), median of 60 runs:
##
##   scalar bits   bigint ladder (before)   fixed-width curve.nim (now)
##   -----------   ----------------------   ---------------------------
##   256           1.513 ms                 0.32 ms
##   240           1.412 ms                 0.32 ms
##   128           0.814 ms                 0.32 ms
##
## A fixed ladder prints the same median (within noise) on every line.
## `evaluate_secret_branches.nim` checks the same promise without a clock.

import std/[monotimes, times, algorithm, strformat]
import runePragmas
import tyr/signatures/ecdsa_p256

const
  runsPerSize: int = 60
  sizes: array[7, int] = [256, 252, 248, 240, 224, 192, 128]

proc scalarOfBits(b: int, salt: int): P256Scalar {.role: helper.} =
  ## b: wanted bit length (top bit set). salt: varies the lower bits.
  var
    A: P256Scalar = default(P256Scalar)
    i: int = 0
    top: int = 255 - (b - 1)
  while i < 32:
    A[i] = byte((i * 37 + salt * 11 + 5) and 0xff)
    i = i + 1
  i = 0
  while i < top div 8:
    A[i] = 0
    i = i + 1
  A[top div 8] = (A[top div 8] and byte(0xff shr (top mod 8))) or
    byte(0x80 shr (top mod 8))
  result = A

proc medianNs(b: int): float {.role: other, testKind: tkBenchmark,
    covers: "p256PublicFromScalar".} =
  ## b: scalar bit length. Median time of one ladder, in nanoseconds.
  var
    T: seq[float] = @[]
    d: P256Scalar = default(P256Scalar)
    t0: MonoTime = default(MonoTime)
    r: int = 0
  while r < runsPerSize:
    d = scalarOfBits(b, r)
    t0 = getMonoTime()
    discard p256PublicFromScalar(d)
    T.add(float((getMonoTime() - t0).inNanoseconds))
    r = r + 1
  T.sort()
  result = T[T.len div 2]

when isMainModule:
  ## One round for nothing: a processor that just woke up is slower, and the
  ## first line would look like a leak.
  discard medianNs(sizes[0])
  for b in sizes:
    echo &"bits {b:3}: median {medianNs(b) / 1e6:7.3f} ms"
