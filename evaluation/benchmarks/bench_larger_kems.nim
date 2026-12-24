## ---------------------------------------------------------------------------
## Larger KEMs Benchmark <- release timings of the official top sets vs larger
## ---------------------------------------------------------------------------
##
## Measures median keygen, encaps, decaps and total roundtrip on one core.
## Run in both native (AVX2 + AES-NI) and plain scalar builds:
##
##   nim c -d:release -r evaluation/benchmarks/bench_larger_kems.nim
##   nim c -d:release -d:tyrSimd=scalar -d:tyrNoCpuWays -r evaluation/benchmarks/bench_larger_kems.nim

import std/[algorithm, monotimes, strutils, times]

import runePragmas
import ../../src/tyr/kems/frodo
import ../../src/tyr/kems/ntru
import ../../src/tyr/kems/mlkem
import ../../src/tyr/kems/saber

proc medianMs(T: var seq[float64]): float64 {.role: math.} =
  ## T: sorted timings in milliseconds -> median value.
  sort(T)
  result = T[T.len div 2]

proc formatMs(ms: float64): string {.role: helper.} =
  ## ms: milliseconds -> fixed-width string.
  if ms >= 100.0:
    result = formatFloat(ms, ffDecimal, 1).align(9) & " ms"
  elif ms >= 1.0:
    result = formatFloat(ms, ffDecimal, 2).align(9) & " ms"
  else:
    result = formatFloat(ms, ffDecimal, 3).align(9) & " ms"

proc printRow(name: string, kg, enc, dec: float64, pkB, skB, ctB: int) {.role: helper.} =
  ## Print one benchmark row with sizes.
  echo name.alignLeft(20), formatMs(kg), formatMs(enc), formatMs(dec),
    formatMs(kg + enc + dec), "   ", ($pkB).align(7), ($skB).align(8), ($ctB).align(7)

proc benchFrodo(v: FrodoVariant, loops: int) {.testKind: tkBenchmark, covers: "frodoTyrKeypair|frodoTyrEncaps|frodoTyrDecaps".} =
  ## Measure one FrodoKEM variant over `loops` rounds after 1 warm-up.
  var
    p: FrodoParams = params(v)
    kgTimes: seq[float64] = newSeq[float64](loops)
    encTimes: seq[float64] = newSeq[float64](loops)
    decTimes: seq[float64] = newSeq[float64](loops)
    kp: FrodoTyrKeypair = frodoTyrKeypair(v)
    env: FrodoTyrCipher = frodoTyrEncaps(v, kp.publicKey)
    ss: seq[byte] = frodoTyrDecaps(v, kp.secretKey, env.ciphertext)
    t0: MonoTime = getMonoTime()
    i: int = 0
  doAssert ss == env.sharedSecret
  while i < loops:
    t0 = getMonoTime()
    kp = frodoTyrKeypair(v)
    kgTimes[i] = float64(inNanoseconds(getMonoTime() - t0)) / 1e6
    t0 = getMonoTime()
    env = frodoTyrEncaps(v, kp.publicKey)
    encTimes[i] = float64(inNanoseconds(getMonoTime() - t0)) / 1e6
    t0 = getMonoTime()
    ss = frodoTyrDecaps(v, kp.secretKey, env.ciphertext)
    decTimes[i] = float64(inNanoseconds(getMonoTime() - t0)) / 1e6
    doAssert ss == env.sharedSecret
    i = i + 1
  printRow(p.name, medianMs(kgTimes), medianMs(encTimes), medianMs(decTimes),
    p.publicKeyBytes, p.secretKeyBytes, p.ciphertextBytes)

proc benchNtru(v: NtruVariant, loops: int) {.testKind: tkBenchmark, covers: "ntruTyrKeypair|ntruTyrEncaps|ntruTyrDecaps".} =
  ## Measure one NTRU variant over `loops` rounds after 1 warm-up.
  var
    p: NtruParams = params(v)
    kgTimes: seq[float64] = newSeq[float64](loops)
    encTimes: seq[float64] = newSeq[float64](loops)
    decTimes: seq[float64] = newSeq[float64](loops)
    kp: NtruTyrKeypair = ntruTyrKeypair(v)
    env: NtruTyrCipher = ntruTyrEncaps(v, kp.publicKey)
    ss: seq[byte] = ntruTyrDecaps(v, kp.secretKey, env.ciphertext)
    t0: MonoTime = getMonoTime()
    i: int = 0
  doAssert ss == env.sharedSecret
  while i < loops:
    t0 = getMonoTime()
    kp = ntruTyrKeypair(v)
    kgTimes[i] = float64(inNanoseconds(getMonoTime() - t0)) / 1e6
    t0 = getMonoTime()
    env = ntruTyrEncaps(v, kp.publicKey)
    encTimes[i] = float64(inNanoseconds(getMonoTime() - t0)) / 1e6
    t0 = getMonoTime()
    ss = ntruTyrDecaps(v, kp.secretKey, env.ciphertext)
    decTimes[i] = float64(inNanoseconds(getMonoTime() - t0)) / 1e6
    doAssert ss == env.sharedSecret
    i = i + 1
  printRow(p.name, medianMs(kgTimes), medianMs(encTimes), medianMs(decTimes),
    p.publicKeyBytes, p.secretKeyBytes, p.ciphertextBytes)

proc benchMlKem(v: MlKemVariant, loops: int) {.testKind: tkBenchmark, covers: "mlkemTyrKeypair|mlkemTyrEncaps|mlkemTyrDecaps".} =
  ## Measure one ML-KEM variant over `loops` rounds after 1 warm-up.
  var
    p: MlKemParams = params(v)
    kgTimes: seq[float64] = newSeq[float64](loops)
    encTimes: seq[float64] = newSeq[float64](loops)
    decTimes: seq[float64] = newSeq[float64](loops)
    kp: MlKemTyrKeypair = mlkemTyrKeypair(v)
    env: MlKemTyrCipher = mlkemTyrEncaps(v, kp.publicKey)
    ss: seq[byte] = mlkemTyrDecaps(v, kp.secretKey, env.ciphertext)
    t0: MonoTime = getMonoTime()
    i: int = 0
  doAssert ss == env.sharedSecret
  while i < loops:
    t0 = getMonoTime()
    kp = mlkemTyrKeypair(v)
    kgTimes[i] = float64(inNanoseconds(getMonoTime() - t0)) / 1e6
    t0 = getMonoTime()
    env = mlkemTyrEncaps(v, kp.publicKey)
    encTimes[i] = float64(inNanoseconds(getMonoTime() - t0)) / 1e6
    t0 = getMonoTime()
    ss = mlkemTyrDecaps(v, kp.secretKey, env.ciphertext)
    decTimes[i] = float64(inNanoseconds(getMonoTime() - t0)) / 1e6
    doAssert ss == env.sharedSecret
    i = i + 1
  printRow(p.name, medianMs(kgTimes), medianMs(encTimes), medianMs(decTimes),
    p.publicKeyBytes, p.secretKeyBytes, p.ciphertextBytes)

proc benchSaber(v: SaberVariant, loops: int) {.testKind: tkBenchmark, covers: "saberTyrKeypair|saberTyrEncaps|saberTyrDecaps".} =
  ## Measure one SABER variant over `loops` rounds after 1 warm-up.
  var
    p: SaberParams = params(v)
    kgTimes: seq[float64] = newSeq[float64](loops)
    encTimes: seq[float64] = newSeq[float64](loops)
    decTimes: seq[float64] = newSeq[float64](loops)
    kp: SaberTyrKeypair = saberTyrKeypair(v)
    env: SaberTyrCipher = saberTyrEncaps(v, kp.publicKey)
    ss: seq[byte] = saberTyrDecaps(v, kp.secretKey, env.ciphertext)
    t0: MonoTime = getMonoTime()
    i: int = 0
  doAssert ss == env.sharedSecret
  while i < loops:
    t0 = getMonoTime()
    kp = saberTyrKeypair(v)
    kgTimes[i] = float64(inNanoseconds(getMonoTime() - t0)) / 1e6
    t0 = getMonoTime()
    env = saberTyrEncaps(v, kp.publicKey)
    encTimes[i] = float64(inNanoseconds(getMonoTime() - t0)) / 1e6
    t0 = getMonoTime()
    ss = saberTyrDecaps(v, kp.secretKey, env.ciphertext)
    decTimes[i] = float64(inNanoseconds(getMonoTime() - t0)) / 1e6
    doAssert ss == env.sharedSecret
    i = i + 1
  printRow(p.name, medianMs(kgTimes), medianMs(encTimes), medianMs(decTimes),
    p.publicKeyBytes, p.secretKeyBytes, p.ciphertextBytes)

proc main() {.role: orchestrator.} =
  echo "variant".alignLeft(20), "keygen".align(12), "encaps".align(12),
    "decaps".align(12), "total".align(12), "      pk      sk     ct"
  echo "--------------------------------------------------------------------------------"
  benchFrodo(frodo1344aes, 7)
  benchFrodo(frodo2688aes, 5)
  benchFrodo(frodo5376aes, 3)
  benchFrodo(frodo1344shake, 5)
  benchFrodo(frodo2688shake, 3)
  benchFrodo(frodo5376shake, 3)
  benchFrodo(frodo2688s512aes, 5)
  benchFrodo(frodo5376s512aes, 3)
  benchFrodo(frodo2688s512shake, 3)
  benchFrodo(frodo5376s512shake, 3)
  benchNtru(ntruHps4096821, 7)
  benchNtru(ntruHps40961229, 5)
  benchMlKem(mlkem1024, 31)
  benchMlKem(mlkem2048, 15)
  benchMlKem(mlkem4096, 11)
  benchSaber(fireSaber, 21)
  benchSaber(saber8, 11)
  benchSaber(saber16, 7)

main()
