## ---------------------------------------------------------------------------
## Wide Primitives Statistical & Benchmark Evaluation <- Otter NIST SP 800-22
## ---------------------------------------------------------------------------
##
## Evaluates NuGimli Cascade in forward-only sponge mode (512 / 1024 / 2048)
## alongside Gimli-384 sponge, SHAKE256, Keccak-1600 c=1024 (keccakXof512),
## BLAKE3, XChaCha20, AES-256-CTR, and Frodo-2688-S512 shared secrets using
## Otter-RepoEvaluation's NIST-style suite, pass-proportion campaign,
## reduced-round statistical scan, Welch timing check, and stable benchmarks.
##
##   nim c -r -d:release evaluation/statistics/stat_wide_primitives.nim

import std/[monotimes, strutils]
import runePragmas
import otter_repo_evaluation
import ../../src/tyr/ciphers/nugimli
import ../../src/tyr/ciphers/gimli_sponge
import ../../src/tyr/ciphers/xchacha20
import ../../src/tyr/ciphers/aes_ctr
import ../../src/tyr/hashes/sha3
import ../../src/tyr/hashes/blake3
import ../../src/tyr/kems/frodo

const
  fullStreamBytes = 125_000   ## 1,000,000 bits for full 15-test SP 800-22 suite
  campaignSeqs = 40
  campaignBytes = 8_192       ## 65,536 bits per sequence
  reducedBytes = 16_384       ## 131,072 bits per reduced-round sample
  benchBytes = 4_096
  leakageSamples = 8_000

proc makeZeroBytes(n: int): seq[uint8] {.role: helper.} =
  result = newSeq[uint8](n)

proc makeSeqBytes(n, seed: int): seq[uint8] {.role: helper.} =
  var
    x: uint64 = uint64(seed) * 0x9e3779b97f4a7c15'u64 + 1'u64
    z: uint64 = 0'u64
    i: int = 0
  result = newSeq[uint8](n)
  while i < n:
    x = x + 0x9e3779b97f4a7c15'u64
    z = (x xor (x shr 30)) * 0xbf58476d1ce4e5b9'u64
    z = (z xor (z shr 27)) * 0x94d049bb133111eb'u64
    z = z xor (z shr 31)
    result[i] = uint8(z and 0xff'u64)
    i = i + 1

proc xorSeq(a, b: openArray[uint8]): seq[uint8] {.role: helper.} =
  result = newSeq[uint8](a.len)
  for i in 0 ..< a.len:
    result[i] = a[i] xor b[i]

proc reducedSpongeStream[N: static[int]](rounds, outBytes: int): seq[uint8]
    {.role: math.} =
  ## Generate a keystream from an all-zero state using only `rounds` forward
  ## NuGimli rounds per block to locate where statistical tests saturate.
  const
    rateBytes = nugimliSpongeRateBytes(N)
    rateWords = rateBytes div 4
    fullR = cascadeRounds(N)
  var
    st: array[N, uint32] = default(array[N, uint32])
    pos: int = 0
    w: int = 0
    word: uint32 = 0'u32
  st[0] = 0x0000001f'u32
  st[rateWords - 1] = st[rateWords - 1] xor 0x80000000'u32
  result = newSeq[uint8](outBytes)
  while pos < outBytes:
    cascadePermuteWindow(st, fullR, rounds)
    w = 0
    while w < rateWords and pos < outBytes:
      word = st[w]
      for b in 0 ..< 4:
        if pos < outBytes:
          result[pos] = uint8((word shr (b * 8)) and 0xff'u32)
          pos = pos + 1
      w = w + 1

proc summarizeSuite(label: string, R: openArray[NistResult]): string {.role: dataWriter.} =
  var
    passed: int = 0
    minP: float64 = 1.0
    failedNames: seq[string] = @[]
    failStr: string = "-"
  for r in R:
    if r.passed:
      inc passed
    else:
      failedNames.add(r.name & "(" & formatFloat(r.pValue, ffDecimal, 4) & ")")
    if r.pValue < minP:
      minP = r.pValue
  if failedNames.len > 0:
    failStr = failedNames.join(", ")
  result = "| " & label & " | " & $passed & "/" & $R.len & " | " &
    formatFloat(minP, ffDecimal, 4) & " | " & failStr & " |"

proc runFullNistSection(): string {.role: orchestrator.} =
  var
    zMsg: seq[uint8] = makeZeroBytes(64)
    zPlain: seq[uint8] = makeZeroBytes(fullStreamBytes)
    k32: seq[uint8] = makeZeroBytes(32)
    k64: seq[uint8] = makeZeroBytes(64)
    n24: seq[uint8] = makeZeroBytes(24)
    n32: seq[uint8] = makeZeroBytes(32)
    k32Flip: seq[uint8] = k32
    k64Flip: seq[uint8] = k64
    P: NistParams = nistParamsForBits(fullStreamBytes * 8)
    cases: seq[(string, seq[uint8])] = @[]
    R: seq[NistResult] = @[]
    frodoBuf: seq[uint8] = newSeqOfCap[uint8](512 * 64)
    p: FrodoParams = params(frodo2688s512aes)
    kp: FrodoTyrKeypair = frodoTyrKeypairDerand(frodo2688s512aes,
      makeSeqBytes(p.keypairRandomBytes, 42))
    env: FrodoTyrCipher = default(FrodoTyrCipher)
    pFrodo: NistParams = default(NistParams)
    rFrodo: seq[NistResult] = @[]
  k32Flip[0] = 1'u8
  k64Flip[0] = 1'u8
  P.spectralMaxBits = 65_536

  result.add("## 1. Full Otter NIST SP 800-22 Suite (1,000,000 bits / 125 KB per stream)\n\n")
  result.add("Note: at alpha = 0.01 across ~56 sub-tests, an ideal random stream averages ~0.56 isolated dips per run. Section 2 checks multi-sequence proportions.\n\n")
  result.add("| Stream | Passed | Min p-value | Sub-tests below 0.01 |\n")
  result.add("|---|---:|---:|---|\n")

  cases = @[
    ("Gimli-384 XOF (zero msg)", gimliXof(@[], @[], zMsg, fullStreamBytes)),
    ("SHAKE256 (zero msg)", shake256(zMsg, fullStreamBytes)),
    ("Keccak-1600 c=1024 (zero msg)", keccakXof512(zMsg, fullStreamBytes)),
    ("NuGimli-512 XOF (zero msg)", nugimliXof(NuGimli512, @[], @[], zMsg, fullStreamBytes)),
    ("NuGimli-512 Stream (0-key/nonce)", nugimliStreamXor(NuGimli512, k32, n24, zPlain)),
    ("NuGimli-512 Stream 1-bit key diff", xorSeq(
      nugimliStreamXor(NuGimli512, k32, n24, zPlain),
      nugimliStreamXor(NuGimli512, k32Flip, n24, zPlain))),
    ("NuGimli-1024 XOF (zero msg)", nugimliXof(NuGimli1024, @[], @[], zMsg, fullStreamBytes)),
    ("NuGimli-1024 Stream (0-key/nonce)", nugimliStreamXor(NuGimli1024, k64, n32, zPlain)),
    ("NuGimli-1024 Stream 1-bit key diff", xorSeq(
      nugimliStreamXor(NuGimli1024, k64, n32, zPlain),
      nugimliStreamXor(NuGimli1024, k64Flip, n32, zPlain))),
    ("NuGimli-2048 XOF (zero msg)", nugimliXof(NuGimli2048, @[], @[], zMsg, fullStreamBytes)),
    ("NuGimli-2048 Stream (0-key/nonce)", nugimliStreamXor(NuGimli2048, k64, n32, zPlain)),
    ("NuGimli-2048 Stream 1-bit key diff", xorSeq(
      nugimliStreamXor(NuGimli2048, k64, n32, zPlain),
      nugimliStreamXor(NuGimli2048, k64Flip, n32, zPlain)))
  ]
  for (name, data) in cases:
    R = nistSuiteFromBytes(data, P)
    result.add(summarizeSuite(name, R) & "\n")

  for i in 0 ..< 512:
    env = frodoTyrEncapsDerand(frodo2688s512aes, kp.publicKey,
      makeSeqBytes(p.encapsRandomBytes, 1000 + i))
    frodoBuf.add(env.sharedSecret)
  pFrodo = nistParamsForBits(frodoBuf.len * 8)
  pFrodo.spectralMaxBits = 65_536
  rFrodo = nistCoreSuiteFromBytes(frodoBuf, pFrodo)
  result.add(summarizeSuite("Frodo-2688-S512 shared secrets (262 kb, core)", rFrodo) & "\n")
  result.add("\n")

proc runCampaignOne(name: string, gen: proc(idx: int): seq[uint8]): ProportionResult
    {.role: orchestrator.} =
  var
    P: NistParams = nistParamsForBits(campaignBytes * 8)
    R: seq[NistResult] = @[]
    fails: int = 0
    total: int = 0
  P.spectralMaxBits = 16_384
  P.patternSize = 8
  for i in 0 ..< campaignSeqs:
    R = nistCoreSuiteFromBytes(gen(i), P)
    for r in R:
      inc total
      if not r.passed:
        inc fails
  result = evaluateFailureProportion(name, fails, total, alpha = 0.01, z = 3.0)

proc runCampaignSection(): string {.role: orchestrator.} =
  var
    zPlain: seq[uint8] = makeZeroBytes(campaignBytes)
    props: seq[ProportionResult] = @[]
  result.add("## 2. Multi-Sequence Pass-Proportion Campaign (" & $campaignSeqs &
    " x " & $(campaignBytes * 8) & "-bit streams, 11 core tests each)\n\n")
  result.add("Expected failure rate at alpha = 0.01 is 0.0100; 3-sigma acceptance band shown.\n\n")
  result.add("| Primitive | Failures / Total | Observed | 3-sigma Band | Pass |\n")
  result.add("|---|---:|---:|---|---|\n")
  props = @[
    runCampaignOne("Gimli-384 sponge", proc(i: int): seq[uint8] =
      gimliStreamXor(makeSeqBytes(32, i), makeSeqBytes(24, 500 + i), zPlain)),
    runCampaignOne("SHAKE256", proc(i: int): seq[uint8] =
      shake256(makeSeqBytes(64, i), campaignBytes)),
    runCampaignOne("Keccak-1600 c=1024", proc(i: int): seq[uint8] =
      keccakXof512(makeSeqBytes(64, i), campaignBytes)),
    runCampaignOne("NuGimli-512 sponge", proc(i: int): seq[uint8] =
      nugimliStreamXor(NuGimli512, makeSeqBytes(32, i), makeSeqBytes(24, 500 + i), zPlain)),
    runCampaignOne("NuGimli-1024 sponge", proc(i: int): seq[uint8] =
      nugimliStreamXor(NuGimli1024, makeSeqBytes(64, i), makeSeqBytes(32, 500 + i), zPlain)),
    runCampaignOne("NuGimli-2048 sponge", proc(i: int): seq[uint8] =
      nugimliStreamXor(NuGimli2048, makeSeqBytes(64, i), makeSeqBytes(32, 500 + i), zPlain))
  ]
  for pr in props:
    result.add("| " & pr.name & " | " & $pr.failures & "/" & $pr.total & " | " &
      formatFloat(pr.observed, ffDecimal, 4) & " | [" &
      formatFloat(pr.lower, ffDecimal, 4) & ", " &
      formatFloat(pr.upper, ffDecimal, 4) & "] | " & $pr.passed & " |\n")
  result.add("\n")

proc runReducedRoundSection(): string {.role: orchestrator.} =
  var P: NistParams = nistParamsForBits(reducedBytes * 8)
  result.add("## 3. Reduced-Round NuGimli Sponge Statistical Breakdown (131,072 bits, 11 core tests)\n\n")
  result.add("| Width (full rounds) | r=1 | r=2 | r=3 | r=4 | r=5 | r=6 | r=8 | full |\n")
  result.add("|---|---|---|---|---|---|---|---|---|\n")
  P.spectralMaxBits = 16_384
  P.patternSize = 8

  template scanWidth(N: static[int], label: string) =
    var
      line: string = "| " & label & " (" & $cascadeRounds(N) & "r) |"
      data: seq[uint8] = @[]
      res: seq[NistResult] = @[]
      ok: int = 0
    for r in [1, 2, 3, 4, 5, 6, 8, cascadeRounds(N)]:
      data = reducedSpongeStream[N](r, reducedBytes)
      res = nistCoreSuiteFromBytes(data, P)
      ok = 0
      for x in res:
        if x.passed: inc ok
      line.add(" " & $ok & "/" & $res.len & " |")
    result.add(line & "\n")

  scanWidth(16, "NuGimli-512")
  scanWidth(32, "NuGimli-1024")
  scanWidth(64, "NuGimli-2048")
  result.add("\n")

proc runTimingLeakageSection(): string {.role: orchestrator.} =
  var
    sink: uint8 = 0
    msg: seq[uint8] = makeSeqBytes(512, 77)
    n32: seq[uint8] = makeSeqBytes(32, 88)
    n24: seq[uint8] = makeSeqBytes(24, 88)
    k32Fix: seq[uint8] = makeZeroBytes(32)
    k64Fix: seq[uint8] = makeZeroBytes(64)
    randMsgs: array[64, seq[uint8]] = default(array[64, seq[uint8]])
    randK32: array[64, seq[uint8]] = default(array[64, seq[uint8]])
    randK64: array[64, seq[uint8]] = default(array[64, seq[uint8]])
    rows: seq[TimingLeakageResult] = @[]
  result.add("## 4. Fixed-vs-Random Welch Timing Leakage (" & $leakageSamples &
    " samples/class, threshold |t| < 4.5)\n\n")
  result.add("| Operation | Fixed ns | Random ns | First t | Second t | Max |t| | Pass |\n")
  result.add("|---|---:|---:|---:|---:|---:|---|\n")
  for i in 0 ..< 64:
    randMsgs[i] = makeSeqBytes(512, 2000 + i)
    randK32[i] = makeSeqBytes(32, 3000 + i)
    randK64[i] = makeSeqBytes(64, 4000 + i)

  proc collect(name: string, fn: proc(isRand: bool, slot: int): uint8): TimingLeakageResult =
    var
      F: seq[float64] = newSeqOfCap[float64](leakageSamples)
      R: seq[float64] = newSeqOfCap[float64](leakageSamples)
      s: uint64 = 0x51a7c0de'u64
      isRand: bool = false
      slot: int = 0
      t0: MonoTime = getMonoTime()
      dt: float64 = 0.0
    for w in 0 ..< 128:
      sink = sink xor fn((w and 1) != 0, w and 63)
    while F.len < leakageSamples or R.len < leakageSamples:
      s = s * 6364136223846793005'u64 + 1442695040888963407'u64
      isRand = ((s shr 33) and 1'u64) != 0'u64
      slot = int((s shr 40) and 63'u64)
      if isRand and R.len < leakageSamples:
        t0 = getMonoTime()
        sink = sink xor fn(true, slot)
        dt = float64(getMonoTime().ticks - t0.ticks)
        R.add(dt)
      elif not isRand and F.len < leakageSamples:
        t0 = getMonoTime()
        sink = sink xor fn(false, slot)
        dt = float64(getMonoTime().ticks - t0.ticks)
        F.add(dt)
    result = welchTimingLeakage(name, F, R, 4.5)

  rows = @[
    collect("Keccak-1600 c=1024 (512B->64B)", proc(isRand: bool, slot: int): uint8 =
      if isRand: keccakXof512(randMsgs[slot], 64)[0]
      else: keccakXof512(msg, 64)[0]),
    collect("NuGimli-512 stream (512B)", proc(isRand: bool, slot: int): uint8 =
      if isRand: nugimliStreamXor(NuGimli512, randK32[slot], n24, msg)[0]
      else: nugimliStreamXor(NuGimli512, k32Fix, n24, msg)[0]),
    collect("NuGimli-1024 stream (512B)", proc(isRand: bool, slot: int): uint8 =
      if isRand: nugimliStreamXor(NuGimli1024, randK64[slot], n32, msg)[0]
      else: nugimliStreamXor(NuGimli1024, k64Fix, n32, msg)[0]),
    collect("NuGimli-2048 stream (512B)", proc(isRand: bool, slot: int): uint8 =
      if isRand: nugimliStreamXor(NuGimli2048, randK64[slot], n32, msg)[0]
      else: nugimliStreamXor(NuGimli2048, k64Fix, n32, msg)[0])
  ]
  for r in rows:
    result.add("| " & r.name & " | " &
      formatFloat(r.fixedMean, ffDecimal, 1) & " | " &
      formatFloat(r.randomMean, ffDecimal, 1) & " | " &
      formatFloat(r.firstOrderT, ffDecimal, 3) & " | " &
      formatFloat(r.secondOrderT, ffDecimal, 3) & " | " &
      formatFloat(r.maxAbsT, ffDecimal, 3) & " | " & $r.passed & " |\n")
  if sink == 0xff'u8 and leakageSamples == 0:
    echo sink
  result.add("\n")

proc runBenchmarkSection(): string {.role: orchestrator.} =
  var
    buf: seq[uint8] = makeSeqBytes(benchBytes, 123)
    k32: seq[uint8] = makeSeqBytes(32, 1)
    k64: seq[uint8] = makeSeqBytes(64, 2)
    n16: seq[uint8] = makeSeqBytes(16, 3)
    n24: seq[uint8] = makeSeqBytes(24, 4)
    n32: seq[uint8] = makeSeqBytes(32, 5)
    sink: uint8 = 0
    algos: seq[BenchAlgo] = @[]
    res: seq[StableBenchResult] = @[]
    nsPerByte: float64 = 0.0
    s512: NuGimli512 = default(NuGimli512)
    s1024: NuGimli1024 = default(NuGimli1024)
    s2048: NuGimli2048 = default(NuGimli2048)
    perms: seq[BenchAlgo] = @[]
    pres: seq[StableBenchResult] = @[]
  result.add("## 5. Throughput & Latency Benchmark (" & $benchBytes & "-byte payload, Otter compareAlgorithmsStable)\n\n")
  algos = @[
    BenchAlgo(name: "BLAKE3 (hash 4KiB->64B)", bytesPerOp: benchBytes,
      run: proc() = sink = sink xor blake3Hash(buf, 64)[0]),
    BenchAlgo(name: "XChaCha20 (stream 4KiB)", bytesPerOp: benchBytes,
      run: proc() = sink = sink xor xchacha20Xor(k32, n24, buf)[0]),
    BenchAlgo(name: "AES-256-CTR (stream 4KiB)", bytesPerOp: benchBytes,
      run: proc() = sink = sink xor aesCtrXor(k32, n16, buf)[0]),
    BenchAlgo(name: "SHAKE256 (XOF 4KiB->64B)", bytesPerOp: benchBytes,
      run: proc() = sink = sink xor shake256(buf, 64)[0]),
    BenchAlgo(name: "Keccak-1600 c=1024 (4KiB->64B)", bytesPerOp: benchBytes,
      run: proc() = sink = sink xor keccakXof512(buf, 64)[0]),
    BenchAlgo(name: "Gimli-384 sponge (stream 4KiB)", bytesPerOp: benchBytes,
      run: proc() = sink = sink xor gimliStreamXor(k32, n24, buf)[0]),
    BenchAlgo(name: "NuGimli-512 sponge (stream 4KiB)", bytesPerOp: benchBytes,
      run: proc() = sink = sink xor nugimliStreamXor(NuGimli512, k32, n24, buf)[0]),
    BenchAlgo(name: "NuGimli-1024 sponge (stream 4KiB)", bytesPerOp: benchBytes,
      run: proc() = sink = sink xor nugimliStreamXor(NuGimli1024, k64, n32, buf)[0]),
    BenchAlgo(name: "NuGimli-2048 sponge (stream 4KiB)", bytesPerOp: benchBytes,
      run: proc() = sink = sink xor nugimliStreamXor(NuGimli2048, k64, n32, buf)[0]),
    BenchAlgo(name: "NuGimli-2048 XOF (4KiB->64B)", bytesPerOp: benchBytes,
      run: proc() = sink = sink xor nugimliXof(NuGimli2048, @[], @[], buf, 64)[0])
  ]
  res = compareAlgorithmsStable(algos, loops = 25, warmup = 5, samples = 9)
  result.add("| Algorithm | Median ns | ns/byte | MiB/s |\n")
  result.add("|---|---:|---:|---:|\n")
  for r in res:
    nsPerByte = float64(r.medianNs) / float64(r.bytesPerOp)
    result.add("| " & r.name & " | " & $r.medianNs & " | " &
      formatFloat(nsPerByte, ffDecimal, 2) & " | " &
      formatFloat(r.mibPerSecond, ffDecimal, 2) & " |\n")

  perms = @[
    BenchAlgo(name: "cascadePermute 512 (64 B)", bytesPerOp: 64,
      run: proc() = cascadePermute(s512)),
    BenchAlgo(name: "cascadePermute 1024 (128 B)", bytesPerOp: 128,
      run: proc() = cascadePermute(s1024)),
    BenchAlgo(name: "cascadePermute 2048 (256 B)", bytesPerOp: 256,
      run: proc() = cascadePermute(s2048))
  ]
  pres = compareAlgorithmsStable(perms, loops = 200, warmup = 20, samples = 9)
  result.add("\n### Raw forward NuGimli permutation (after direct SIMD load/store + unchecked butterfly)\n\n")
  result.add("| Permutation | Median ns | ns/state-byte |\n")
  result.add("|---|---:|---:|\n")
  for r in pres:
    result.add("| " & r.name & " | " & $r.medianNs & " | " &
      formatFloat(float64(r.medianNs) / float64(r.bytesPerOp), ffDecimal, 2) & " |\n")
  if sink == 0xff'u8 and s512[0] == 0xdeadbeef'u32:
    echo sink

proc main() {.role: metaOrchestrator.} =
  var report: string = "# Wide Primitives & NuGimli Sponge Evaluation\n\n"
  report.add(runFullNistSection())
  report.add(runCampaignSection())
  report.add(runReducedRoundSection())
  report.add(runTimingLeakageSection())
  report.add(runBenchmarkSection())
  stdout.write(report)

main()
