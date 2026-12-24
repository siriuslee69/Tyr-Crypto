## ---------------------------------------------------------------------------
## KEM parameters <- how often a parameter set fails, and how strong it is
## ---------------------------------------------------------------------------
##
## Larger key exchanges are only safe when two numbers stay good. This tool
## computes both, for the official sets (to show it is right) and for our own.
##
##   nim c -r -d:release tools/kem_params.nim            the tables
##
## Def. 1 (failure rate): the chance that the receiver gets a different secret
##   than the sender. It comes from small random "noise" numbers that the scheme
##   adds on purpose; when their sum grows past a limit, decoding goes wrong.
##   Too high a rate is dangerous: an attacker who sends many crafted messages
##   and watches which ones fail learns the secret key.
##
##     noise sum  ──▶  |sum| < limit ?  ──yes──▶  same secret
##                                       ──no───▶  failure
##
## Def. 2 (law): the chance of every whole number a noise value can take,
##   kept as a list. Two independent noise values added together have the law
##   made by "convolution": every pair of values, chances multiplied.
##
##     law of a   {-1: .25, 0: .5, 1: .25}
##     law of a+b {-2: .0625, -1: .25, 0: .375, 1: .25, 2: .0625}
##
##   Chances below 1e-100 are dropped at the ends, so the lists stay short.
##   The same is done by the authors' own scripts (they drop below 2^-300).
##
## Def. 3 (strength, "core-SVP"): the size beta of the lattice-reduction step
##   the best known attack (the "primal attack") needs, turned into bits:
##   0.292 x beta for an ordinary computer, 0.265 x beta for a quantum one.
##   It is the estimate the Kyber, Saber and Frodo papers print. It is a
##   lower-bound style number, used to COMPARE sets, not a price in dollars.
##
## The noise sums, per scheme (one number of the shared secret each):
##
##   FrodoKEM  e = sum of 2n products (noise x noise) + one noise
##             fails when |e| >= q / 2^(B+1), for any of 64 numbers
##   ML-KEM    e = sum of kn products (noise x noise)
##             + sum of kn products (noise x (noise + rounding of u))
##             + noise + rounding of v
##             fails when |e| > q/4, for any of 256 numbers
##   Saber     e = sum of 2ln products (secret x rounding from q to p)
##             + (q/p) x rounding from p to T
##             fails when |e| > q/4, for any of 256 numbers

import std/[math, os, strutils]

const
  dropBelow = 1e-220

type
  Law = object
    lo: int              ## the value P[0] is the chance of
    P: seq[float64]

  Strength = tuple[beta: int, classical: float, quantum: float]

## ╭⟢ laws

proc pruned(L: Law): Law =
  ## L: the same law without the chances below `dropBelow` at either end.
  var
    a: int = 0
    b: int = L.P.len - 1
  while a < b and L.P[a] < dropBelow:
    a = a + 1
  while b > a and L.P[b] < dropBelow:
    b = b - 1
  result = Law(lo: L.lo + a, P: L.P[a .. b])

proc addScaled(R: var seq[float64], o: int, w: float64, B: seq[float64]) {.inline.} =
  ## R/o/w/B: R[o + j] += w * B[j] for every j.
  var
    j: int = 0
  while j < B.len:
    R[o + j] = R[o + j] + w * B[j]
    j = j + 1

proc sumOf(a, b: Law): Law =
  ## a/b: laws of two independent values -> the law of their sum.
  var
    i: int = 0
  result = Law(lo: a.lo + b.lo, P: newSeq[float64](a.P.len + b.P.len - 1))
  while i < a.P.len:
    if a.P[i] > 0.0:
      result.P.addScaled(i, a.P[i], b.P)
    i = i + 1
  result = pruned(result)

proc sumOfMany(L: Law, k: int): Law =
  ## L/k: the law of k independent copies added up (doubling, as in powers).
  var
    base: Law = L
    left: int = k
  result = Law(lo: 0, P: @[1.0])
  while left > 0:
    if (left and 1) == 1:
      result = sumOf(result, base)
    left = left shr 1
    if left > 0:
      base = sumOf(base, base)

proc addProducts(R: var Law, x: int, w: float64, b: Law) {.inline.} =
  ## R/x/w/b: adds the chances of x * y for every y of b, weighted by w.
  var
    j: int = 0
  while j < b.P.len:
    R.P[x * (b.lo + j) - R.lo] = R.P[x * (b.lo + j) - R.lo] + w * b.P[j]
    j = j + 1

proc productOf(a, b: Law): Law =
  ## a/b: laws of two independent values -> the law of their product.
  var
    m: int = max(max(abs(a.lo), abs(a.lo + a.P.len - 1)) *
      max(abs(b.lo), abs(b.lo + b.P.len - 1)), 0)
    i: int = 0
  result = Law(lo: -m, P: newSeq[float64](2 * m + 1))
  while i < a.P.len:
    result.addProducts(a.lo + i, a.P[i], b)
    i = i + 1
  result = pruned(result)

proc tailBeyond(L: Law, t: float64): float64 =
  ## L/t: the chance that |value| > t.
  var
    i: int = 0
  while i < L.P.len:
    if abs(float64(L.lo + i)) > t:
      result = result + L.P[i]
    i = i + 1

proc variance(L: Law): float64 =
  ## L: the spread of a law around 0 (its mean is 0 for every law here).
  var
    i: int = 0
  while i < L.P.len:
    result = result + L.P[i] * float64((L.lo + i) * (L.lo + i))
    i = i + 1

## ╭⟢ the noise of each scheme

proc binomialLaw(eta: int): Law =
  ## eta: centred binomial noise, (sum of eta bits) - (sum of eta bits).
  var
    x: int = -eta
  result = Law(lo: -eta, P: newSeq[float64](2 * eta + 1))
  while x <= eta:
    result.P[x + eta] = float64(binom(2 * eta, eta + x)) / pow(4.0, float64(eta))
    x = x + 1

proc uniformLaw(lo, hi: int): Law =
  ## lo/hi: every whole number from lo to hi, equally likely.
  result = Law(lo: lo, P: newSeq[float64](hi - lo + 1))
  for i in 0 ..< result.P.len:
    result.P[i] = 1.0 / float64(hi - lo + 1)

proc centred(x, q: int): int {.inline.} =
  ## x/q: x mod q, moved into -q/2 .. q/2.
  result = ((x mod q) + q) mod q
  if result > q div 2:
    result = result - q

proc roundingLaw(q, r: int): Law =
  ## q/r: the error of squeezing a number mod q into r steps and back (the
  ## compression of ML-KEM), over every number mod q.
  var
    x: int = 0
    y: int = 0
    d: int = 0
    m: int = q div r + 2
  result = Law(lo: -m, P: newSeq[float64](2 * m + 1))
  while x < q:
    y = int(round(float64(r) * float64(x) / float64(q))) mod r
    d = centred(x - int(round(float64(q) * float64(y) / float64(r))), q)
    result.P[d + m] = result.P[d + m] + 1.0 / float64(q)
    x = x + 1
  result = pruned(result)

proc frodoLaw(T: openArray[int]): Law =
  ## T: a Frodo table (cdfTable): the chance of |x| <= k is (T[k] + 1) / 2^15,
  ##   and x != 0 takes either sign.
  var
    k: int = 1
  result = Law(lo: -(T.len - 1), P: newSeq[float64](2 * T.len - 1))
  result.P[T.len - 1] = float64(T[0] + 1) / 32768.0
  while k < T.len:
    result.P[T.len - 1 + k] = float64(T[k] - T[k - 1]) / 65536.0
    result.P[T.len - 1 - k] = result.P[T.len - 1 + k]
    k = k + 1

proc frodoTable*(sigma: float64): seq[int] =
  ## sigma: spread of a rounded Gaussian -> a Frodo table for it, in the
  ##   format of kems/frodo/params.nim (the last entry is 32767).
  var
    w: seq[float64] = @[]
    total: float64 = 0.0
    run: float64 = 0.0
    k: int = 0
  while k == 0 or w[^1] > 1e-12:
    w.add((if k == 0: 1.0 else: 2.0) * exp(-float64(k * k) / (2.0 * sigma * sigma)))
    total = total + w[^1]
    k = k + 1
  for v in w:
    run = run + v / total
    result.add(min(int(round(run * 32768.0)) - 1, 32767))
    if result[^1] == 32767:
      break

## ╭⟢ failure rates

proc frodoFailure*(T: openArray[int], n, logQ, B: int,
    nbar: int = 8): float64 =
  ## T/n/logQ/B/nbar: Frodo's table, dimension, log2 q, bits per cell, grid size.
  var
    chi: Law = frodoLaw(T)
    e: Law = sumOf(sumOfMany(productOf(chi, chi), 2 * n), chi)
  result = float64(nbar * nbar) * tailBeyond(e, float64(1 shl (logQ - B - 1)) - 0.5)

proc mlkemFailure*(k, eta1, eta2, du, dv: int): float64 =
  ## k/eta1/eta2/du/dv: rank, the two noise widths, the two compression widths.
  var
    s: Law = binomialLaw(eta1)
    a: Law = productOf(binomialLaw(eta1), s)
    b: Law = productOf(s, sumOf(binomialLaw(eta2), roundingLaw(3329, 1 shl du)))
    tail: Law = sumOf(binomialLaw(eta2), roundingLaw(3329, 1 shl dv))
    e: Law = sumOf(sumOf(sumOfMany(a, k * 256), sumOfMany(b, k * 256)), tail)
  result = 256.0 * tailBeyond(e, 3329.0 / 4.0)

proc saberFailure*(l, mu, et: int, ep: int = 10): float64 =
  ## l/mu/et/ep: rank, secret noise (mu bits per number), log2 T, log2 p.
  ## q = 2^13 (Saber's own; 2^10 is Saber's p).
  var
    g: int = 1 shl (13 - ep)
    r1: Law = uniformLaw(-(g div 2), (g div 2) - 1)
    r3: Law = uniformLaw(-(1 shl (ep - 1 - et)), (1 shl (ep - 1 - et)) - 1)
    r3q: Law = Law(lo: g * r3.lo, P: newSeq[float64](g * (r3.P.len - 1) + 1))
    e: Law = Law()
  for i in 0 ..< r3.P.len:
    r3q.P[g * i] = r3.P[i]
  e = sumOfMany(productOf(binomialLaw(mu div 2), r1), 2 * l * 256)
  e = sumOf(e, r3q)
  result = 256.0 * tailBeyond(e, 8192.0 / 4.0)

## ╭⟢ strength

proc deltaOf(b: float64): float64 =
  ## b: block size -> how short a vector BKZ-b finds (root Hermite factor).
  result = pow(pow(PI * b, 1.0 / b) * b / (2.0 * PI * E), 1.0 / (2.0 * b - 2.0))

proc primalWorks(q: float64, n, m: int, sE, sS: float64, b: int): bool =
  ## q/n/m/sE/sS/b: the 2016 estimate of the primal attack, with the secret
  ## scaled up to the error's spread: does BKZ-b find the planted vector?
  var
    d: float64 = float64(n + m + 1)
    logVol: float64 = float64(m) * ln(q) + float64(n) * ln(sE / sS)
  result = ln(sE) + 0.5 * ln(float64(b)) <=
    (2.0 * float64(b) - d - 1.0) * ln(deltaOf(float64(b))) + logVol / d

proc smallestBeta(q: float64, n, m: int, sE, sS: float64): int =
  ## q/n/m/sE/sS: the smallest block size that works with m samples.
  result = 60
  while result < n + m + 1 and not primalWorks(q, n, m, sE, sS, result):
    result = result + 1

proc strength*(q: float64, n, maxM: int, sE, sS: float64): Strength =
  ## q/n/maxM/sE/sS: the cheapest primal attack over every sample count.
  var
    m: int = max(8, maxM div 64)
    b: int = 0
  result.beta = high(int)
  while m <= maxM:
    b = smallestBeta(q, n, m, sE, sS)
    result.beta = min(result.beta, b)
    m = m + max(8, maxM div 256)
  result.classical = 0.292 * float64(result.beta)
  result.quantum = 0.265 * float64(result.beta)

## ╭⟢ the tables

proc bits(p: float64): string =
  ## p: a chance -> "2^-123.4".
  result = if p <= 0.0: "below 2^-730" else: "2^" & formatFloat(log2(p), ffDecimal, 1)

proc row(name, failure: string, s: Strength, size: string) =
  ## one printed line
  echo name.alignLeft(34), failure.alignLeft(14), ($s.beta).align(6),
    formatFloat(s.classical, ffDecimal, 0).align(7),
    formatFloat(s.quantum, ffDecimal, 0).align(7), "   ", size

proc frodoRow(name: string, T: openArray[int], n, logQ, B: int,
    nbar: int = 8, seedBytes: int = 16) =
  ## one Frodo set: table, dimension, log2 q, bits per number, grid width.
  var
    sd: float64 = sqrt(variance(frodoLaw(T)))
  row(name, bits(frodoFailure(T, n, logQ, B, nbar)),
    strength(pow(2.0, float64(logQ)), n, n + nbar, sd, sd),
    "sigma " & formatFloat(sd, ffDecimal, 3) & ", B=" & $B &
      ", nbar=" & $nbar & ", key " & $((n * nbar * logQ) div 8 + seedBytes) & " B")

proc mlkemRow(name: string, k, eta1, eta2, du, dv: int) =
  ## one ML-KEM set.
  var
    sd: float64 = sqrt(float64(eta1) / 2.0)
  row(name, bits(mlkemFailure(k, eta1, eta2, du, dv)),
    strength(3329.0, k * 256, k * 256, sd, sd),
    "eta " & $eta1 & "/" & $eta2 & ", du " & $du & ", dv " & $dv & ", key " &
      $(k * 384 + 32) & " B, ct " & $(k * 32 * du + 32 * dv) & " B")

proc saberRow(name: string, l, mu, et: int, ep: int = 10) =
  ## one Saber set: rounding q -> p is the error, the secret is binomial.
  var
    g: float64 = pow(2.0, float64(13 - ep))
  row(name, bits(saberFailure(l, mu, et, ep)),
    strength(8192.0, l * 256, l * 256, sqrt((g * g - 1.0) / 12.0), sqrt(float64(mu) / 4.0)),
    "mu " & $mu & ", eT " & $et & ", eP " & $ep & ", key " & $(l * 32 * ep + 32) &
      " B, ct " & $(l * 32 * ep + 32 * et) & " B")

const
  frodo640T = [4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689,
    32745, 32762, 32766, 32767]
  frodo976T = [5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760,
    32766, 32767]
  frodo1344T = [9142, 23462, 30338, 32361, 32725, 32765, 32767]

proc main() =
  var
    sigma: float64 = 0.0
  echo "set".alignLeft(34), "failure".alignLeft(14), "beta".align(6),
    "class.".align(7), "quant.".align(7), "   sizes"
  echo "-- official, to compare with the papers"
  frodoRow("FrodoKEM-640", frodo640T, 640, 15, 2)
  frodoRow("FrodoKEM-976", frodo976T, 976, 16, 3)
  frodoRow("FrodoKEM-1344", frodo1344T, 1344, 16, 4)
  mlkemRow("ML-KEM-512", 2, 3, 2, 10, 4)
  mlkemRow("ML-KEM-768", 3, 2, 2, 10, 4)
  mlkemRow("ML-KEM-1024", 4, 2, 2, 11, 5)
  saberRow("LightSaber", 2, 10, 3)
  saberRow("Saber", 3, 8, 4)
  saberRow("FireSaber", 4, 6, 6)
  if paramCount() > 0 and paramStr(1) == "--official":
    return
  echo "-- FrodoKEM, larger: the table of 1344 as it is, then a narrower noise"
  for n in [2688, 5376]:
    frodoRow("Frodo-" & $n & " (1344's noise)", frodo1344T, n, 16, 4)
    sigma = 1.30
    while sigma >= 0.95:
      frodoRow("Frodo-" & $n & " sigma " & formatFloat(sigma, ffDecimal, 2),
        frodoTable(sigma), n, 16, 4)
      sigma = sigma - 0.05
  echo "-- FrodoKEM, 512-bit secret (nbar=16, B=2, 32-byte seedA)"
  frodoRow("Frodo-2688-S512 sigma 2.00", frodoTable(2.00), 2688, 16, 2, 16, 32)
  frodoRow("Frodo-5376-S512 sigma 1.60", frodoTable(1.60), 5376, 16, 2, 16, 32)
  echo "-- ML-KEM, larger rank"
  for k in [8, 16]:
    for c in [(2, 2, 11, 5), (1, 1, 11, 5), (1, 1, 10, 4), (1, 1, 11, 4), (1, 1, 11, 6),
        (1, 1, 12, 5), (1, 1, 12, 6), (2, 1, 11, 6)]:
      mlkemRow("ML-KEM k=" & $k, k, c[0], c[1], c[2], c[3])
  echo "-- Saber, larger rank"
  for l in [8, 16]:
    for c in [(6, 6, 10), (4, 6, 10), (2, 6, 10), (2, 3, 10), (2, 6, 11), (4, 6, 11),
        (4, 7, 11), (6, 7, 11)]:
      saberRow("Saber l=" & $l, l, c[0], c[1], c[2])

main()
