## ---------------------------------------------------------------------
## | HQC RS Repair <- working out BY HOW MUCH each wrong byte is wrong  |
## ---------------------------------------------------------------------
##
## `rs_locate.nim` has already said which message bytes are damaged. Two
## steps remain, and they live here:
##
##   4. z            a second polynomial that says by how much
##   5. values       the actual error value at each message byte
##
## The value comes from Forney's formula. With 1/beta standing for a byte's
## place in the codeword:
##
##                  z(1/beta)
##   value  =  -------------------        sigma_odd = the odd-numbered terms
##              sigma_odd(1/beta)                     of sigma
##
## It is worked out for EVERY message byte, damaged or not, and a mask then
## drops the values of the undamaged ones. So the timing says nothing about
## how much damage there was, or where.
##
## Reference: [HQC-20261012] Reed-Solomon decoding; ported from the
## reference implementation's `reed_solomon.c`, following Lin and
## Costello, "Error Control Coding", chapter 6.

import runePragmas
import ./params
import ./gf
import ./masks
import ./rs_locate
import ./util

## Reference: [HQC-20261012] Reed-Solomon error evaluator; evaluator construction for `computeZPoly`; pitfall: all delta + 1 coefficients are computed, whatever the degree of sigma is.
proc computeZPoly*(z: var openArray[uint16], sigma, S: openArray[uint16],
    p: HqcParams) {.role: {math}, raises: [].} =
  ## z/sigma/S/p: the evaluator, the locator, the syndromes, the parameters.
  ##
  ##   z[0]     = 1
  ##   z[i + 1] = S[i] + sigma[i + 1] + (sum over j < i of sigma[j + 1] * S[i - 1 - j])
  var
    i: int = 0
    j: int = 0
  z[0] = 1
  while i < p.delta:
    z[i + 1] = S[i] xor sigma[i + 1]
    j = 0
    while j < i:
      z[i + 1] = z[i + 1] xor gfMul(sigma[j + 1], S[i - 1 - j])
      j = j + 1
    i = i + 1

## Reference: [HQC-20261012] Reed-Solomon error values; shared inversion for `invertAll`; pitfall: a zero would spoil every other result, so it is swapped for a one first and masked away by the caller.
proc invertAll(A: var openArray[uint16], count: int) {.role: {math}, raises: [].} =
  ## A/count: field elements, each replaced by its inverse (0 counts as 1).
  ##
  ## Inverting is the slow step, so it is done once, for the product of all of
  ## them, and each single inverse is multiplied out of that:
  ##
  ##   1/A[i]  =  (product of all others)  *  1/(product of all)
  var
    before = default(array[hqcMaxMessageBytes, uint16])
      ## before[i] = A[0] * ... * A[i-1]
    acc: uint16 = 1
    whole: uint16 = 0
    t: uint16 = 0
    i: int = 0
  while i < count:
    A[i] = A[i] or (1'u16 and not maskNonZero16(A[i]))
    before[i] = acc
    acc = gfMul(acc, A[i])
    i = i + 1
  whole = gfInverse(acc)
  acc = 1                      ## from here on: A[i+1] * ... * A[count-1]
  while i > 0:
    i = i - 1
    t = A[i]
    A[i] = gfMul(gfMul(before[i], acc), whole)
    acc = gfMul(acc, t)
  hqcWipeU16(before)

## Reference: [HQC-20261012] Reed-Solomon error values; Forney's formula for `computeErrorValues`; pitfall: a zero denominator marks a word beyond repair, and its value must be masked to zero rather than used.
proc computeErrorValues*(V: var openArray[uint16], z, sigma, E: openArray[uint16],
    p: HqcParams) {.role: {math}, raises: [].} =
  ## V/z/sigma/E/p: one value per message byte, the evaluator, the locator,
  ## the damage masks, the parameter set.
  var
    odd = default(array[hqcMaxDelta + 1, uint16])
    under = default(array[hqcMaxMessageBytes, uint16])
    keep = default(array[hqcMaxMessageBytes, uint16])
    i: int = 1
  while i <= p.delta:
    odd[i] = sigma[i]
    i = i + 2
  i = 0
  while i < p.messageBytes:
    under[i] = evalAtPosition(odd, i, p)
    keep[i] = E[i] and maskNonZero16(under[i])
    i = i + 1
  invertAll(under, p.messageBytes)
  i = 0
  while i < p.messageBytes:
    V[i] = keep[i] and gfMul(evalAtPosition(z, i, p), under[i])
    i = i + 1
  hqcWipeU16(odd)
  hqcWipeU16(under)
  hqcWipeU16(keep)
