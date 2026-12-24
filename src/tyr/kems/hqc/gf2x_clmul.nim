## ---------------------------------------------------------------------
## | HQC GF2X CLMUL <- the processor's own multiply without carries     |
## ---------------------------------------------------------------------
##
## Processors since about 2010 have one instruction (PCLMULQDQ) that does in
## one step what `schoolbookMul` does bit by bit:
##
##   64 bits  x  64 bits   ->   128 bits, added with 1 + 1 = 0
##
##            b0        b1        b2
##   a0    lo|hi     lo|hi     lo|hi          every pair of words gives two
##   a1         lo|hi     lo|hi     lo|hi     words, added at place i + j
##
## It takes the same time for every input, so a secret operand shows nothing.
##
## Reference: [HQC-20261012] polynomial multiplication modulo x^n - 1.

import runePragmas
import ../../helpers/cpu_ways

when cpuWaysBuilt:
  type
    Lane {.importc: "__m128i", header: "<immintrin.h>", bycopy.} = object
    Words {.role: preparedData.} = ptr UncheckedArray[uint64]

  {.pragma: withClmul, codegenDecl: clmulOnly.}

  func loadWord(p: pointer): Lane {.importc: "_mm_loadl_epi64", header: "<immintrin.h>".}
  func loadPair(p: pointer): Lane {.importc: "_mm_loadu_si128", header: "<immintrin.h>".}
  proc storePair(p: pointer, x: Lane) {.importc: "_mm_storeu_si128", header: "<immintrin.h>".}
  func addBits(a, b: Lane): Lane {.importc: "_mm_xor_si128", header: "<immintrin.h>".}
  func timesNoCarry(a, b: Lane, which: cint): Lane {.
    importc: "_mm_clmulepi64_si128", header: "<immintrin.h>".}

  proc addRow(R, B: Words, a: Lane, n: int) {.withClmul, role: math, raises: [].} =
    ## R/B/a/n: R = R + a * B, for the n words of B. R has n + 1 words.
    var
      p: pointer = nil
      j: int = 0
    while j < n:
      p = addr R[j]
      storePair(p, addBits(loadPair(p), timesNoCarry(a, loadWord(addr B[j]), 0)))
      j = j + 1

  proc clmulProduct*(R, A, B: ptr uint64, n: int) {.role: math, raises: [].} =
    ## R/A/B/n: the 2n-word product of two n-word operands. R must not overlap them.
    ## Call it only when `cpuHasClmul`.
    var
      r: Words = cast[Words](R)
      i: int = 0
    zeroMem(R, 2 * n * sizeof(uint64))
    while i < n:
      addRow(cast[Words](addr r[i]), cast[Words](B), loadWord(addr cast[Words](A)[i]), n)
      i = i + 1
else:
  proc clmulProduct*(R, A, B: ptr uint64, n: int) {.role: math, raises: [].} =
    ## R/A/B/n: never reached; `cpuHasClmul` is false in this build.
    doAssert false, "this build has no carry-less multiply"
