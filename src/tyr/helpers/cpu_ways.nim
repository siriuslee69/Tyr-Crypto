## ------------------------------------------------------------------
## CPU ways <- which fast instructions THIS processor has
## ------------------------------------------------------------------
##
## Asked once when the program starts, so one built program runs on every x86
## machine and is fast on the newer ones. No build switch is needed:
##
##   cpuHasAes    AES rounds in hardware
##   cpuHasAvx2   eight 32-bit numbers in one step
##   cpuHasSha    SHA-1 and SHA-256 rounds in hardware
##   cpuHasClmul  multiply 64 by 64 bits without carries
##
## A routine that uses them is given `codegenDecl: aesOnly` or
## `avx2Only`, `shaOnly` or `clmulOnly` (only that routine may contain the instructions) and is called
## only behind `if cpuHasAes:`.

const
  cpuWaysBuilt* = (defined(amd64) or defined(i386)) and
    (defined(gcc) or defined(clang) or defined(llvm_gcc)) and not defined(js) and
    not defined(tyrNoCpuWays)
    ## The compiler can put such instructions into single routines.
    ## -d:tyrNoCpuWays leaves them all out: for tests, and to measure the plain ways.

when cpuWaysBuilt:
  const
    aesOnly* = "__attribute__((target(\"aes,sse2\"))) $# $#$#"
      ## `{.pragma: withAes, codegenDecl: aesOnly.}` in the module that needs it.
    avx2Only* = "__attribute__((target(\"avx2\"))) $# $#$#"
    shaOnly* = "__attribute__((target(\"sha,sse4.1\"))) $# $#$#"
    clmulOnly* = "__attribute__((target(\"pclmul,sse4.1\"))) $# $#$#"

  proc cpuidPage(page, sub: cuint, a, b, c, d: ptr cuint): cint {.
    importc: "__get_cpuid_count", header: "cpuid.h".}

  proc askCpu(): tuple[aes, avx2, sha, clmul: bool] =
    ## The compiler's own question; for avx2 it also asks whether the operating
    ## system keeps the wide registers. Older compilers do not know the word "sha", so
    ## the processor itself is asked: page 7, register b, bit 29.
    var
      a, b, c, d: cint = 0
      ra, rb, rc, rd: cuint = 0
    {.emit: ["__builtin_cpu_init(); ", a, " = __builtin_cpu_supports(\"aes\") != 0; ",
      b, " = __builtin_cpu_supports(\"avx2\") != 0; ",
      c, " = __builtin_cpu_supports(\"sse4.1\") != 0; ",
      d, " = __builtin_cpu_supports(\"pclmul\") != 0;"].}
    if cpuidPage(7, 0, addr ra, addr rb, addr rc, addr rd) == 0:
      rb = 0
    result = (a != 0, b != 0, c != 0 and (rb and (1.cuint shl 29)) != 0, d != 0)

  let
    cpuWays: tuple[aes, avx2, sha, clmul: bool] = askCpu()
    cpuHasAes*: bool = cpuWays.aes
    cpuHasAvx2*: bool = cpuWays.avx2
    cpuHasSha*: bool = cpuWays.sha
    cpuHasClmul*: bool = cpuWays.clmul
else:
  const
    cpuHasAes* = false
    cpuHasAvx2* = false
    cpuHasSha* = false
    cpuHasClmul* = false
