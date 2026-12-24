## ------------------------------------------------------------------
## CPU ways <- which fast instructions THIS processor has
## ------------------------------------------------------------------
##
## Asked once when the program starts, so one built program runs on every x86
## machine and is fast on the newer ones. No build switch is needed:
##
##   cpuHasAes    AES rounds in hardware
##   cpuHasAvx2   eight 32-bit numbers in one step
##
## A routine that uses them is given `codegenDecl: aesOnly` or
## `avx2Only` (only that routine may contain the instructions) and is called
## only behind `if cpuHasAes:`.

const
  cpuWaysBuilt* = (defined(amd64) or defined(i386)) and
    (defined(gcc) or defined(clang) or defined(llvm_gcc)) and not defined(js)
    ## The compiler can put such instructions into single routines.

when cpuWaysBuilt:
  const
    aesOnly* = "__attribute__((target(\"aes,sse2\"))) $# $#$#"
      ## `{.pragma: withAes, codegenDecl: aesOnly.}` in the module that needs it.
    avx2Only* = "__attribute__((target(\"avx2\"))) $# $#$#"

  proc askCpu(): tuple[aes, avx2: bool] =
    ## The compiler's own question; for avx2 it also asks whether the operating
    ## system keeps the wide registers.
    var a, b: cint = 0
    {.emit: ["__builtin_cpu_init(); ", a, " = __builtin_cpu_supports(\"aes\") != 0; ",
      b, " = __builtin_cpu_supports(\"avx2\") != 0;"].}
    result = (a != 0, b != 0)

  let
    cpuWays: tuple[aes, avx2: bool] = askCpu()
    cpuHasAes*: bool = cpuWays.aes
    cpuHasAvx2*: bool = cpuWays.avx2
else:
  const
    cpuHasAes* = false
    cpuHasAvx2* = false
