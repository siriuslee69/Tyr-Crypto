## -----------------------------------------------------------------
## ChaCha20 <- picks the fastest way this processor has
## -----------------------------------------------------------------
##
##   processor             way                                     per 16 KiB
##   ────────────────────  ──────────────────────────────────────  ──────────
##   x86 with AVX2         eight blocks at once (chacha20_wide)    fastest
##   ARM, x86 without      four at once (xchacha20_simd), when     middle
##   AVX2                  the build switched vector code on
##   anything else         one block at a time (chacha20_scalar)   slowest
##
## `chacha20_scalar` goes through `chacha20_wide` by itself.

import ./chacha20_scalar as scalar
import ../../helpers/cpu_ways

const
  hasFourWay = defined(sse2) or defined(neon) or defined(arm64) or
    defined(aarch64)

when hasFourWay:
  import ./xchacha20_simd as simd

const
  chacha20BlockSize* = scalar.chacha20BlockSize

proc requireChaCha20BlockRange*(initialCounter: uint32, byteLen: int) =
  ## Validate the public IETF counter range.
  scalar.requireChaCha20BlockRange(initialCounter, byteLen)

proc chacha20Block*(key, nonce: openArray[byte],
    counter: uint32 = 0'u32): array[chacha20BlockSize, byte] =
  ## Generate one block; the vector ways start at four.
  result = scalar.chacha20Block(key, nonce, counter)

proc chacha20XorInPlace*(key, nonce: openArray[byte], initialCounter: uint32,
    buffer: var openArray[byte]) =
  ## Transform a caller-owned buffer. Sealing and opening are the same call.
  when hasFourWay:
    if not cpuHasAvx2:
      simd.chacha20XorInPlaceSimd(key, nonce, initialCounter, buffer)
      return
  scalar.chacha20XorInPlace(key, nonce, initialCounter, buffer)

proc chacha20Xor*(key, nonce: openArray[byte], initialCounter: uint32,
    input: openArray[byte]): seq[byte] =
  ## Transform a copy of `input`.
  result = @input
  chacha20XorInPlace(key, nonce, initialCounter, result)

proc chacha20Xor*(key, nonce: openArray[byte], input: openArray[byte]): seq[byte] =
  ## Transform input starting from counter zero.
  result = chacha20Xor(key, nonce, 0'u32, input)

proc chacha20Stream*(key, nonce: openArray[byte], length: int,
    initialCounter: uint32 = 0'u32): seq[byte] =
  ## The keystream itself: what zeros turn into.
  if length < 0:
    raise newException(ValueError, "length must be non-negative")
  requireChaCha20BlockRange(initialCounter, length)
  result = newSeq[byte](length)
  chacha20XorInPlace(key, nonce, initialCounter, result)
