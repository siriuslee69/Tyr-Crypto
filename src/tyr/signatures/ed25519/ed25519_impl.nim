## --------------------------------------------------------------
## Ed25519 Impl <- pure Nim RFC 8032 signing and verification
## --------------------------------------------------------------
##
## Flow:
##   seed -> SHA-512 -> clamped scalar -> [scalar]B -> public key
##   msg  -> SHA-512(prefix || msg) -> R -> S -> signature
##
## Hardening:
##   - Signing and key derivation run constant time: the table of base-point
##     multiples is read in full for every digit, and the mod-L reduction
##     uses masks instead of branches (ed25519_points, ed25519_scalar).
##   - Verification only touches public data (signature, public key,
##     message), so it may skip additions where a digit is zero.
##   - Secret scratch (SHA-512 buffers, digests, clamped scalars, the
##     nonce and what the additions write down) is wiped with volatile
##     stores before the procs return.
##
## This module is intentionally self-contained.  It does not call C
## crypto backends, so the wrapper can use Ed25519 without libsodium.
##
## Why SHA-512 lives here:
##   RFC 8032 hard-wires Ed25519 to SHA-512 (the SHA-2 family).
##   The SHA3/SHAKE code in symmetric/sha3 is Keccak - a different
##   algorithm with different outputs - so it CANNOT be swapped in.
##   This embedded ed25519Sha512Hash is the only SHA-512 in the repo and is
##   verified by the RFC 8032 vectors in evaluation/tests/test_ed25519_custom.nim.

import ../../helpers/secure_memory
import ../../helpers/random
import ./ed25519_scalar
import ./ed25519_points

const
  ed25519SeedBytes* = 32
  ed25519PublicKeyBytes* = 32
  ed25519SecretKeyBytes* = 64
  ed25519SignatureBytes* = 64

type
  Ed25519Bytes32* = array[ed25519SeedBytes, byte]
  Ed25519Bytes64* = array[ed25519SignatureBytes, byte]
  Ed25519Keypair* = object
    publicKey*: seq[byte]
    secretKey*: seq[byte]

const
  sha512K: array[80, uint64] = [
    0x428a2f98d728ae22'u64, 0x7137449123ef65cd'u64,
    0xb5c0fbcfec4d3b2f'u64, 0xe9b5dba58189dbbc'u64,
    0x3956c25bf348b538'u64, 0x59f111f1b605d019'u64,
    0x923f82a4af194f9b'u64, 0xab1c5ed5da6d8118'u64,
    0xd807aa98a3030242'u64, 0x12835b0145706fbe'u64,
    0x243185be4ee4b28c'u64, 0x550c7dc3d5ffb4e2'u64,
    0x72be5d74f27b896f'u64, 0x80deb1fe3b1696b1'u64,
    0x9bdc06a725c71235'u64, 0xc19bf174cf692694'u64,
    0xe49b69c19ef14ad2'u64, 0xefbe4786384f25e3'u64,
    0x0fc19dc68b8cd5b5'u64, 0x240ca1cc77ac9c65'u64,
    0x2de92c6f592b0275'u64, 0x4a7484aa6ea6e483'u64,
    0x5cb0a9dcbd41fbd4'u64, 0x76f988da831153b5'u64,
    0x983e5152ee66dfab'u64, 0xa831c66d2db43210'u64,
    0xb00327c898fb213f'u64, 0xbf597fc7beef0ee4'u64,
    0xc6e00bf33da88fc2'u64, 0xd5a79147930aa725'u64,
    0x06ca6351e003826f'u64, 0x142929670a0e6e70'u64,
    0x27b70a8546d22ffc'u64, 0x2e1b21385c26c926'u64,
    0x4d2c6dfc5ac42aed'u64, 0x53380d139d95b3df'u64,
    0x650a73548baf63de'u64, 0x766a0abb3c77b2a8'u64,
    0x81c2c92e47edaee6'u64, 0x92722c851482353b'u64,
    0xa2bfe8a14cf10364'u64, 0xa81a664bbc423001'u64,
    0xc24b8b70d0f89791'u64, 0xc76c51a30654be30'u64,
    0xd192e819d6ef5218'u64, 0xd69906245565a910'u64,
    0xf40e35855771202a'u64, 0x106aa07032bbd1b8'u64,
    0x19a4c116b8d2d0c8'u64, 0x1e376c085141ab53'u64,
    0x2748774cdf8eeb99'u64, 0x34b0bcb5e19b48a8'u64,
    0x391c0cb3c5c95a63'u64, 0x4ed8aa4ae3418acb'u64,
    0x5b9cca4f7763e373'u64, 0x682e6ff3d6b2b8a3'u64,
    0x748f82ee5defb2fc'u64, 0x78a5636f43172f60'u64,
    0x84c87814a1f0ab72'u64, 0x8cc702081a6439ec'u64,
    0x90befffa23631e28'u64, 0xa4506cebde82bde9'u64,
    0xbef9a3f7b2c67915'u64, 0xc67178f2e372532b'u64,
    0xca273eceea26619c'u64, 0xd186b8c721c0c207'u64,
    0xeada7dd6cde0eb1e'u64, 0xf57d4f7fee6ed178'u64,
    0x06f067aa72176fba'u64, 0x0a637dc5a2c898a6'u64,
    0x113f9804bef90dae'u64, 0x1b710b35131c471b'u64,
    0x28db77f523047d84'u64, 0x32caab7b40c72493'u64,
    0x3c9ebe0a15c9bebc'u64, 0x431d67c49c100d4c'u64,
    0x4cc5d4becb3e42b6'u64, 0x597f299cfc657e2a'u64,
    0x5fcb6fab3ad6faec'u64, 0x6c44198c4a475817'u64
  ]



## Reference: [RFC-8032] sections 5.1.1-5.1.7, Ed25519 arithmetic, encoding, signing, and verification; implementation support for the family algorithms for `rotr64`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc rotr64(x: uint64, n: int): uint64 {.inline.} =
  result = (x shr n) or (x shl (64 - n))

## Reference: [RFC-8032] sections 5.1.1-5.1.7, Ed25519 arithmetic, encoding, signing, and verification; implementation support for the family algorithms for `load64Be`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc load64Be(A: openArray[byte], o: int): uint64 {.inline.} =
  result = (uint64(A[o]) shl 56) or (uint64(A[o + 1]) shl 48) or
    (uint64(A[o + 2]) shl 40) or (uint64(A[o + 3]) shl 32) or
    (uint64(A[o + 4]) shl 24) or (uint64(A[o + 5]) shl 16) or
    (uint64(A[o + 6]) shl 8) or uint64(A[o + 7])

## Reference: [RFC-8032] sections 5.1.1-5.1.7, Ed25519 arithmetic, encoding, signing, and verification; implementation support for the family algorithms for `store64Be`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc store64Be(A: var openArray[byte], o: int, v: uint64) {.inline.} =
  A[o] = byte((v shr 56) and 0xff'u64)
  A[o + 1] = byte((v shr 48) and 0xff'u64)
  A[o + 2] = byte((v shr 40) and 0xff'u64)
  A[o + 3] = byte((v shr 32) and 0xff'u64)
  A[o + 4] = byte((v shr 24) and 0xff'u64)
  A[o + 5] = byte((v shr 16) and 0xff'u64)
  A[o + 6] = byte((v shr 8) and 0xff'u64)
  A[o + 7] = byte(v and 0xff'u64)

## Reference: [RFC-8032] sections 5.1.1-5.1.7, Ed25519 arithmetic, encoding, signing, and verification; implementation support for the family algorithms for `ed25519Sha512Hash`; pitfall: preserve the cited equations, fixed bounds, and representation invariants.
proc ed25519Sha512Hash*(A: openArray[byte]): Ed25519Bytes64 =
  ## Ed25519's own embedded SHA-512, required by RFC 8032. Kept separate
  ## from `tyr/hashes/sha512` so the two can cross-check each other and
  ## so `import tyr` has one unambiguous `sha512Hash`.
  ## The input may be secret (seeds, nonce prefixes), so every internal
  ## copy of it - padded message, message schedule, working registers -
  ## is wiped with volatile stores when the proc returns.
  var
    h: array[8, uint64] = [
      0x6a09e667f3bcc908'u64, 0xbb67ae8584caa73b'u64,
      0x3c6ef372fe94f82b'u64, 0xa54ff53a5f1d36f1'u64,
      0x510e527fade682d1'u64, 0x9b05688c2b3e6c1f'u64,
      0x1f83d9abfb41bd6b'u64, 0x5be0cd19137e2179'u64
    ]
    msg: seq[byte] = @[]
    bitLen: uint64 = uint64(A.len) * 8'u64
    w: array[80, uint64] = default(array[80, uint64])
    a, b, c, d, e, f, g, hh: uint64 = 0'u64
    s0, s1, ch, maj, temp1, temp2: uint64 = 0'u64
    offset: int = 0
    i: int = 0
  if uint64(A.len) > uint64.high div 8'u64 or A.len > high(int) - 128:
    raise newException(ValueError, "SHA-512 input length is too large")
  defer:
    secureClearBytes(msg)
    secureClearPod(w)
    secureClearPod(h)
    secureClearPod(a)
    secureClearPod(b)
    secureClearPod(c)
    secureClearPod(d)
    secureClearPod(e)
    secureClearPod(f)
    secureClearPod(g)
    secureClearPod(hh)
    secureClearPod(s0)
    secureClearPod(s1)
    secureClearPod(ch)
    secureClearPod(maj)
    secureClearPod(temp1)
    secureClearPod(temp2)
  msg = newSeqOfCap[byte](A.len + 128)
  for inputByte in A:
    msg.add(inputByte)
  msg.add(0x80'u8)
  while (msg.len mod 128) != 112:
    msg.add(0'u8)
  i = 0
  while i < 8:
    msg.add(0'u8)
    inc i
  i = 7
  while i >= 0:
    msg.add(byte((bitLen shr (8 * i)) and 0xff'u64))
    dec i
  while offset < msg.len:
    i = 0
    while i < 16:
      w[i] = load64Be(msg, offset + 8 * i)
      inc i
    while i < 80:
      s0 = rotr64(w[i - 15], 1) xor rotr64(w[i - 15], 8) xor (w[i - 15] shr 7)
      s1 = rotr64(w[i - 2], 19) xor rotr64(w[i - 2], 61) xor (w[i - 2] shr 6)
      w[i] = w[i - 16] + s0 + w[i - 7] + s1
      inc i
    a = h[0]
    b = h[1]
    c = h[2]
    d = h[3]
    e = h[4]
    f = h[5]
    g = h[6]
    hh = h[7]
    i = 0
    while i < 80:
      s1 = rotr64(e, 14) xor rotr64(e, 18) xor rotr64(e, 41)
      ch = (e and f) xor ((not e) and g)
      temp1 = hh + s1 + ch + sha512K[i] + w[i]
      s0 = rotr64(a, 28) xor rotr64(a, 34) xor rotr64(a, 39)
      maj = (a and b) xor (a and c) xor (b and c)
      temp2 = s0 + maj
      hh = g
      g = f
      f = e
      e = d + temp1
      d = c
      c = b
      b = a
      a = temp1 + temp2
      inc i
    h[0] = h[0] + a
    h[1] = h[1] + b
    h[2] = h[2] + c
    h[3] = h[3] + d
    h[4] = h[4] + e
    h[5] = h[5] + f
    h[6] = h[6] + g
    h[7] = h[7] + hh
    offset = offset + 128
  i = 0
  while i < 8:
    store64Be(result, i * 8, h[i])
    inc i

include ./ed25519_sign_verify
