## otter:vectors - the key, nonce and text below are published (RFC 8439, 2.4.2).
##
## ChaCha20 for long inputs: the eight-blocks-at-once way gives the bytes that
## single blocks give, at every length and at every place it can stop.

import std/unittest
import ../../src/tyr/ciphers/chacha/chacha20_scalar
import ./helpers

proc byBlocks(key, nonce: seq[byte], counter: uint32, l: int): seq[byte] =
  ## l stream bytes, one block after the other.
  var c: uint32 = counter
  while result.len < l:
    result.add(chacha20Block(key, nonce, c))
    c = c + 1
  result.setLen(l)

suite "chacha20, long inputs":
  test "RFC 8439 text":
    var
      key: seq[byte] = @[]
      text = toBytes("Ladies and Gentlemen of the class of '99: If I could offer you " &
        "only one tip for the future, sunscreen would be it.")
    for i in 0 .. 31:
      key.add(byte(i))
    check chacha20Xor(key, hexToBytes("000000000000004a00000000"), 1, text) ==
      hexToBytes("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b" &
        "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8" &
        "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736" &
        "5af90bbf74a35be6b40b8eedf2785e42874d")

  test "every length agrees with single blocks":
    var
      key = toBytes("0123456789abcdef0123456789abcdef")
      nonce = toBytes("abcdefghijkl")
      whole = byBlocks(key, nonce, 7, 2700)
    for l in [0, 1, 63, 64, 65, 511, 512, 513, 575, 576, 1023, 1024, 1025, 1600, 2560, 2700]:
      check chacha20Stream(key, nonce, l, 7) == whole[0 ..< l]

  test "the last counters are used, one more is refused":
    var
      key = toBytes("0123456789abcdef0123456789abcdef")
      nonce = toBytes("abcdefghijkl")
    check chacha20Stream(key, nonce, 640, uint32.high - 9) ==
      byBlocks(key, nonce, uint32.high - 9, 640)
    expect ValueError:
      discard chacha20Stream(key, nonce, 641, uint32.high - 9)
