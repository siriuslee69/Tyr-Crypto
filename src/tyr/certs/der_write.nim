## ---------------------------------------------------------------------
## DER Write <- the writing half of der.nim: bytes for the shapes X.509 needs
## ---------------------------------------------------------------------
##
## Every DER value is  tag, length, content:
##
##   SEQUENCE { INTEGER 5, UTF8String "hi" }
##   30 07  02 01 05  0c 02 68 69
##   |  |   |  |  |   |  |  +-- content "hi"
##   |  |   |  |  |   |  +----- length 2
##   |  |   |  |  |   +-------- tag 0c = UTF8String
##   |  |   +--+--+------------- INTEGER, length 1, value 5
##   |  +----------------------- length 7 (the two parts together)
##   +-------------------------- tag 30 = SEQUENCE
##
## A length under 128 is one byte; longer is 0x80 + the number of length bytes,
## then the length big-endian (256 -> 82 01 00). An INTEGER is the shortest
## two's-complement form: a leading 00 only when the top bit would otherwise
## make it negative. Each routine here returns the bytes of ONE value, so they
## nest by plain concatenation.

import std/strutils
import runePragmas

const
  derTagIntegerW* = 0x02'u8
  derTagBitStringW* = 0x03'u8
  derTagOctetStringW* = 0x04'u8
  derTagUtf8W* = 0x0C'u8
  derTagSequenceW* = 0x30'u8
  derTagSetW* = 0x31'u8

proc derLength*(n: int): seq[byte] {.role: dataWriter.} =
  ## n: a content length -> its DER length bytes (short form under 128).
  var
    t: int = n
    b: seq[byte] = @[]
  if n < 0x80:
    return @[byte(n)]
  while t > 0:
    b.insert(byte(t and 0xFF), 0)
    t = t shr 8
  result = @[byte(0x80 + b.len)]
  result.add(b)

proc derTlv*(tag: byte; body: openArray[byte]): seq[byte] {.role: dataWriter.} =
  ## tag/body: a tag byte and a content -> tag, length, content.
  result = @[tag]
  result.add(derLength(body.len))
  result.add(body)

proc joined(parts: openArray[seq[byte]]): seq[byte] {.role: helper.} =
  ## parts -> all of them back to back.
  result = @[]
  for p in parts:
    result.add(p)

proc derSequence*(parts: openArray[seq[byte]]): seq[byte] {.role: dataWriter.} =
  ## parts: finished values -> a SEQUENCE holding them in this order.
  result = derTlv(derTagSequenceW, joined(parts))

proc derSet*(parts: openArray[seq[byte]]): seq[byte] {.role: dataWriter.} =
  ## parts: finished values -> a SET holding them. A SET with more than one
  ## member must be sorted by its DER bytes; the callers here write one.
  result = derTlv(derTagSetW, joined(parts))

proc derInteger*(b: openArray[byte]): seq[byte] {.role: dataWriter.} =
  ## b: an unsigned big-endian number -> the shortest INTEGER for it.
  var
    i: int = 0
    body: seq[byte] = @[]
  while i + 1 < b.len and b[i] == 0'u8:
    i = i + 1
  if b.len == 0:
    body = @[0'u8]
  else:
    body = @(b[i .. ^1])
  if (body[0] and 0x80'u8) != 0'u8:
    body.insert(0'u8, 0)
  result = derTlv(derTagIntegerW, body)

proc derSmallInteger*(v: int): seq[byte] {.role: dataWriter.} =
  ## v: a small non-negative number -> an INTEGER.
  var
    t: int = v
    b: seq[byte] = @[]
  if v < 0:
    raise newException(ValueError, "derSmallInteger writes non-negative numbers")
  while t > 0:
    b.insert(byte(t and 0xFF), 0)
    t = t shr 8
  result = derInteger(b)

proc base128*(n: int): seq[byte] {.role: dataWriter.} =
  ## n: a non-negative number -> groups of 7 bits, the top bit set on every
  ## byte but the last (the way OBJECT IDENTIFIER parts are written):
  ## 840 -> 86 48.
  var
    t: int = n shr 7
  result = @[byte(n and 0x7F)]
  while t > 0:
    result.insert(byte((t and 0x7F) or 0x80), 0)
    t = t shr 7

proc derOid*(oid: string): seq[byte] {.role: dataWriter.} =
  ## oid: dotted digits such as "1.2.840.10045.4.3.2" -> an OBJECT IDENTIFIER.
  ## The first two numbers share one byte (40 * first + second); every other
  ## number is written by `base128`.
  var
    parts: seq[string] = oid.split('.')
    nums: seq[int] = @[]
    body: seq[byte] = @[]
  if parts.len < 2:
    raise newException(ValueError, "an OID needs at least two numbers")
  for p in parts:
    if p.len == 0 or p.len > 9 or not p.allCharsInSet({'0' .. '9'}):
      raise newException(ValueError, "an OID is dotted digits")
    nums.add(parseInt(p))
  body.add(byte(nums[0] * 40 + nums[1]))
  for k in 2 ..< nums.len:
    body.add(base128(nums[k]))
  result = derTlv(0x06'u8, body)

proc derUtf8*(s: string): seq[byte] {.role: dataWriter.} =
  ## s -> a UTF8String.
  result = derTlv(derTagUtf8W, s.toOpenArrayByte(0, s.high))

proc derBitString*(b: openArray[byte]): seq[byte] {.role: dataWriter.} =
  ## b: whole bytes -> a BIT STRING with no unused bits.
  var
    body: seq[byte] = @[0'u8]
  body.add(b)
  result = derTlv(derTagBitStringW, body)

proc derOctetString*(b: openArray[byte]): seq[byte] {.role: dataWriter.} =
  ## b -> an OCTET STRING.
  result = derTlv(derTagOctetStringW, b)

proc derContext*(n: int; constructed: bool;
    body: openArray[byte]): seq[byte] {.role: dataWriter.} =
  ## n/constructed/body: a context tag [n] (0 .. 30), whether it holds other
  ## values, and the content -> the value.
  var
    tag: int = 0x80 or n
  if n < 0 or n > 30:
    raise newException(ValueError, "context tags 0 .. 30 only")
  if constructed:
    tag = tag or 0x20
  result = derTlv(byte(tag), body)
