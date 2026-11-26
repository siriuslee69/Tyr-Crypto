## ---------------------------------------------------------------------
## PEM Write <- DER bytes as the text block files and mails carry
## ---------------------------------------------------------------------
##
##   -----BEGIN CERTIFICATE REQUEST-----
##   MIIBXTCB...            base64, 64 characters to a line
##   -----END CERTIFICATE REQUEST-----
##
## The reading half is pem.nim.

import std/base64
import runePragmas

proc encodePemBlock*(label: string; der: openArray[byte]): string {.
    role: dataWriter.} =
  ## label/der: the label ("CERTIFICATE REQUEST", "EC PRIVATE KEY") and the
  ## DER bytes -> the PEM text, ending in a line feed.
  var
    text: string = encode(der)
    i: int = 0
  result = "-----BEGIN " & label & "-----\n"
  while i < text.len:
    result.add(text[i ..< min(i + 64, text.len)] & "\n")
    i = i + 64
  result.add("-----END " & label & "-----\n")
