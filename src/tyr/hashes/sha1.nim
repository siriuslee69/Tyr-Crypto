## -----------------------------------------
## | SHA-1 <- public surface
## -----------------------------------------
##
## 20-byte hash from 1995. BROKEN as a safety measure: two different files with
## the same SHA-1 can be made on purpose. It is here because three old formats
## name things with it and cannot be spoken without it:
##
##   git object names     TOTP / HOTP codes (RFC 4226)     WebSocket handshakes
##
## For anything new take `tyr/hashes/blake3` or `tyr/hashes/sha256`. `digest(...)`
## in `tyr/hashes` leaves SHA-1 out on purpose.
##
## The full implementation lives in `./sha1/`. This file is the list of what
## callers may use; it holds no logic of its own.

import ./sha1/sha1

export sha1
