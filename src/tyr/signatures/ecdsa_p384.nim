## ---------------------------------------------
## | ECDSA P-384 <- public surface
## ---------------------------------------------
##
## Verification of signatures made under NIST P-384 (secp384r1) keys: what a
## certificate chain needs where the web's certificate authorities use P-384.
## Classical, not post-quantum. No signing and no key agreement here.
##
## The full implementation lives in `./ecdsa_p384/`. This file is the
## list of what callers may use; it holds no logic of its own.

import ./ecdsa_p384/ecdsa_p384

export ecdsa_p384
