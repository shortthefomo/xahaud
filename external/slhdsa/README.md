# SLH-DSA-SHA2-128s (FIPS 205)

Sources from [pq-code-package/slhdsa-c](https://github.com/pq-code-package/slhdsa-c)
commit `4d41884ab277ad7511fdc54123744a565b79b9a1`. License: Apache-2.0 OR ISC
OR MIT, see `LICENSE`.

Only the SHA2 instantiation is compiled (`slh_dsa_sha2_128s`). SHAKE and the
pre-hash API are not compiled, so this library does not export Keccak symbols
next to PQClean's SHAKE.

Empty context is the external function: `slh_sign` / `slh_verify` with a
context length of 0. That is the FIPS domain separator in front of the
message. The internal function is `slh_sign_internal` / `slh_verify_internal`.
Deterministic signing passes a null `addrnd` (FIPS uses `PK.seed`). Hedged
signing passes 16 bytes from `RAND_bytes`.

The upstream tree says it is not yet recommended for production. It is the
maintained C implementation of final FIPS 205, and the known-answer tests
check it against the NIST ACVP FIPS 205 vectors.
