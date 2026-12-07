# ML-DSA-44 (FIPS 204)

PQClean `common/` (SHAKE only) and `crypto_sign/ml-dsa-44/clean`, from
[PQClean](https://github.com/PQClean/PQClean) commit
`0586a824fc0d49df0b6b6e9179d8d15d06d0974f`. License: CC0, see `ml-dsa-44/LICENSE`.

This is the FIPS 204 ML-DSA-44 clean implementation (expanded secret key,
context string, hedged `rnd`). It is not the round-3 Dilithium submission.

`sign.c` keeps that algorithm and adds three entry points so the NIST ACVP
vectors can be checked without changing the external path:

- `crypto_sign_keypair_internal` takes the 32-byte FIPS seed.
- `crypto_sign_signature_ctx_rnd` is external Sign with a caller-supplied
  `rnd` (`NULL` draws it from `RAND_bytes`).
- `crypto_sign_signature_internal` / `crypto_sign_verify_internal` are
  FIPS 204 Sign_internal / Verify_internal. The message is already `M'`.

`common/randombytes.c` is ours. It calls `RAND_bytes` and aborts if that
fails. `xahau_pq_set_random` overrides the generator on the calling thread.

`common/aes` and `common/sha2` are not vendored. ML-DSA-44 does not use them.
SPHINCS+ is not vendored. Round-3 SPHINCS+ is not FIPS 205.
