# NIST ACVP known-answer vectors

Subset of [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server)
commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, revisions `FIPS204` and
`FIPS205` (not `FIPS204-tr1` or `FIPS205-tr1`). `SHA256SUMS` is the sha256 of
each source file. Hex fields in the JSON are copied from those files.
Expected public keys, secret keys, and signatures were not produced by this
repository.

`mldsa44.json` is ML-DSA-44. `slh-dsa-sha2-128s.json` is SLH-DSA-SHA2-128s.

Included:

- every keyGen case for that parameter set
- external pure signature generation with an empty context, deterministic
  and hedged
- one internal signature generation, deterministic and hedged
  (`externalMu` false; not pre-hash)
- external signature verification with an empty context (the published
  cases are rejects) and one external accept
- one internal signature verification accept and one reject

Pre-hash and external-μ groups are not included. A deterministic ML-DSA
`rnd` is 32 zero bytes. A deterministic SLH-DSA signature uses a null
`addrnd`.
