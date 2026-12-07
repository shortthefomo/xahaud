#ifndef PQCLEAN_MLDSA44_CLEAN_API_H
#define PQCLEAN_MLDSA44_CLEAN_API_H

#include <stddef.h>
#include <stdint.h>

#define PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES 1312
#define PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES 2560
#define PQCLEAN_MLDSA44_CLEAN_CRYPTO_BYTES 2420
#define PQCLEAN_MLDSA44_CLEAN_CRYPTO_ALGNAME "ML-DSA-44"

int PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(uint8_t *pk, uint8_t *sk);

/* FIPS 204 ML-DSA.KeyGen_internal. seed is 32 bytes. */
int PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair_internal(uint8_t *pk, uint8_t *sk,
        const uint8_t seed[32]);

int PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature_ctx(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen,
        const uint8_t *ctx, size_t ctxlen,
        const uint8_t *sk);

/* External Sign with a caller-supplied 32-byte rnd. rnd NULL draws it. */
int PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature_ctx_rnd(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen,
        const uint8_t *ctx, size_t ctxlen,
        const uint8_t rnd[32],
        const uint8_t *sk);

/* FIPS 204 ML-DSA.Sign_internal. m is M'. rnd is 32 bytes. */
int PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature_internal(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen,
        const uint8_t rnd[32],
        const uint8_t *sk);

int PQCLEAN_MLDSA44_CLEAN_crypto_sign_ctx(uint8_t *sm, size_t *smlen,
        const uint8_t *m, size_t mlen,
        const uint8_t *ctx, size_t ctxlen,
        const uint8_t *sk);

int PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify_ctx(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen,
        const uint8_t *ctx, size_t ctxlen,
        const uint8_t *pk);

/* FIPS 204 ML-DSA.Verify_internal. m is M'. */
int PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify_internal(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen,
        const uint8_t *pk);

int PQCLEAN_MLDSA44_CLEAN_crypto_sign_open_ctx(uint8_t *m, size_t *mlen,
        const uint8_t *sm, size_t smlen,
        const uint8_t *ctx, size_t ctxlen,
        const uint8_t *pk);

int PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(uint8_t *sig, size_t *siglen,
        const uint8_t *m, size_t mlen,
        const uint8_t *sk);

int PQCLEAN_MLDSA44_CLEAN_crypto_sign(uint8_t *sm, size_t *smlen,
                                      const uint8_t *m, size_t mlen,
                                      const uint8_t *sk);

int PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(const uint8_t *sig, size_t siglen,
        const uint8_t *m, size_t mlen,
        const uint8_t *pk);

int PQCLEAN_MLDSA44_CLEAN_crypto_sign_open(uint8_t *m, size_t *mlen,
        const uint8_t *sm, size_t smlen,
        const uint8_t *pk);

#endif
