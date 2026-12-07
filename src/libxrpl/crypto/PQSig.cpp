//------------------------------------------------------------------------------
/*
    This file is part of rippled: https://github.com/ripple/rippled
    Copyright (c) 2012, 2013 Ripple Labs Inc.

    Permission to use, copy, modify, and/or distribute this software for any
    purpose  with  or without fee is hereby granted, provided that the above
    copyright notice and this permission notice appear in all copies.

    THE  SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
    WITH  REGARD  TO  THIS  SOFTWARE  INCLUDING  ALL  IMPLIED  WARRANTIES  OF
    MERCHANTABILITY  AND  FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
    ANY  SPECIAL ,  DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
    WHATSOEVER  RESULTING  FROM  LOSS  OF USE, DATA OR PROFITS, WHETHER IN AN
    ACTION  OF  CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
    OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
*/
//==============================================================================

#include <xrpl/crypto/PQSig.h>

extern "C" {
#include "api.h"
}

#include "slh_dsa.h"
#include "xahau_pq_random.h"

namespace ripple::pq {
namespace {

static_assert(
    PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES == mldsa44PublicKeySize);
static_assert(
    PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES == mldsa44SecretKeySize);
static_assert(PQCLEAN_MLDSA44_CLEAN_CRYPTO_BYTES == mldsa44SignatureSize);

}  // namespace

bool
mldsa44KeyGenFromSeed(
    std::uint8_t* publicKey,
    std::uint8_t* secretKey,
    std::uint8_t const* seed)
{
    return PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair_internal(
               publicKey, secretKey, seed) == 0;
}

bool
mldsa44KeyGen(std::uint8_t* publicKey, std::uint8_t* secretKey)
{
    return PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(publicKey, secretKey) == 0;
}

bool
mldsa44Sign(
    std::uint8_t* signature,
    std::uint8_t const* message,
    std::size_t messageSize,
    std::uint8_t const* context,
    std::size_t contextSize,
    std::uint8_t const* rnd,
    std::uint8_t const* secretKey)
{
    std::size_t sigLen = 0;
    if (PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature_ctx_rnd(
            signature,
            &sigLen,
            message,
            messageSize,
            context,
            contextSize,
            rnd,
            secretKey) != 0)
        return false;
    return sigLen == mldsa44SignatureSize;
}

bool
mldsa44Verify(
    std::uint8_t const* message,
    std::size_t messageSize,
    std::uint8_t const* signature,
    std::size_t signatureSize,
    std::uint8_t const* context,
    std::size_t contextSize,
    std::uint8_t const* publicKey)
{
    return PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify_ctx(
               signature,
               signatureSize,
               message,
               messageSize,
               context,
               contextSize,
               publicKey) == 0;
}

bool
mldsa44SignInternal(
    std::uint8_t* signature,
    std::uint8_t const* message,
    std::size_t messageSize,
    std::uint8_t const* rnd,
    std::uint8_t const* secretKey)
{
    if (rnd == nullptr)
        return false;
    std::size_t sigLen = 0;
    if (PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature_internal(
            signature, &sigLen, message, messageSize, rnd, secretKey) != 0)
        return false;
    return sigLen == mldsa44SignatureSize;
}

bool
mldsa44VerifyInternal(
    std::uint8_t const* message,
    std::size_t messageSize,
    std::uint8_t const* signature,
    std::size_t signatureSize,
    std::uint8_t const* publicKey)
{
    return PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify_internal(
               signature, signatureSize, message, messageSize, publicKey) == 0;
}

bool
slhDsaSha2_128sKeyGenFromSeed(
    std::uint8_t* publicKey,
    std::uint8_t* secretKey,
    std::uint8_t const* skSeed,
    std::uint8_t const* skPrf,
    std::uint8_t const* pkSeed)
{
    return slh_keygen_internal(
               secretKey,
               publicKey,
               skSeed,
               skPrf,
               pkSeed,
               &slh_dsa_sha2_128s) == 0;
}

bool
slhDsaSha2_128sKeyGen(std::uint8_t* publicKey, std::uint8_t* secretKey)
{
    // xahau_pq_random aborts when RAND_bytes fails, so this returns 0 or
    // does not return.
    return slh_keygen(
               secretKey, publicKey, xahau_pq_random, &slh_dsa_sha2_128s) == 0;
}

bool
slhDsaSha2_128sSign(
    std::uint8_t* signature,
    std::uint8_t const* message,
    std::size_t messageSize,
    std::uint8_t const* context,
    std::size_t contextSize,
    std::uint8_t const* addrnd,
    std::uint8_t const* secretKey)
{
    auto const n = slh_sign(
        signature,
        message,
        messageSize,
        context,
        contextSize,
        secretKey,
        addrnd,
        &slh_dsa_sha2_128s);
    return n == slhDsaSha2_128sSignatureSize;
}

bool
slhDsaSha2_128sVerify(
    std::uint8_t const* message,
    std::size_t messageSize,
    std::uint8_t const* signature,
    std::size_t signatureSize,
    std::uint8_t const* context,
    std::size_t contextSize,
    std::uint8_t const* publicKey)
{
    return slh_verify(
               message,
               messageSize,
               signature,
               signatureSize,
               context,
               contextSize,
               publicKey,
               &slh_dsa_sha2_128s) == 1;
}

bool
slhDsaSha2_128sSignInternal(
    std::uint8_t* signature,
    std::uint8_t const* message,
    std::size_t messageSize,
    std::uint8_t const* addrnd,
    std::uint8_t const* secretKey)
{
    auto const n = slh_sign_internal(
        signature, message, messageSize, secretKey, addrnd, &slh_dsa_sha2_128s);
    return n == slhDsaSha2_128sSignatureSize;
}

bool
slhDsaSha2_128sVerifyInternal(
    std::uint8_t const* message,
    std::size_t messageSize,
    std::uint8_t const* signature,
    std::size_t signatureSize,
    std::uint8_t const* publicKey)
{
    return slh_verify_internal(
               message,
               messageSize,
               signature,
               signatureSize,
               publicKey,
               &slh_dsa_sha2_128s) == 1;
}

}  // namespace ripple::pq
