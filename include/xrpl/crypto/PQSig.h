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

#ifndef XRPL_CRYPTO_PQSIG_H_INCLUDED
#define XRPL_CRYPTO_PQSIG_H_INCLUDED

#include <cstddef>
#include <cstdint>

namespace ripple::pq {

/** FIPS 204 ML-DSA-44 sizes, in bytes. */
inline constexpr std::size_t mldsa44PublicKeySize = 1312;
inline constexpr std::size_t mldsa44SecretKeySize = 2560;
inline constexpr std::size_t mldsa44SignatureSize = 2420;
inline constexpr std::size_t mldsa44SeedSize = 32;
inline constexpr std::size_t mldsa44RndSize = 32;

/** FIPS 205 SLH-DSA-SHA2-128s sizes, in bytes. */
inline constexpr std::size_t slhDsaSha2_128sPublicKeySize = 32;
inline constexpr std::size_t slhDsaSha2_128sSecretKeySize = 64;
inline constexpr std::size_t slhDsaSha2_128sSignatureSize = 7856;
inline constexpr std::size_t slhDsaSha2_128sN = 16;

/** ML-DSA.KeyGen_internal. `seed` is 32 bytes. Returns false on failure. */
bool
mldsa44KeyGenFromSeed(
    std::uint8_t* publicKey,
    std::uint8_t* secretKey,
    std::uint8_t const* seed);

/** ML-DSA.KeyGen. Draws the seed from RAND_bytes and aborts if that fails. */
bool
mldsa44KeyGen(std::uint8_t* publicKey, std::uint8_t* secretKey);

/**
 * External ML-DSA.Sign.
 *
 * An empty context is `context == nullptr` and `contextSize == 0`, which is
 * the FIPS prefix `0x00 || 0x00` in front of the message. It is not
 * Sign_internal. `rnd == nullptr` draws 32 bytes from RAND_bytes. A non-null
 * `rnd` is used as-is (32 zero bytes is the deterministic signer).
 */
bool
mldsa44Sign(
    std::uint8_t* signature,
    std::uint8_t const* message,
    std::size_t messageSize,
    std::uint8_t const* context,
    std::size_t contextSize,
    std::uint8_t const* rnd,
    std::uint8_t const* secretKey);

bool
mldsa44Verify(
    std::uint8_t const* message,
    std::size_t messageSize,
    std::uint8_t const* signature,
    std::size_t signatureSize,
    std::uint8_t const* context,
    std::size_t contextSize,
    std::uint8_t const* publicKey);

/** ML-DSA.Sign_internal. `message` is M'. `rnd` is 32 bytes. */
bool
mldsa44SignInternal(
    std::uint8_t* signature,
    std::uint8_t const* message,
    std::size_t messageSize,
    std::uint8_t const* rnd,
    std::uint8_t const* secretKey);

/** ML-DSA.Verify_internal. `message` is M'. */
bool
mldsa44VerifyInternal(
    std::uint8_t const* message,
    std::size_t messageSize,
    std::uint8_t const* signature,
    std::size_t signatureSize,
    std::uint8_t const* publicKey);

/** SLH-DSA.KeyGen_internal. Each seed is 16 bytes. */
bool
slhDsaSha2_128sKeyGenFromSeed(
    std::uint8_t* publicKey,
    std::uint8_t* secretKey,
    std::uint8_t const* skSeed,
    std::uint8_t const* skPrf,
    std::uint8_t const* pkSeed);

/** SLH-DSA.KeyGen. Aborts if RAND_bytes fails. */
bool
slhDsaSha2_128sKeyGen(std::uint8_t* publicKey, std::uint8_t* secretKey);

/**
 * External SLH-DSA.Sign.
 *
 * Empty context is a null context with size 0. `addrnd == nullptr` is the
 * deterministic signer (FIPS uses PK.seed). Otherwise `addrnd` is 16 bytes.
 */
bool
slhDsaSha2_128sSign(
    std::uint8_t* signature,
    std::uint8_t const* message,
    std::size_t messageSize,
    std::uint8_t const* context,
    std::size_t contextSize,
    std::uint8_t const* addrnd,
    std::uint8_t const* secretKey);

bool
slhDsaSha2_128sVerify(
    std::uint8_t const* message,
    std::size_t messageSize,
    std::uint8_t const* signature,
    std::size_t signatureSize,
    std::uint8_t const* context,
    std::size_t contextSize,
    std::uint8_t const* publicKey);

/** SLH-DSA.Sign_internal. `addrnd` null is deterministic. */
bool
slhDsaSha2_128sSignInternal(
    std::uint8_t* signature,
    std::uint8_t const* message,
    std::size_t messageSize,
    std::uint8_t const* addrnd,
    std::uint8_t const* secretKey);

bool
slhDsaSha2_128sVerifyInternal(
    std::uint8_t const* message,
    std::size_t messageSize,
    std::uint8_t const* signature,
    std::size_t signatureSize,
    std::uint8_t const* publicKey);

}  // namespace ripple::pq

#endif
