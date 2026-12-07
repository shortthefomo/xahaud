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

#ifndef RIPPLE_PROTOCOL_PQKEY_H_INCLUDED
#define RIPPLE_PROTOCOL_PQKEY_H_INCLUDED

#include <xrpl/basics/Blob.h>
#include <xrpl/basics/Slice.h>
#include <xrpl/crypto/PQSig.h>
#include <xrpl/protocol/AccountID.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <string_view>

namespace ripple::pq {

/** On-wire type bytes. 0xE0–0xEF is reserved, except 0xED (classic Ed25519). */
inline constexpr std::uint8_t keyTypeHybrid = 0xE1;
inline constexpr std::uint8_t keyTypeSlhDsa = 0xE2;
/** Reserved so Falcon-512 can be added without taking a new range. */
inline constexpr std::uint8_t keyTypeFalconReserved = 0xE3;
/**
 * Cache discriminator for a bare ML-DSA-44 key. That key has no type byte.
 * It is not written on the wire.
 */
inline constexpr std::uint8_t cacheTypeBareMlDsa = 0x00;

inline constexpr std::size_t ed25519PublicKeySize = 32;
inline constexpr std::size_t ed25519SecretKeySize = 32;
inline constexpr std::size_t ed25519SignatureSize = 64;

/** 0xE1 || ML-DSA-44 pk || raw Ed25519 pk. */
inline constexpr std::size_t hybridPublicKeySize =
    1 + mldsa44PublicKeySize + ed25519PublicKeySize;
/** ML-DSA-44 sig || Ed25519 sig. */
inline constexpr std::size_t hybridSignatureSize =
    mldsa44SignatureSize + ed25519SignatureSize;
/** ML-DSA-44 sk || Ed25519 sk. The Ed25519 half is the raw 32-byte seed. */
inline constexpr std::size_t hybridSecretKeySize =
    mldsa44SecretKeySize + ed25519SecretKeySize;

/** 0xE2 || SLH-DSA-SHA2-128s pk. */
inline constexpr std::size_t slhPublicKeySize =
    1 + slhDsaSha2_128sPublicKeySize;
inline constexpr std::size_t slhSignatureSize = slhDsaSha2_128sSignatureSize;
inline constexpr std::size_t slhSecretKeySize = slhDsaSha2_128sSecretKeySize;

/** Largest public key preflight accepts. A larger field never reaches verify.
 */
inline constexpr std::size_t maxSigningPublicKeyBytes = hybridPublicKeySize;
/** Largest signature preflight accepts. Classic signatures are smaller. */
inline constexpr std::size_t maxSignatureBytes = slhSignatureSize;

/**
 * Synthetic hook-instruction costs. The guard prices every util_verify at the
 * SLH-DSA cost. Runtime charges the cost of the key that was actually used.
 */
inline constexpr std::uint32_t mldsaVerifyInstructionCost = 4096;
inline constexpr std::uint32_t slhVerifyInstructionCost = 16384;

/**
 * Both halves sign this label, then the full on-wire public key, then the
 * message. The label has no trailing NUL.
 */
inline constexpr std::string_view hybridDomainLabel{
    "XahauHybrid-MLDSA44-Ed25519-v1"};

enum class KeyForm : std::uint8_t {
    Classic,
    Hybrid,
    Slh,
    /** AlphaNet's bare 1,312-byte ML-DSA-44 key. No type prefix. */
    MlDsa44,
    /** A byte in the PQ range that is not an accepted encoding. */
    Reserved,
    Other
};

[[nodiscard]] inline bool
isPqTypeByte(std::uint8_t first) noexcept
{
    return first >= 0xE0 && first <= 0xEF && first != 0xED;
}

[[nodiscard]] inline bool
publicKeyTooLarge(Slice publicKey) noexcept
{
    return publicKey.size() > maxSigningPublicKeyBytes;
}

[[nodiscard]] inline bool
signatureTooLarge(Slice signature) noexcept
{
    return signature.size() > maxSignatureBytes;
}

/**
 * Classify a public key by its on-wire bytes.
 *
 * A key of exactly 1,312 bytes is bare ML-DSA-44 even when its first byte
 * lands in the PQ range. Hybrid and SLH-DSA are recognized only at their
 * exact lengths.
 */
[[nodiscard]] KeyForm
keyForm(Slice publicKey) noexcept;

/** Hybrid or SLH-DSA. These are the keys a transaction may sign with. */
[[nodiscard]] bool
isNativeSigningKey(Slice publicKey) noexcept;

/**
 * Classic, hybrid, SLH-DSA, or bare ML-DSA-44. Bare ML-DSA-44 verifies and
 * hashes to an account id, and is not accepted as sfSigningPubKey.
 */
[[nodiscard]] bool
isVerifiableKey(Slice publicKey) noexcept;

/** Exact signature length for a PQ form. Classic signatures vary. */
[[nodiscard]] std::optional<std::size_t>
expectedSignatureSize(KeyForm form) noexcept;

/**
 * Account id of a classic key or a recognized PQ key.
 *
 * This is RIPEMD160(SHA256(on-wire bytes)), the same function as
 * calcAccountID, over the full slice. It does not construct PublicKey.
 * The hybrid id covers both public keys, so neither half is that account.
 */
[[nodiscard]] std::optional<AccountID>
accountFromKey(Slice publicKey);

/**
 * Instruction cost of verifying this key, when it is a PQ key.
 * Classic keys are unchanged and return nullopt.
 */
[[nodiscard]] std::optional<std::uint32_t>
verifyInstructionCost(Slice publicKey) noexcept;

/**
 * Wipe-on-destroy secret. Move-only.
 *
 * Hybrid layout is ML-DSA-44 sk || Ed25519 seed. SLH-DSA and bare ML-DSA-44
 * hold the raw secret of that scheme.
 */
class Secret
{
private:
    std::unique_ptr<std::uint8_t[]> bytes_;
    std::size_t size_ = 0;
    KeyForm form_ = KeyForm::Other;

    Secret(KeyForm form, std::uint8_t const* data, std::size_t size);

public:
    Secret() = default;
    ~Secret();

    Secret(Secret const&) = delete;
    Secret&
    operator=(Secret const&) = delete;

    Secret(Secret&&) noexcept;
    Secret&
    operator=(Secret&&) noexcept;

    /** Copy `bytes` when the length matches `form`. Does not wipe `bytes`. */
    [[nodiscard]] static std::optional<Secret>
    import(KeyForm form, Slice bytes);

    [[nodiscard]] explicit
    operator bool() const noexcept
    {
        return static_cast<bool>(bytes_);
    }

    [[nodiscard]] KeyForm
    form() const noexcept
    {
        return form_;
    }

    [[nodiscard]] std::size_t
    size() const noexcept
    {
        return size_;
    }

    [[nodiscard]] Slice
    slice() const noexcept
    {
        return {bytes_.get(), size_};
    }
};

struct KeyPair
{
    Blob publicKey;
    Secret secret;
};

/** Hedged ML-DSA-44 plus a fresh Ed25519 seed. Aborts if RAND_bytes fails. */
[[nodiscard]] std::optional<KeyPair>
generateHybrid();

/** Hedged SLH-DSA-SHA2-128s. Aborts if RAND_bytes fails. */
[[nodiscard]] std::optional<KeyPair>
generateSlh();

/** Hedged bare ML-DSA-44, with no type prefix. Aborts if RAND_bytes fails. */
[[nodiscard]] std::optional<KeyPair>
generateMlDsa();

/**
 * Sign `message`.
 *
 * Hybrid signs the domain transcript with both algorithms and requires the
 * Ed25519 half of `publicKey` to match `secret`. SLH-DSA and bare ML-DSA-44
 * use the external FIPS function with an empty context (the `0x00 || 0x00`
 * prefix), not the internal function. ML-DSA draws a random `rnd`. SLH-DSA
 * draws a random `addrnd`; a null `addrnd` would be the deterministic signer.
 *
 * On success `signature` holds the on-wire signature. On failure it is empty.
 */
[[nodiscard]] bool
sign(Slice publicKey, Secret const& secret, Slice message, Blob& signature);

/**
 * Verify `signature` over `message`.
 *
 * Hybrid requires both halves over the domain transcript. A classic key uses
 * the existing verifier. Recognized PQ results are cached by
 * `(type, sha512Half(key || signature || message))`, where the hash is the
 * raw concatenation. Classic results are not cached.
 */
[[nodiscard]] bool
verify(Slice publicKey, Slice message, Slice signature);

/** Hits and misses of the PQ verification cache. Classic verifies are omitted.
 */
struct VerifyCacheCounts
{
    std::uint64_t hits{0};
    std::uint64_t misses{0};
};

[[nodiscard]] VerifyCacheCounts
verifyCacheCounts() noexcept;

/** Zero the counters. Does not drop cached results. */
void
resetVerifyCacheCounts() noexcept;

}  // namespace ripple::pq

#endif
