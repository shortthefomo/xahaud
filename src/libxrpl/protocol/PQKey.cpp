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

#include <xrpl/crypto/secure_erase.h>
#include <xrpl/protocol/PQKey.h>
#include <xrpl/protocol/PublicKey.h>
#include <xrpl/protocol/digest.h>

#include <ed25519.h>
#include <xahau_pq_random.h>

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <mutex>
#include <unordered_map>
#include <utility>

namespace ripple::pq {
namespace {

static_assert(hybridPublicKeySize == 1345);
static_assert(hybridSignatureSize == 2484);
static_assert(hybridSecretKeySize == 2592);
static_assert(slhPublicKeySize == 33);
static_assert(slhSignatureSize == 7856);
static_assert(maxSigningPublicKeyBytes == hybridPublicKeySize);
static_assert(maxSignatureBytes >= slhSignatureSize);
static_assert(maxSignatureBytes >= hybridSignatureSize);

void
fillRandom(std::uint8_t* out, std::size_t size)
{
    // xahau_pq_random aborts when RAND_bytes fails. A non-zero return is
    // the same failure if that contract ever changes.
    if (xahau_pq_random(out, size) != 0)
        std::abort();
}

void
wipe(std::uint8_t* data, std::size_t size)
{
    if (data != nullptr && size != 0)
        secure_erase(data, size);
}

std::uint8_t const*
bytesOrEmpty(Slice slice, std::uint8_t const* empty)
{
    return slice.empty() ? empty : slice.data();
}

Blob
hybridTranscript(Slice publicKey, Slice message)
{
    Blob out;
    out.reserve(hybridDomainLabel.size() + publicKey.size() + message.size());
    out.insert(out.end(), hybridDomainLabel.begin(), hybridDomainLabel.end());
    out.insert(out.end(), publicKey.begin(), publicKey.end());
    if (!message.empty())
        out.insert(out.end(), message.begin(), message.end());
    return out;
}

bool
verifyEd25519(Slice rawPublicKey, Slice message, Slice signature)
{
    if (rawPublicKey.size() != ed25519PublicKeySize ||
        signature.size() != ed25519SignatureSize)
        return false;

    // The classic verifier checks the Ed25519 canonical S. The 0xED prefix
    // exists only for that call. It is not part of the hybrid account id.
    std::uint8_t prefixed[1 + ed25519PublicKeySize];
    prefixed[0] = 0xED;
    std::memcpy(prefixed + 1, rawPublicKey.data(), ed25519PublicKeySize);
    PublicKey const key{Slice{prefixed, sizeof(prefixed)}};
    return ripple::verify(key, message, signature);
}

bool
verifyHybrid(Slice publicKey, Slice message, Slice signature)
{
    if (signature.size() != hybridSignatureSize)
        return false;

    auto const transcript = hybridTranscript(publicKey, message);
    auto const* mldsaPk = publicKey.data() + 1;
    auto const* edPk = mldsaPk + mldsa44PublicKeySize;
    auto const* mldsaSig = signature.data();
    auto const* edSig = mldsaSig + mldsa44SignatureSize;

    bool const mldsaOk = mldsa44Verify(
        transcript.data(),
        transcript.size(),
        mldsaSig,
        mldsa44SignatureSize,
        nullptr,
        0,
        mldsaPk);
    bool const edOk = verifyEd25519(
        Slice{edPk, ed25519PublicKeySize},
        makeSlice(transcript),
        Slice{edSig, ed25519SignatureSize});
    return mldsaOk && edOk;
}

bool
verifySlh(Slice publicKey, Slice message, Slice signature)
{
    if (publicKey.size() != slhPublicKeySize ||
        signature.size() != slhSignatureSize)
        return false;

    std::uint8_t const empty = 0;
    return slhDsaSha2_128sVerify(
        bytesOrEmpty(message, &empty),
        message.size(),
        signature.data(),
        signature.size(),
        nullptr,
        0,
        publicKey.data() + 1);
}

bool
verifyMlDsa(Slice publicKey, Slice message, Slice signature)
{
    if (publicKey.size() != mldsa44PublicKeySize ||
        signature.size() != mldsa44SignatureSize)
        return false;

    std::uint8_t const empty = 0;
    return mldsa44Verify(
        bytesOrEmpty(message, &empty),
        message.size(),
        signature.data(),
        signature.size(),
        nullptr,
        0,
        publicKey.data());
}

bool
verifyClassic(Slice publicKey, Slice message, Slice signature)
{
    PublicKey const key{publicKey};
    return ripple::verify(key, message, signature);
}

std::uint8_t
cacheType(KeyForm form) noexcept
{
    switch (form)
    {
        case KeyForm::Hybrid:
            return keyTypeHybrid;
        case KeyForm::Slh:
            return keyTypeSlhDsa;
        case KeyForm::MlDsa44:
            return cacheTypeBareMlDsa;
        default:
            return 0xFF;
    }
}

uint256
verifyId(Slice publicKey, Slice signature, Slice message)
{
    // Raw concatenation. sha512Half() length-prefixes each argument.
    sha512_half_hasher hasher;
    if (!publicKey.empty())
        hasher(publicKey.data(), publicKey.size());
    if (!signature.empty())
        hasher(signature.data(), signature.size());
    if (!message.empty())
        hasher(message.data(), message.size());
    return static_cast<sha512_half_hasher::result_type>(hasher);
}

/** Fixed-size cache. The lock is not held across the signature check. */
class VerifyCache
{
    static constexpr std::size_t capacity = 1024;

    struct Key
    {
        std::uint8_t type = 0;
        uint256 id;

        bool
        operator==(Key const& other) const noexcept
        {
            return type == other.type && id == other.id;
        }
    };

    struct Hasher
    {
        // The id is already a SHA-512 half. Mix its words. A fresh
        // hardened_hash would reseed on every call and break lookup.
        std::size_t
        operator()(Key const& key) const noexcept
        {
            static_assert(uint256::bytes % sizeof(std::size_t) == 0);
            std::size_t h = key.type;
            auto const* p = key.id.data();
            for (std::size_t i = 0; i < uint256::bytes;
                 i += sizeof(std::size_t))
            {
                std::size_t word = 0;
                std::memcpy(&word, p + i, sizeof(word));
                h ^= word + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
            }
            return h;
        }
    };

    std::mutex mutex_;
    std::unordered_map<Key, bool, Hasher> entries_;
    std::deque<Key> order_;

public:
    std::optional<bool>
    find(std::uint8_t type, uint256 const& id)
    {
        std::lock_guard lock(mutex_);
        auto const it = entries_.find(Key{type, id});
        if (it == entries_.end())
            return std::nullopt;
        return it->second;
    }

    void
    store(std::uint8_t type, uint256 const& id, bool ok)
    {
        std::lock_guard lock(mutex_);
        Key const key{type, id};
        auto const [it, inserted] = entries_.emplace(key, ok);
        if (!inserted)
        {
            it->second = ok;
            return;
        }
        order_.push_back(key);
        if (order_.size() > capacity)
        {
            entries_.erase(order_.front());
            order_.pop_front();
        }
    }
};

VerifyCache&
verifyCache()
{
    static VerifyCache cache;
    return cache;
}

bool
verifyUncached(KeyForm form, Slice publicKey, Slice message, Slice signature)
{
    switch (form)
    {
        case KeyForm::Hybrid:
            return verifyHybrid(publicKey, message, signature);
        case KeyForm::Slh:
            return verifySlh(publicKey, message, signature);
        case KeyForm::MlDsa44:
            return verifyMlDsa(publicKey, message, signature);
        default:
            return false;
    }
}

bool
signHybrid(
    Slice publicKey,
    Secret const& secret,
    Slice message,
    Blob& signature)
{
    if (secret.size() != hybridSecretKeySize ||
        publicKey.size() != hybridPublicKeySize)
        return false;

    auto const* edSecret = secret.slice().data() + mldsa44SecretKeySize;
    auto const* edPublic = publicKey.data() + 1 + mldsa44PublicKeySize;
    std::uint8_t derived[ed25519PublicKeySize];
    ed25519_publickey(edSecret, derived);
    bool const edMatches =
        std::memcmp(derived, edPublic, ed25519PublicKeySize) == 0;
    wipe(derived, sizeof(derived));
    if (!edMatches)
        return false;

    auto const transcript = hybridTranscript(publicKey, message);
    signature.assign(hybridSignatureSize, 0);
    if (!mldsa44Sign(
            signature.data(),
            transcript.data(),
            transcript.size(),
            nullptr,
            0,
            nullptr,
            secret.slice().data()))
    {
        wipe(signature.data(), signature.size());
        signature.clear();
        return false;
    }

    ed25519_sign(
        transcript.data(),
        transcript.size(),
        edSecret,
        edPublic,
        signature.data() + mldsa44SignatureSize);
    return true;
}

bool
signSlh(Secret const& secret, Slice message, Blob& signature)
{
    if (secret.size() != slhSecretKeySize)
        return false;

    std::uint8_t addrnd[slhDsaSha2_128sN];
    fillRandom(addrnd, sizeof(addrnd));

    std::uint8_t const empty = 0;
    signature.assign(slhSignatureSize, 0);
    bool const ok = slhDsaSha2_128sSign(
        signature.data(),
        bytesOrEmpty(message, &empty),
        message.size(),
        nullptr,
        0,
        addrnd,
        secret.slice().data());
    wipe(addrnd, sizeof(addrnd));
    if (!ok)
    {
        wipe(signature.data(), signature.size());
        signature.clear();
        return false;
    }
    return true;
}

bool
signMlDsa(Secret const& secret, Slice message, Blob& signature)
{
    if (secret.size() != mldsa44SecretKeySize)
        return false;

    std::uint8_t const empty = 0;
    signature.assign(mldsa44SignatureSize, 0);
    if (!mldsa44Sign(
            signature.data(),
            bytesOrEmpty(message, &empty),
            message.size(),
            nullptr,
            0,
            nullptr,
            secret.slice().data()))
    {
        wipe(signature.data(), signature.size());
        signature.clear();
        return false;
    }
    return true;
}

std::size_t
secretSize(KeyForm form) noexcept
{
    switch (form)
    {
        case KeyForm::Hybrid:
            return hybridSecretKeySize;
        case KeyForm::Slh:
            return slhSecretKeySize;
        case KeyForm::MlDsa44:
            return mldsa44SecretKeySize;
        default:
            return 0;
    }
}

std::atomic<std::uint64_t> verifyCacheHits{0};
std::atomic<std::uint64_t> verifyCacheMisses{0};

}  // namespace

KeyForm
keyForm(Slice publicKey) noexcept
{
    if (publicKey.size() == 33)
    {
        auto const first = publicKey[0];
        if (first == 0xED || first == 0x02 || first == 0x03)
            return KeyForm::Classic;
        if (first == keyTypeSlhDsa)
            return KeyForm::Slh;
        if (isPqTypeByte(first))
            return KeyForm::Reserved;
        return KeyForm::Other;
    }

    if (publicKey.size() == hybridPublicKeySize &&
        publicKey[0] == keyTypeHybrid)
        return KeyForm::Hybrid;

    // Length decides the AlphaNet key, including a first byte in 0xE0–0xEF.
    if (publicKey.size() == mldsa44PublicKeySize)
        return KeyForm::MlDsa44;

    if (!publicKey.empty() && isPqTypeByte(publicKey[0]))
        return KeyForm::Reserved;
    return KeyForm::Other;
}

bool
isNativeSigningKey(Slice publicKey) noexcept
{
    auto const form = keyForm(publicKey);
    return form == KeyForm::Hybrid || form == KeyForm::Slh;
}

bool
isVerifiableKey(Slice publicKey) noexcept
{
    switch (keyForm(publicKey))
    {
        case KeyForm::Classic:
        case KeyForm::Hybrid:
        case KeyForm::Slh:
        case KeyForm::MlDsa44:
            return true;
        default:
            return false;
    }
}

std::optional<std::size_t>
expectedSignatureSize(KeyForm form) noexcept
{
    switch (form)
    {
        case KeyForm::Hybrid:
            return hybridSignatureSize;
        case KeyForm::Slh:
            return slhSignatureSize;
        case KeyForm::MlDsa44:
            return mldsa44SignatureSize;
        default:
            return std::nullopt;
    }
}

std::optional<AccountID>
accountFromKey(Slice publicKey)
{
    if (!isVerifiableKey(publicKey))
        return std::nullopt;

    ripesha_hasher hasher;
    hasher(publicKey.data(), publicKey.size());
    return AccountID{static_cast<ripesha_hasher::result_type>(hasher)};
}

std::optional<std::uint32_t>
verifyInstructionCost(Slice publicKey) noexcept
{
    switch (keyForm(publicKey))
    {
        case KeyForm::Hybrid:
        case KeyForm::MlDsa44:
            return mldsaVerifyInstructionCost;
        case KeyForm::Slh:
            return slhVerifyInstructionCost;
        default:
            return std::nullopt;
    }
}

Secret::Secret(KeyForm form, std::uint8_t const* data, std::size_t size)
    : bytes_(size != 0 ? std::make_unique<std::uint8_t[]>(size) : nullptr)
    , size_(size)
    , form_(form)
{
    if (size_ != 0)
        std::memcpy(bytes_.get(), data, size_);
}

Secret::~Secret()
{
    wipe(bytes_.get(), size_);
}

Secret::Secret(Secret&& other) noexcept
    : bytes_(std::move(other.bytes_)), size_(other.size_), form_(other.form_)
{
    other.size_ = 0;
    other.form_ = KeyForm::Other;
}

Secret&
Secret::operator=(Secret&& other) noexcept
{
    if (this != &other)
    {
        wipe(bytes_.get(), size_);
        bytes_ = std::move(other.bytes_);
        size_ = other.size_;
        form_ = other.form_;
        other.size_ = 0;
        other.form_ = KeyForm::Other;
    }
    return *this;
}

std::optional<Secret>
Secret::import(KeyForm form, Slice bytes)
{
    auto const size = secretSize(form);
    if (size == 0 || bytes.size() != size || bytes.data() == nullptr)
        return std::nullopt;
    return Secret{form, bytes.data(), bytes.size()};
}

std::optional<KeyPair>
generateHybrid()
{
    std::uint8_t mldsaPk[mldsa44PublicKeySize];
    std::uint8_t mldsaSk[mldsa44SecretKeySize];
    std::uint8_t edSk[ed25519SecretKeySize];
    std::uint8_t edPk[ed25519PublicKeySize];
    auto const wipeAll = [&] {
        wipe(mldsaPk, sizeof(mldsaPk));
        wipe(mldsaSk, sizeof(mldsaSk));
        wipe(edSk, sizeof(edSk));
        wipe(edPk, sizeof(edPk));
    };

    if (!mldsa44KeyGen(mldsaPk, mldsaSk))
    {
        wipeAll();
        return std::nullopt;
    }
    fillRandom(edSk, sizeof(edSk));
    ed25519_publickey(edSk, edPk);

    KeyPair out;
    out.publicKey.resize(hybridPublicKeySize);
    out.publicKey[0] = keyTypeHybrid;
    std::memcpy(out.publicKey.data() + 1, mldsaPk, sizeof(mldsaPk));
    std::memcpy(out.publicKey.data() + 1 + sizeof(mldsaPk), edPk, sizeof(edPk));

    std::uint8_t secret[hybridSecretKeySize];
    std::memcpy(secret, mldsaSk, sizeof(mldsaSk));
    std::memcpy(secret + sizeof(mldsaSk), edSk, sizeof(edSk));
    auto imported =
        Secret::import(KeyForm::Hybrid, Slice{secret, sizeof(secret)});
    wipe(secret, sizeof(secret));
    wipeAll();
    if (!imported)
        return std::nullopt;
    out.secret = std::move(*imported);
    return out;
}

std::optional<KeyPair>
generateSlh()
{
    std::uint8_t pk[slhDsaSha2_128sPublicKeySize];
    std::uint8_t sk[slhDsaSha2_128sSecretKeySize];
    if (!slhDsaSha2_128sKeyGen(pk, sk))
    {
        wipe(pk, sizeof(pk));
        wipe(sk, sizeof(sk));
        return std::nullopt;
    }

    KeyPair out;
    out.publicKey.resize(slhPublicKeySize);
    out.publicKey[0] = keyTypeSlhDsa;
    std::memcpy(out.publicKey.data() + 1, pk, sizeof(pk));
    auto imported = Secret::import(KeyForm::Slh, Slice{sk, sizeof(sk)});
    wipe(pk, sizeof(pk));
    wipe(sk, sizeof(sk));
    if (!imported)
        return std::nullopt;
    out.secret = std::move(*imported);
    return out;
}

std::optional<KeyPair>
generateMlDsa()
{
    std::uint8_t pk[mldsa44PublicKeySize];
    std::uint8_t sk[mldsa44SecretKeySize];
    if (!mldsa44KeyGen(pk, sk))
    {
        wipe(pk, sizeof(pk));
        wipe(sk, sizeof(sk));
        return std::nullopt;
    }

    KeyPair out;
    out.publicKey.assign(pk, pk + sizeof(pk));
    auto imported = Secret::import(KeyForm::MlDsa44, Slice{sk, sizeof(sk)});
    wipe(pk, sizeof(pk));
    wipe(sk, sizeof(sk));
    if (!imported)
        return std::nullopt;
    out.secret = std::move(*imported);
    return out;
}

bool
sign(Slice publicKey, Secret const& secret, Slice message, Blob& signature)
{
    signature.clear();
    if (!secret || secret.form() != keyForm(publicKey))
        return false;

    switch (secret.form())
    {
        case KeyForm::Hybrid:
            return signHybrid(publicKey, secret, message, signature);
        case KeyForm::Slh:
            if (publicKey.size() != slhPublicKeySize)
                return false;
            return signSlh(secret, message, signature);
        case KeyForm::MlDsa44:
            if (publicKey.size() != mldsa44PublicKeySize)
                return false;
            return signMlDsa(secret, message, signature);
        default:
            return false;
    }
}

bool
verify(Slice publicKey, Slice message, Slice signature)
{
    auto const form = keyForm(publicKey);
    if (form == KeyForm::Classic)
        return verifyClassic(publicKey, message, signature);

    auto const sigSize = expectedSignatureSize(form);
    if (!sigSize || signature.size() != *sigSize ||
        publicKeyTooLarge(publicKey) || signatureTooLarge(signature))
        return false;

    auto const type = cacheType(form);
    auto const id = verifyId(publicKey, signature, message);
    if (auto const cached = verifyCache().find(type, id))
    {
        verifyCacheHits.fetch_add(1, std::memory_order_relaxed);
        return *cached;
    }

    bool const ok = verifyUncached(form, publicKey, message, signature);
    verifyCache().store(type, id, ok);
    verifyCacheMisses.fetch_add(1, std::memory_order_relaxed);
    return ok;
}

VerifyCacheCounts
verifyCacheCounts() noexcept
{
    return {
        verifyCacheHits.load(std::memory_order_relaxed),
        verifyCacheMisses.load(std::memory_order_relaxed)};
}

void
resetVerifyCacheCounts() noexcept
{
    verifyCacheHits.store(0, std::memory_order_relaxed);
    verifyCacheMisses.store(0, std::memory_order_relaxed);
}

}  // namespace ripple::pq
