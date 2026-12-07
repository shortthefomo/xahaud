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

#include <xrpl/beast/unit_test.h>
#include <xrpl/crypto/PQSig.h>
#include <xrpl/protocol/Feature.h>
#include <xrpl/protocol/PQKey.h>
#include <xrpl/protocol/PublicKey.h>
#include <xrpl/protocol/SecretKey.h>
#include <xrpl/protocol/Seed.h>

#include <cstring>
#include <string>

namespace ripple {
namespace {

Blob
prefixed(Slice message)
{
    Blob out;
    out.reserve(2 + message.size());
    out.push_back(0x00);
    out.push_back(0x00);
    if (!message.empty())
        out.insert(out.end(), message.begin(), message.end());
    return out;
}

Blob
transcript(Slice publicKey, Slice message)
{
    Blob out;
    out.reserve(
        pq::hybridDomainLabel.size() + publicKey.size() + message.size());
    out.insert(
        out.end(), pq::hybridDomainLabel.begin(), pq::hybridDomainLabel.end());
    out.insert(out.end(), publicKey.begin(), publicKey.end());
    if (!message.empty())
        out.insert(out.end(), message.begin(), message.end());
    return out;
}

}  // namespace

class PQKey_test : public beast::unit_test::suite
{
    void
    testClassification()
    {
        testcase("classification");

        Blob classic(33, 0);
        classic[0] = 0xED;
        BEAST_EXPECT(pq::keyForm(makeSlice(classic)) == pq::KeyForm::Classic);
        BEAST_EXPECT(publicKeyType(makeSlice(classic)) == KeyType::ed25519);
        BEAST_EXPECT(!pq::isNativeSigningKey(makeSlice(classic)));
        BEAST_EXPECT(pq::isVerifiableKey(makeSlice(classic)));
        BEAST_EXPECT(!pq::verifyInstructionCost(makeSlice(classic)));

        classic[0] = 0x02;
        BEAST_EXPECT(pq::keyForm(makeSlice(classic)) == pq::KeyForm::Classic);
        classic[0] = 0x03;
        BEAST_EXPECT(pq::keyForm(makeSlice(classic)) == pq::KeyForm::Classic);

        Blob slh(pq::slhPublicKeySize, 0x11);
        slh[0] = pq::keyTypeSlhDsa;
        BEAST_EXPECT(pq::keyForm(makeSlice(slh)) == pq::KeyForm::Slh);
        BEAST_EXPECT(!publicKeyType(makeSlice(slh)));
        BEAST_EXPECT(pq::isNativeSigningKey(makeSlice(slh)));
        BEAST_EXPECT(
            pq::verifyInstructionCost(makeSlice(slh)) ==
            pq::slhVerifyInstructionCost);
        BEAST_EXPECT(
            pq::expectedSignatureSize(pq::KeyForm::Slh) ==
            pq::slhSignatureSize);

        Blob hybrid(pq::hybridPublicKeySize, 0x22);
        hybrid[0] = pq::keyTypeHybrid;
        BEAST_EXPECT(pq::keyForm(makeSlice(hybrid)) == pq::KeyForm::Hybrid);
        BEAST_EXPECT(!publicKeyType(makeSlice(hybrid)));
        BEAST_EXPECT(pq::isNativeSigningKey(makeSlice(hybrid)));
        BEAST_EXPECT(
            pq::verifyInstructionCost(makeSlice(hybrid)) ==
            pq::mldsaVerifyInstructionCost);

        // AlphaNet discriminates by length, even if the first byte is 0xE1.
        Blob bare(pq::mldsa44PublicKeySize, 0x33);
        bare[0] = pq::keyTypeHybrid;
        BEAST_EXPECT(pq::keyForm(makeSlice(bare)) == pq::KeyForm::MlDsa44);
        BEAST_EXPECT(!pq::isNativeSigningKey(makeSlice(bare)));
        BEAST_EXPECT(pq::isVerifiableKey(makeSlice(bare)));
        BEAST_EXPECT(
            pq::verifyInstructionCost(makeSlice(bare)) ==
            pq::mldsaVerifyInstructionCost);

        Blob reserved(33, 0);
        reserved[0] = pq::keyTypeFalconReserved;
        BEAST_EXPECT(pq::keyForm(makeSlice(reserved)) == pq::KeyForm::Reserved);
        BEAST_EXPECT(!pq::isVerifiableKey(makeSlice(reserved)));
        BEAST_EXPECT(!pq::accountFromKey(makeSlice(reserved)));

        Blob shortHybrid(100, 0);
        shortHybrid[0] = pq::keyTypeHybrid;
        BEAST_EXPECT(
            pq::keyForm(makeSlice(shortHybrid)) == pq::KeyForm::Reserved);

        Blob oversized(pq::maxSigningPublicKeyBytes + 1, 0xE1);
        BEAST_EXPECT(pq::publicKeyTooLarge(makeSlice(oversized)));
        BEAST_EXPECT(
            pq::keyForm(makeSlice(oversized)) == pq::KeyForm::Reserved);
        BEAST_EXPECT(!pq::publicKeyTooLarge(makeSlice(hybrid)));

        Blob bigSig(pq::maxSignatureBytes + 1, 1);
        BEAST_EXPECT(pq::signatureTooLarge(makeSlice(bigSig)));
        Blob smallSig(64, 1);
        BEAST_EXPECT(!pq::signatureTooLarge(makeSlice(smallSig)));

        BEAST_EXPECT(pq::keyForm(Slice{}) == pq::KeyForm::Other);
        BEAST_EXPECT(!pq::verify(makeSlice(reserved), Slice{}, Slice{}));
    }

    void
    testAmendment()
    {
        testcase("PQHybrid amendment");

        auto const& supported = ripple::detail::supportedAmendments();
        BEAST_EXPECT(supported.contains("PQHybrid"));
        BEAST_EXPECT(supported.at("PQHybrid") == VoteBehavior::DefaultNo);
        auto const id = getRegisteredFeature("PQHybrid");
        BEAST_EXPECT(id && *id == featurePQHybrid);
        BEAST_EXPECT(!supported.contains("JsonTx"));
    }

    void
    testClassic()
    {
        testcase("classic account id and verify");

        Blob raw(33, 0);
        raw[0] = 0xED;
        raw[1] = 0x42;
        PublicKey const key{makeSlice(raw)};
        auto const id = pq::accountFromKey(key.slice());
        BEAST_EXPECT(id && *id == calcAccountID(key));

        auto const [pk, sk] = generateKeyPair(KeyType::ed25519, randomSeed());
        std::string const text{"classic"};
        auto const message = makeSlice(text);
        auto const sig = ripple::sign(pk, sk, message);
        BEAST_EXPECT(pq::verify(pk.slice(), message, sig));
        BEAST_EXPECT(pq::accountFromKey(pk.slice()) == calcAccountID(pk));

        auto bad = sig;
        bad.data()[0] ^= 0x01;
        BEAST_EXPECT(!pq::verify(pk.slice(), message, bad));
    }

    void
    testHybrid()
    {
        testcase("hybrid round trip");

        auto keys = pq::generateHybrid();
        if (!BEAST_EXPECT(keys && keys->secret))
            return;

        std::string const text{"xahau-hybrid"};
        auto const message = makeSlice(text);
        Blob first;
        Blob second;
        if (!BEAST_EXPECT(pq::sign(
                makeSlice(keys->publicKey), keys->secret, message, first)))
            return;
        BEAST_EXPECT(first.size() == pq::hybridSignatureSize);
        BEAST_EXPECT(
            pq::verify(makeSlice(keys->publicKey), message, makeSlice(first)));
        BEAST_EXPECT(pq::sign(
            makeSlice(keys->publicKey), keys->secret, message, second));
        BEAST_EXPECT(
            pq::verify(makeSlice(keys->publicKey), message, makeSlice(second)));

        // Ed25519 is deterministic. ML-DSA-44 is hedged, so the two
        // signatures share a tail and differ in the ML-DSA half.
        BEAST_EXPECT(
            std::memcmp(
                first.data(), second.data(), pq::mldsa44SignatureSize) != 0);
        BEAST_EXPECT(
            std::memcmp(
                first.data() + pq::mldsa44SignatureSize,
                second.data() + pq::mldsa44SignatureSize,
                pq::ed25519SignatureSize) == 0);

        auto flippedMl = first;
        flippedMl[0] ^= 0x01;
        BEAST_EXPECT(!pq::verify(
            makeSlice(keys->publicKey), message, makeSlice(flippedMl)));
        auto flippedEd = first;
        flippedEd.back() ^= 0x01;
        BEAST_EXPECT(!pq::verify(
            makeSlice(keys->publicKey), message, makeSlice(flippedEd)));

        std::string const other{"xahau-hybrid-other"};
        BEAST_EXPECT(!pq::verify(
            makeSlice(keys->publicKey), makeSlice(other), makeSlice(first)));

        auto signedBytes = transcript(makeSlice(keys->publicKey), message);
        auto const* mldsaPk = keys->publicKey.data() + 1;
        BEAST_EXPECT(!pq::mldsa44Verify(
            message.data(),
            message.size(),
            first.data(),
            pq::mldsa44SignatureSize,
            nullptr,
            0,
            mldsaPk));
        BEAST_EXPECT(pq::mldsa44Verify(
            signedBytes.data(),
            signedBytes.size(),
            first.data(),
            pq::mldsa44SignatureSize,
            nullptr,
            0,
            mldsaPk));
        auto const external = prefixed(makeSlice(signedBytes));
        BEAST_EXPECT(!pq::mldsa44VerifyInternal(
            signedBytes.data(),
            signedBytes.size(),
            first.data(),
            pq::mldsa44SignatureSize,
            mldsaPk));
        BEAST_EXPECT(pq::mldsa44VerifyInternal(
            external.data(),
            external.size(),
            first.data(),
            pq::mldsa44SignatureSize,
            mldsaPk));

        std::uint8_t classic[33];
        classic[0] = 0xED;
        std::memcpy(
            classic + 1,
            keys->publicKey.data() + 1 + pq::mldsa44PublicKeySize,
            pq::ed25519PublicKeySize);
        PublicKey const edKey{Slice{classic, sizeof(classic)}};
        auto const hybridId = pq::accountFromKey(makeSlice(keys->publicKey));
        BEAST_EXPECT(hybridId && *hybridId != calcAccountID(edKey));
        BEAST_EXPECT(!ripple::verify(
            edKey,
            message,
            Slice{
                first.data() + pq::mldsa44SignatureSize,
                pq::ed25519SignatureSize}));
        BEAST_EXPECT(ripple::verify(
            edKey,
            makeSlice(signedBytes),
            Slice{
                first.data() + pq::mldsa44SignatureSize,
                pq::ed25519SignatureSize}));

        auto changed = keys->publicKey;
        changed.back() ^= 0x01;
        auto const changedId = pq::accountFromKey(makeSlice(changed));
        BEAST_EXPECT(changedId && hybridId && *changedId != *hybridId);

        Blob unused;
        BEAST_EXPECT(!pq::sign(
            makeSlice(keys->publicKey), pq::Secret{}, message, unused));
        BEAST_EXPECT(unused.empty());
    }

    void
    testMlDsa()
    {
        testcase("bare ML-DSA-44");

        auto keys = pq::generateMlDsa();
        if (!BEAST_EXPECT(keys && keys->secret.form() == pq::KeyForm::MlDsa44))
            return;
        BEAST_EXPECT(keys->publicKey.size() == pq::mldsa44PublicKeySize);
        BEAST_EXPECT(!pq::isNativeSigningKey(makeSlice(keys->publicKey)));

        std::string const text{"bare-mldsa"};
        auto const message = makeSlice(text);
        Blob sig;
        if (!BEAST_EXPECT(pq::sign(
                makeSlice(keys->publicKey), keys->secret, message, sig)))
            return;
        BEAST_EXPECT(sig.size() == pq::mldsa44SignatureSize);
        BEAST_EXPECT(
            pq::verify(makeSlice(keys->publicKey), message, makeSlice(sig)));
        BEAST_EXPECT(
            pq::verify(makeSlice(keys->publicKey), message, makeSlice(sig)));

        auto const external = prefixed(message);
        BEAST_EXPECT(!pq::mldsa44VerifyInternal(
            message.data(),
            message.size(),
            sig.data(),
            sig.size(),
            keys->publicKey.data()));
        BEAST_EXPECT(pq::mldsa44VerifyInternal(
            external.data(),
            external.size(),
            sig.data(),
            sig.size(),
            keys->publicKey.data()));

        sig[10] ^= 0x01;
        BEAST_EXPECT(
            !pq::verify(makeSlice(keys->publicKey), message, makeSlice(sig)));
        BEAST_EXPECT(pq::accountFromKey(makeSlice(keys->publicKey)));
    }

    void
    testSlh()
    {
        testcase("SLH-DSA-SHA2-128s");

        auto keys = pq::generateSlh();
        if (!BEAST_EXPECT(keys && keys->secret.form() == pq::KeyForm::Slh))
            return;
        BEAST_EXPECT(keys->publicKey.size() == pq::slhPublicKeySize);
        BEAST_EXPECT(keys->publicKey[0] == pq::keyTypeSlhDsa);
        BEAST_EXPECT(!publicKeyType(makeSlice(keys->publicKey)));

        std::string const text{"slh-dsa"};
        auto const message = makeSlice(text);
        Blob first;
        Blob second;
        if (!BEAST_EXPECT(pq::sign(
                makeSlice(keys->publicKey), keys->secret, message, first)))
            return;
        BEAST_EXPECT(first.size() == pq::slhSignatureSize);
        BEAST_EXPECT(
            pq::verify(makeSlice(keys->publicKey), message, makeSlice(first)));
        BEAST_EXPECT(pq::sign(
            makeSlice(keys->publicKey), keys->secret, message, second));
        BEAST_EXPECT(
            pq::verify(makeSlice(keys->publicKey), message, makeSlice(second)));
        BEAST_EXPECT(first != second);

        auto flipped = first;
        flipped[0] ^= 0x01;
        BEAST_EXPECT(!pq::verify(
            makeSlice(keys->publicKey), message, makeSlice(flipped)));

        auto const* rawPk = keys->publicKey.data() + 1;
        auto const external = prefixed(message);
        BEAST_EXPECT(!pq::slhDsaSha2_128sVerifyInternal(
            message.data(), message.size(), first.data(), first.size(), rawPk));
        BEAST_EXPECT(pq::slhDsaSha2_128sVerifyInternal(
            external.data(),
            external.size(),
            first.data(),
            first.size(),
            rawPk));

        auto hybrid = pq::generateHybrid();
        Blob rejected;
        if (BEAST_EXPECT(hybrid))
        {
            BEAST_EXPECT(!pq::sign(
                makeSlice(keys->publicKey), hybrid->secret, message, rejected));
            BEAST_EXPECT(rejected.empty());
            BEAST_EXPECT(!pq::sign(
                makeSlice(hybrid->publicKey), keys->secret, message, rejected));
            BEAST_EXPECT(rejected.empty());
        }

        BEAST_EXPECT(pq::accountFromKey(makeSlice(keys->publicKey)));
    }

    void
    testVerifyCache()
    {
        testcase("verification cache");

        pq::resetVerifyCacheCounts();

        auto const [pk, sk] = generateKeyPair(KeyType::ed25519, randomSeed());
        std::string const classicText{"classic-cache"};
        auto const classicMessage = makeSlice(classicText);
        auto const classicSig = ripple::sign(pk, sk, classicMessage);
        BEAST_EXPECT(pq::verify(pk.slice(), classicMessage, classicSig));
        {
            auto const counts = pq::verifyCacheCounts();
            BEAST_EXPECT(counts.hits == 0 && counts.misses == 0);
        }

        auto keys = pq::generateHybrid();
        if (!BEAST_EXPECT(keys && keys->secret))
            return;
        std::string const text{"cache-message"};
        auto const message = makeSlice(text);
        Blob sig;
        if (!BEAST_EXPECT(pq::sign(
                makeSlice(keys->publicKey), keys->secret, message, sig)))
            return;

        pq::resetVerifyCacheCounts();
        BEAST_EXPECT(
            pq::verify(makeSlice(keys->publicKey), message, makeSlice(sig)));
        {
            auto const counts = pq::verifyCacheCounts();
            BEAST_EXPECT(counts.hits == 0 && counts.misses == 1);
        }

        BEAST_EXPECT(
            pq::verify(makeSlice(keys->publicKey), message, makeSlice(sig)));
        {
            auto const counts = pq::verifyCacheCounts();
            BEAST_EXPECT(counts.hits == 1 && counts.misses == 1);
        }

        // A middle byte keeps the hybrid shape. The cached success must not
        // be returned for a different key, signature, or message.
        auto badKey = keys->publicKey;
        badKey[1] ^= 0x01;
        BEAST_EXPECT(pq::keyForm(makeSlice(badKey)) == pq::KeyForm::Hybrid);
        BEAST_EXPECT(!pq::verify(makeSlice(badKey), message, makeSlice(sig)));
        {
            auto const counts = pq::verifyCacheCounts();
            BEAST_EXPECT(counts.hits == 1 && counts.misses == 2);
        }
        BEAST_EXPECT(!pq::verify(makeSlice(badKey), message, makeSlice(sig)));
        {
            auto const counts = pq::verifyCacheCounts();
            BEAST_EXPECT(counts.hits == 2 && counts.misses == 2);
        }

        auto badSig = sig;
        badSig[10] ^= 0x01;
        BEAST_EXPECT(badSig.size() == pq::hybridSignatureSize);
        BEAST_EXPECT(!pq::verify(
            makeSlice(keys->publicKey), message, makeSlice(badSig)));
        {
            auto const counts = pq::verifyCacheCounts();
            BEAST_EXPECT(counts.hits == 2 && counts.misses == 3);
        }

        std::string const other{"cache-message-other"};
        BEAST_EXPECT(!pq::verify(
            makeSlice(keys->publicKey), makeSlice(other), makeSlice(sig)));
        {
            auto const counts = pq::verifyCacheCounts();
            BEAST_EXPECT(counts.hits == 2 && counts.misses == 4);
        }

        BEAST_EXPECT(
            pq::verify(makeSlice(keys->publicKey), message, makeSlice(sig)));
        {
            auto const counts = pq::verifyCacheCounts();
            BEAST_EXPECT(counts.hits == 3 && counts.misses == 4);
        }

        Blob shortSig(64, 1);
        BEAST_EXPECT(!pq::verify(
            makeSlice(keys->publicKey), message, makeSlice(shortSig)));
        {
            auto const counts = pq::verifyCacheCounts();
            BEAST_EXPECT(counts.hits == 3 && counts.misses == 4);
        }
    }

public:
    void
    run() override
    {
        testClassification();
        testAmendment();
        testClassic();
        testHybrid();
        testVerifyCache();
        testMlDsa();
        testSlh();
    }
};

BEAST_DEFINE_TESTSUITE(PQKey, protocol, ripple);

}  // namespace ripple
