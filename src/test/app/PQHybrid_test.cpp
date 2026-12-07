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

#include <xrpld/app/tx/detail/Transactor.h>
#include <xrpl/beast/unit_test.h>
#include <xrpl/protocol/Feature.h>
#include <xrpl/protocol/HashPrefix.h>
#include <xrpl/protocol/PQKey.h>
#include <xrpl/protocol/PublicKey.h>
#include <xrpl/protocol/STTx.h>
#include <xrpl/protocol/SecretKey.h>
#include <xrpl/protocol/Seed.h>
#include <xrpl/protocol/Sign.h>

#include <unordered_set>

namespace ripple {
namespace {

STTx
accountSet(AccountID const& account, Blob const& signingKey)
{
    return STTx{ttACCOUNT_SET, [&](STObject& obj) {
                    obj.setAccountID(sfAccount, account);
                    obj.setFieldVL(sfSigningPubKey, signingKey);
                }};
}

Blob
signSingle(STTx const& tx, pq::KeyPair const& keys)
{
    Serializer ss;
    ss.add32(HashPrefix::txSign);
    tx.addWithoutSigningFields(ss);
    Blob sig;
    if (!pq::sign(makeSlice(keys.publicKey), keys.secret, ss.slice(), sig))
        return {};
    return sig;
}

}  // namespace

class PQHybrid_test : public beast::unit_test::suite
{
    void
    testSingleSign()
    {
        testcase("hybrid single sign");

        auto keys = pq::generateHybrid();
        if (!BEAST_EXPECT(keys))
            return;
        auto const account = pq::accountFromKey(makeSlice(keys->publicKey));
        if (!BEAST_EXPECT(account))
            return;

        auto tx = accountSet(*account, keys->publicKey);
        auto const sig = signSingle(tx, *keys);
        if (!BEAST_EXPECT(sig.size() == pq::hybridSignatureSize))
            return;
        tx.setFieldVL(sfTxnSignature, sig);

        std::unordered_set<uint256, beast::uhash<>> enabled;
        enabled.insert(featurePQHybrid);
        Rules const on{enabled};
        std::unordered_set<uint256, beast::uhash<>> const none;
        Rules const off{none};

        BEAST_EXPECT(static_cast<bool>(
            tx.checkSign(STTx::RequireFullyCanonicalSig::yes, on)));
        BEAST_EXPECT(!tx.checkSign(STTx::RequireFullyCanonicalSig::yes, off));

        auto flipped = tx;
        auto bad = sig;
        bad[0] ^= 0x01;
        flipped.setFieldVL(sfTxnSignature, bad);
        BEAST_EXPECT(
            !flipped.checkSign(STTx::RequireFullyCanonicalSig::yes, on));

        beast::Journal const j{beast::Journal::getNullSink()};
        BEAST_EXPECT(!detail::preflightCheckSigningKey(tx, on, j));
        BEAST_EXPECT(
            detail::preflightCheckSigningKey(tx, off, j) == temDISABLED);

        auto huge = tx;
        huge.setFieldVL(sfTxnSignature, Blob(pq::maxSignatureBytes + 1, 0x11));
        BEAST_EXPECT(
            detail::preflightCheckSigningKey(huge, on, j) == temBAD_SIGNATURE);
        BEAST_EXPECT(
            detail::preflightCheckSigningKey(huge, off, j) == temBAD_SIGNATURE);
    }

    void
    testRejectedShapes()
    {
        testcase("rejected key shapes");

        auto const account =
            calcAccountID(randomKeyPair(KeyType::ed25519).first);
        beast::Journal const j{beast::Journal::getNullSink()};
        std::unordered_set<uint256, beast::uhash<>> enabled;
        enabled.insert(featurePQHybrid);
        Rules const on{enabled};
        std::unordered_set<uint256, beast::uhash<>> const none;
        Rules const off{none};

        Blob slhKey(pq::slhPublicKeySize, 0x22);
        slhKey[0] = pq::keyTypeSlhDsa;
        auto slh = accountSet(account, slhKey);
        slh.setFieldVL(sfTxnSignature, Blob(pq::slhSignatureSize, 0x33));
        BEAST_EXPECT(!detail::preflightCheckSigningKey(slh, on, j));
        BEAST_EXPECT(
            detail::preflightCheckSigningKey(slh, off, j) == temDISABLED);
        BEAST_EXPECT(!publicKeyType(makeSlice(slhKey)));

        Blob bare(pq::mldsa44PublicKeySize, 0x44);
        bare[0] = pq::keyTypeHybrid;
        auto bareTx = accountSet(account, bare);
        bareTx.setFieldVL(sfTxnSignature, Blob(pq::mldsa44SignatureSize, 0x55));
        BEAST_EXPECT(
            detail::preflightCheckSigningKey(bareTx, on, j) ==
            temBAD_SIGNATURE);
        BEAST_EXPECT(
            detail::preflightCheckSigningKey(bareTx, off, j) ==
            temBAD_SIGNATURE);

        Blob reserved(33, 0);
        reserved[0] = pq::keyTypeFalconReserved;
        auto reservedTx = accountSet(account, reserved);
        reservedTx.setFieldVL(sfTxnSignature, Blob(64, 1));
        BEAST_EXPECT(
            detail::preflightCheckSigningKey(reservedTx, off, j) ==
            temDISABLED);
        BEAST_EXPECT(
            detail::preflightCheckSigningKey(reservedTx, on, j) ==
            temBAD_SIGNATURE);
    }

    void
    testMultiSign()
    {
        testcase("hybrid multisign");

        auto keys = pq::generateHybrid();
        if (!BEAST_EXPECT(keys))
            return;
        auto const signer = pq::accountFromKey(makeSlice(keys->publicKey));
        if (!BEAST_EXPECT(signer))
            return;
        auto const owner = calcAccountID(randomKeyPair(KeyType::ed25519).first);
        BEAST_EXPECT(owner != *signer);

        auto tx = accountSet(owner, Blob{});
        auto const sig = [&] {
            Serializer ss = buildMultiSigningData(tx, *signer);
            Blob out;
            if (!pq::sign(
                    makeSlice(keys->publicKey), keys->secret, ss.slice(), out))
                out.clear();
            return out;
        }();
        if (!BEAST_EXPECT(sig.size() == pq::hybridSignatureSize))
            return;

        STObject entry{sfSigner};
        entry.setAccountID(sfAccount, *signer);
        entry.setFieldVL(sfSigningPubKey, keys->publicKey);
        entry.setFieldVL(sfTxnSignature, sig);
        STArray signers{sfSigners, 1};
        signers.push_back(entry);
        tx.setFieldArray(sfSigners, signers);

        std::unordered_set<uint256, beast::uhash<>> enabled;
        enabled.insert(featurePQHybrid);
        Rules const on{enabled};
        std::unordered_set<uint256, beast::uhash<>> const none;
        Rules const off{none};

        BEAST_EXPECT(static_cast<bool>(
            tx.checkSign(STTx::RequireFullyCanonicalSig::yes, on)));
        BEAST_EXPECT(!tx.checkSign(STTx::RequireFullyCanonicalSig::yes, off));

        beast::Journal const j{beast::Journal::getNullSink()};
        BEAST_EXPECT(!detail::preflightCheckSigningKey(tx, on, j));
        BEAST_EXPECT(
            detail::preflightCheckSigningKey(tx, off, j) == temDISABLED);
    }

public:
    void
    run() override
    {
        testSingleSign();
        testRejectedShapes();
        testMultiSign();
    }
};

BEAST_DEFINE_TESTSUITE(PQHybrid, app, ripple);

}  // namespace ripple
