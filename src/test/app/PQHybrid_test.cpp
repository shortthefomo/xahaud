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

#include <test/app/Import_json.h>
#include <test/jtx.h>
#include <xrpld/app/ledger/Ledger.h>
#include <xrpld/app/tx/apply.h>
#include <xrpld/app/tx/detail/Transactor.h>
#include <xrpld/ledger/OpenView.h>
#include <xrpl/beast/unit_test.h>
#include <xrpl/protocol/Feature.h>
#include <xrpl/protocol/HashPrefix.h>
#include <xrpl/protocol/PQKey.h>
#include <xrpl/protocol/PublicKey.h>
#include <xrpl/protocol/STTx.h>
#include <xrpl/protocol/SecretKey.h>
#include <xrpl/protocol/Seed.h>
#include <xrpl/protocol/Serializer.h>
#include <xrpl/protocol/Sign.h>
#include <xrpl/protocol/TxFlags.h>

#include <memory>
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

std::string
hexOf(PublicKey const& key)
{
    return strHex(key.data(), key.data() + key.size());
}

Blob
asBlob(Slice s)
{
    return Blob(s.begin(), s.end());
}

template <class Fill>
STTx
masterTx(
    TxType type,
    AccountID const& account,
    Blob const& signingKey,
    std::uint32_t seq,
    XRPAmount fee,
    std::uint32_t networkId,
    Fill&& fill)
{
    return STTx{type, [&](STObject& obj) {
                    obj.setAccountID(sfAccount, account);
                    obj.setFieldVL(sfSigningPubKey, signingKey);
                    obj.setFieldAmount(sfFee, STAmount{fee});
                    obj.setFieldU32(sfSequence, seq);
                    if (networkId > 1024)
                        obj.setFieldU32(sfNetworkID, networkId);
                    fill(obj);
                }};
}

STTx
withSignature(STTx const& tx, Blob const& sig)
{
    STObject obj(tx);
    obj.setFieldVL(sfTxnSignature, sig);
    Serializer ser;
    obj.add(ser);
    SerialIter sit(ser.slice());
    return STTx(sit);
}

TER
applyOpen(test::jtx::Env& env, STTx const& tx)
{
    TER ret = temINVALID;
    env.app().openLedger().modify([&](OpenView& view, beast::Journal j) {
        ret = ripple::apply(env.app(), view, tx, tapNONE, j).ter;
        return isTesSuccess(ret);
    });
    return ret;
}

std::shared_ptr<SLE>
unlReport(Blob const& slh, Blob const& hybrid, Blob const* classic)
{
    auto sle = std::make_shared<SLE>(keylet::UNLReport());
    STArray keys{sfImportVLKeys};
    auto push = [&](Blob const& raw) {
        STObject entry{sfImportVLKey};
        entry.setFieldVL(sfPublicKey, raw);
        keys.push_back(entry);
    };
    push(slh);
    push(hybrid);
    if (classic)
        push(*classic);
    sle->setFieldArray(sfImportVLKeys, keys);
    sle->setFieldH256(sfPreviousTxnID, uint256{});
    sle->setFieldU32(sfPreviousTxnLgrSeq, 1);
    return sle;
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

    void
    testUnlReportGuard()
    {
        testcase("UNL report skips non-classic keys");

        using namespace test::jtx;
        auto const configKey = randomKeyPair(KeyType::ed25519).first;
        Env env{*this, network::makeNetworkVLConfig(21337, {hexOf(configKey)})};

        auto l = std::make_shared<Ledger>(
            create_genesis,
            env.app().config(),
            std::vector<uint256>{},
            env.app().getNodeFamily());
        if (!BEAST_EXPECT(l->rules().enabled(featureXahauGenesis)))
            return;
        l = std::make_shared<Ledger>(*l, env.app().timeKeeper().closeTime());

        auto const classic = randomKeyPair(KeyType::ed25519).first;
        Blob slh(pq::slhPublicKeySize, 0x11);
        slh[0] = pq::keyTypeSlhDsa;
        Blob hybrid(pq::hybridPublicKeySize, 0x22);
        hybrid[0] = pq::keyTypeHybrid;
        auto const classicBlob = asBlob(classic.slice());

        auto applyReport = [&](STTx const& tx, bool withClassic) {
            OpenView view(&*l);
            view.rawInsert(
                unlReport(slh, hybrid, withClassic ? &classicBlob : nullptr));
            return ripple::apply(env.app(), view, tx, tapNONE, env.journal).ter;
        };

        auto const tx =
            test::unl::createUNLReportTx(l->seq(), classic, classic);
        // The ledger key is classic, after a 33-byte SLH-DSA shape and a
        // hybrid key. Either of those aborts PublicKey if the scan reaches it.
        BEAST_EXPECT(applyReport(tx, true) == tesSUCCESS);
        BEAST_EXPECT(applyReport(tx, false) == telIMPORT_VL_KEY_NOT_RECOGNISED);

        OpenView view(&*l);
        view.rawInsert(unlReport(slh, hybrid, &classicBlob));
        STTx pqTx{ttUNL_REPORT, [&](STObject& obj) {
                      obj.setFieldU32(sfLedgerSequence, l->seq());
                      auto inner = std::make_unique<STObject>(sfImportVLKey);
                      inner->setFieldVL(sfPublicKey, slh);
                      obj.set(std::move(inner));
                  }};
        BEAST_EXPECT(
            ripple::apply(env.app(), view, pqTx, tapNONE, env.journal).ter ==
            tefINTERNAL);
    }

    void
    testImportVlGuard()
    {
        testcase("import VL keys skip non-classic");

        using namespace test::jtx;
        auto const configKey = randomKeyPair(KeyType::ed25519).first;
        auto const classic = strUnHex(
            "ED74D4036C6591A4BDF9C54CEFA39B996A5DCE5F86D11FDA1874481CE9D5A1CDC"
            "1");
        if (!BEAST_EXPECT(classic))
            return;

        Blob slh(pq::slhPublicKeySize, 0x11);
        slh[0] = pq::keyTypeSlhDsa;
        Blob hybrid(pq::hybridPublicKeySize, 0x22);
        hybrid[0] = pq::keyTypeHybrid;

        auto run = [&](bool withClassic, TER expected) {
            Env env{
                *this, network::makeNetworkVLConfig(21337, {hexOf(configKey)})};
            auto const feeDrops = env.current()->fees().base;
            Account const alice{"alice"};
            env.fund(XRP(1000), alice);
            env.close();
            Account const master{"masterpassphrase"};
            env(noop(master), fee(1'000'000'000), ter(tesSUCCESS));
            env.close();

            BEAST_EXPECT(env.app().openLedger().modify(
                [&](OpenView& view, beast::Journal) {
                    view.rawInsert(unlReport(
                        slh, hybrid, withClassic ? &*classic : nullptr));
                    return true;
                }));

            env(import::import(
                    alice, import::loadXpop(test::ImportTCAccountSet::w_seed)),
                fee(feeDrops * 10),
                ter(expected));
        };

        run(true, tesSUCCESS);
        run(false, telIMPORT_VL_KEY_NOT_RECOGNISED);
    }

    void
    testMaster(bool amendmentOn, bool slh)
    {
        testcase(
            std::string(slh ? "SLH-DSA" : "hybrid") + " master key, PQHybrid " +
            (amendmentOn ? "on" : "off"));

        using namespace test::jtx;
        auto const features = amendmentOn
            ? supported_amendments()
            : supported_amendments() - featurePQHybrid;
        Env env{*this, features};

        auto keys = slh ? pq::generateSlh() : pq::generateHybrid();
        if (!BEAST_EXPECT(keys))
            return;
        auto const account = pq::accountFromKey(makeSlice(keys->publicKey));
        if (!BEAST_EXPECT(account))
            return;

        Account const alice{"alice"};
        env.fund(XRP(20000), alice);
        env(pay(alice, *account, XRP(10000)));
        if (!BEAST_EXPECT(env.le(keylet::account(*account))))
            return;

        auto const regular =
            calcAccountID(randomKeyPair(KeyType::ed25519).first);
        auto const networkId = env.app().config().NETWORK_ID;
        auto const sigSize =
            pq::expectedSignatureSize(pq::keyForm(makeSlice(keys->publicKey)));
        if (!BEAST_EXPECT(sigSize))
            return;

        auto submit = [&](TxType type, auto&& fill) -> TER {
            auto const sle = env.le(keylet::account(*account));
            if (!BEAST_EXPECT(sle))
                return tefFAILURE;
            auto tx = masterTx(
                type,
                *account,
                keys->publicKey,
                sle->getFieldU32(sfSequence),
                env.current()->fees().base,
                networkId,
                fill);
            Blob sig;
            if (amendmentOn)
            {
                sig = signSingle(tx, *keys);
                if (!BEAST_EXPECT(sig.size() == *sigSize))
                    return tefFAILURE;
            }
            else
            {
                sig.assign(*sigSize, 0x5A);
            }
            return applyOpen(env, withSignature(tx, sig));
        };

        auto const setRegular = [&](STObject& obj) {
            obj.setAccountID(sfRegularKey, regular);
        };
        auto const disableMaster = [&](STObject& obj) {
            obj.setFieldU32(sfSetFlag, asfDisableMaster);
        };

        if (!amendmentOn)
        {
            BEAST_EXPECT(submit(ttREGULAR_KEY_SET, setRegular) == temDISABLED);
            BEAST_EXPECT(submit(ttACCOUNT_SET, disableMaster) == temDISABLED);
            auto const sle = env.le(keylet::account(*account));
            BEAST_EXPECT(sle && !sle->isFieldPresent(sfRegularKey));
            BEAST_EXPECT(sle && !sle->isFlag(lsfDisableMaster));
            return;
        }

        // Signed by the master, but there is no other key yet.
        BEAST_EXPECT(
            submit(ttACCOUNT_SET, disableMaster) == tecNO_ALTERNATIVE_KEY);

        BEAST_EXPECT(submit(ttREGULAR_KEY_SET, setRegular) == tesSUCCESS);
        {
            auto const sle = env.le(keylet::account(*account));
            BEAST_EXPECT(
                sle && sle->isFieldPresent(sfRegularKey) &&
                sle->getAccountID(sfRegularKey) == regular);
        }

        BEAST_EXPECT(submit(ttACCOUNT_SET, disableMaster) == tesSUCCESS);
        {
            auto const sle = env.le(keylet::account(*account));
            BEAST_EXPECT(sle && sle->isFlag(lsfDisableMaster));
        }

        // A later master signature is disabled, which is not tefBAD_AUTH.
        BEAST_EXPECT(submit(ttACCOUNT_SET, [&](STObject& obj) {
                         obj.setFieldU32(sfSetFlag, asfDefaultRipple);
                     }) == tefMASTER_DISABLED);
    }

public:
    void
    run() override
    {
        testSingleSign();
        testRejectedShapes();
        testMultiSign();
        testUnlReportGuard();
        testImportVlGuard();
        testMaster(true, false);
        testMaster(false, false);
        testMaster(true, true);
        testMaster(false, true);
    }
};

BEAST_DEFINE_TESTSUITE(PQHybrid, app, ripple);

}  // namespace ripple
