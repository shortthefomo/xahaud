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

#include <xrpl/basics/StringUtilities.h>
#include <xrpl/beast/unit_test.h>
#include <xrpl/crypto/PQSig.h>
#include <xrpl/crypto/secure_erase.h>
#include <xrpl/json/json_reader.h>

#include <cstring>
#include <fstream>
#include <optional>
#include <string>

namespace ripple {
namespace {

#ifndef XAHAU_ACVP_DIR
#error XAHAU_ACVP_DIR is the directory of the vendored NIST ACVP subset
#endif

class PQSig_test : public beast::unit_test::suite
{
    Json::Value
    load(char const* name)
    {
        std::ifstream in(std::string(XAHAU_ACVP_DIR) + "/" + name);
        if (!BEAST_EXPECT(in))
            return {};
        Json::Value root;
        if (!BEAST_EXPECT(Json::Reader{}.parse(in, root)))
            return {};
        return root;
    }

    std::optional<Blob>
    hexOf(Json::Value const& v, char const* what)
    {
        if (!BEAST_EXPECT(v.isString()))
        {
            log << what << " is not a string\n";
            return {};
        }
        auto const text = v.asString();
        if (!BEAST_EXPECT((text.size() % 2) == 0))
        {
            log << what << " has an odd hex length\n";
            return {};
        }
        auto out = strUnHex(text);
        if (!BEAST_EXPECT(out.has_value()))
            log << what << " is not hex\n";
        return out;
    }

    void
    wipe(Blob& b)
    {
        if (!b.empty())
            secure_erase(b.data(), b.size());
    }

    bool
    equal(Blob const& got, Blob const& want)
    {
        return got.size() == want.size() &&
            std::memcmp(got.data(), want.data(), got.size()) == 0;
    }

    Blob
    zeros(std::size_t n)
    {
        return Blob(n, 0);
    }

    // Empty context is the external FIPS function, not the internal one.
    bool
    contextOf(
        Json::Value const& t,
        Blob& storage,
        std::uint8_t const*& ptr,
        std::size_t& size)
    {
        ptr = nullptr;
        size = 0;
        if (!t.isMember("context") || t["context"].asString().empty())
            return true;
        auto c = hexOf(t["context"], "context");
        if (!c)
            return false;
        storage = std::move(*c);
        ptr = storage.data();
        size = storage.size();
        return true;
    }

    void
    testMlDsa(Json::Value const& root)
    {
        testcase("ML-DSA-44 FIPS 204 ACVP");
        if (!root.isObject())
            return;
        for (auto const& t : root["keyGen"])
        {
            auto seed = hexOf(t["seed"], "seed");
            auto wantPk = hexOf(t["pk"], "pk");
            auto wantSk = hexOf(t["sk"], "sk");
            if (!seed || !wantPk || !wantSk)
                continue;
            Blob pk(pq::mldsa44PublicKeySize);
            Blob sk(pq::mldsa44SecretKeySize);
            auto const ok =
                pq::mldsa44KeyGenFromSeed(pk.data(), sk.data(), seed->data());
            if (!BEAST_EXPECT(ok && equal(pk, *wantPk) && equal(sk, *wantSk)))
                log << "ML-DSA keyGen tc " << t["tcId"].asUInt() << "\n";
            wipe(*seed);
            wipe(sk);
            wipe(*wantSk);
        }

        for (auto const& t : root["sigGen"])
        {
            auto message = hexOf(t["message"], "message");
            auto secret = hexOf(t["sk"], "sk");
            auto want = hexOf(t["signature"], "signature");
            if (!message || !secret || !want)
                continue;
            Blob context;
            std::uint8_t const* ctx = nullptr;
            std::size_t ctxLen = 0;
            if (!contextOf(t, context, ctx, ctxLen))
                continue;
            Blob rnd = zeros(pq::mldsa44RndSize);
            if (t.isMember("rnd"))
            {
                auto parsed = hexOf(t["rnd"], "rnd");
                if (!parsed)
                    continue;
                rnd = std::move(*parsed);
            }
            Blob sig(pq::mldsa44SignatureSize);
            bool ok = false;
            if (t["signatureInterface"].asString() == "internal")
            {
                ok = pq::mldsa44SignInternal(
                    sig.data(),
                    message->data(),
                    message->size(),
                    rnd.data(),
                    secret->data());
            }
            else
            {
                ok = pq::mldsa44Sign(
                    sig.data(),
                    message->data(),
                    message->size(),
                    ctx,
                    ctxLen,
                    rnd.data(),
                    secret->data());
            }
            if (!BEAST_EXPECT(ok && equal(sig, *want)))
            {
                log << "ML-DSA sigGen tg " << t["tgId"].asUInt() << " tc "
                    << t["tcId"].asUInt() << "\n";
            }
            wipe(rnd);
            wipe(*secret);
            wipe(sig);
        }

        for (auto const& t : root["sigVer"])
        {
            auto message = hexOf(t["message"], "message");
            auto pk = hexOf(t["pk"], "pk");
            auto sig = hexOf(t["signature"], "signature");
            if (!message || !pk || !sig)
                continue;
            Blob context;
            std::uint8_t const* ctx = nullptr;
            std::size_t ctxLen = 0;
            if (!contextOf(t, context, ctx, ctxLen))
                continue;
            bool const got = t["signatureInterface"].asString() == "internal"
                ? pq::mldsa44VerifyInternal(
                      message->data(),
                      message->size(),
                      sig->data(),
                      sig->size(),
                      pk->data())
                : pq::mldsa44Verify(
                      message->data(),
                      message->size(),
                      sig->data(),
                      sig->size(),
                      ctx,
                      ctxLen,
                      pk->data());
            if (!BEAST_EXPECT(got == t["testPassed"].asBool()))
            {
                log << "ML-DSA sigVer tg " << t["tgId"].asUInt() << " tc "
                    << t["tcId"].asUInt() << "\n";
            }
        }
    }

    void
    testSlh(Json::Value const& root)
    {
        testcase("SLH-DSA-SHA2-128s FIPS 205 ACVP");
        if (!root.isObject())
            return;
        for (auto const& t : root["keyGen"])
        {
            auto skSeed = hexOf(t["skSeed"], "skSeed");
            auto skPrf = hexOf(t["skPrf"], "skPrf");
            auto pkSeed = hexOf(t["pkSeed"], "pkSeed");
            auto wantPk = hexOf(t["pk"], "pk");
            auto wantSk = hexOf(t["sk"], "sk");
            if (!skSeed || !skPrf || !pkSeed || !wantPk || !wantSk)
                continue;
            Blob pk(pq::slhDsaSha2_128sPublicKeySize);
            Blob sk(pq::slhDsaSha2_128sSecretKeySize);
            auto const ok = pq::slhDsaSha2_128sKeyGenFromSeed(
                pk.data(),
                sk.data(),
                skSeed->data(),
                skPrf->data(),
                pkSeed->data());
            if (!BEAST_EXPECT(ok && equal(pk, *wantPk) && equal(sk, *wantSk)))
                log << "SLH-DSA keyGen tc " << t["tcId"].asUInt() << "\n";
            wipe(*skSeed);
            wipe(*skPrf);
            wipe(sk);
            wipe(*wantSk);
        }

        for (auto const& t : root["sigGen"])
        {
            auto message = hexOf(t["message"], "message");
            auto secret = hexOf(t["sk"], "sk");
            auto want = hexOf(t["signature"], "signature");
            if (!message || !secret || !want)
                continue;
            Blob context;
            std::uint8_t const* ctx = nullptr;
            std::size_t ctxLen = 0;
            if (!contextOf(t, context, ctx, ctxLen))
                continue;
            std::optional<Blob> addrnd;
            std::uint8_t const* addrndPtr = nullptr;
            if (t.isMember("additionalRandomness"))
            {
                addrnd =
                    hexOf(t["additionalRandomness"], "additionalRandomness");
                if (!addrnd)
                    continue;
                addrndPtr = addrnd->data();
            }
            Blob sig(pq::slhDsaSha2_128sSignatureSize);
            bool ok = false;
            if (t["signatureInterface"].asString() == "internal")
            {
                ok = pq::slhDsaSha2_128sSignInternal(
                    sig.data(),
                    message->data(),
                    message->size(),
                    addrndPtr,
                    secret->data());
            }
            else
            {
                ok = pq::slhDsaSha2_128sSign(
                    sig.data(),
                    message->data(),
                    message->size(),
                    ctx,
                    ctxLen,
                    addrndPtr,
                    secret->data());
            }
            if (!BEAST_EXPECT(ok && equal(sig, *want)))
            {
                log << "SLH-DSA sigGen tg " << t["tgId"].asUInt() << " tc "
                    << t["tcId"].asUInt() << "\n";
            }
            wipe(*secret);
            wipe(sig);
            if (addrnd)
                wipe(*addrnd);
        }

        for (auto const& t : root["sigVer"])
        {
            auto message = hexOf(t["message"], "message");
            auto pk = hexOf(t["pk"], "pk");
            auto sig = hexOf(t["signature"], "signature");
            if (!message || !pk || !sig)
                continue;
            Blob context;
            std::uint8_t const* ctx = nullptr;
            std::size_t ctxLen = 0;
            if (!contextOf(t, context, ctx, ctxLen))
                continue;
            bool const got = t["signatureInterface"].asString() == "internal"
                ? pq::slhDsaSha2_128sVerifyInternal(
                      message->data(),
                      message->size(),
                      sig->data(),
                      sig->size(),
                      pk->data())
                : pq::slhDsaSha2_128sVerify(
                      message->data(),
                      message->size(),
                      sig->data(),
                      sig->size(),
                      ctx,
                      ctxLen,
                      pk->data());
            if (!BEAST_EXPECT(got == t["testPassed"].asBool()))
            {
                log << "SLH-DSA sigVer tg " << t["tgId"].asUInt() << " tc "
                    << t["tcId"].asUInt() << "\n";
            }
        }
    }

public:
    void
    run() override
    {
        testMlDsa(load("mldsa44.json"));
        testSlh(load("slh-dsa-sha2-128s.json"));
    }
};

BEAST_DEFINE_TESTSUITE(PQSig, crypto, ripple);

}  // namespace
}  // namespace ripple
