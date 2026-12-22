// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// The decisions the e2e tools make before a card's counter is spent: which
// certificate sign-proof signs with, and whether the auto-prompter answers a
// request. Bus-free and card-free.

#include "e2e-logic.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using namespace LibreLinux::E2eLogic;

const std::vector<CertCandidate> kCerts{
    {"aa11-sign", true}, {"aa22-sign", true}, {"bb33-auth", false}, {"cc44", true}, {"cc44-long", true},
};

EnvLookup envOf(std::map<std::string, std::string> vars)
{
    return [vars = std::move(vars)](const char* name) -> const char* {
        const auto it = vars.find(name);
        return it == vars.end() ? nullptr : it->second.c_str();
    };
}

// One request against a fresh ledger: the decision for a first ask.
SecretDecision ask(const SecretRequest& req, const EnvLookup& env)
{
    AnswerLedger ledger;
    return decideSecret(req, env, ledger);
}

SecretRequest pinRequest(std::string pinKind, std::string pinId)
{
    SecretRequest r;
    r.kind = LibreLinux::PrompterWire::kKindPin;
    r.purpose = LibreLinux::PrompterWire::purposeToken(LibreLinux::PrompterWire::PromptPurpose::Use);
    r.pinKind = std::move(pinKind);
    r.pinId = std::move(pinId);
    return r;
}

} // namespace

TEST(E2eCertSelection, NoSelectorIsRefusedNotDefaultedToTheFirst)
{
    EXPECT_EQ(selectCertificate(kCerts, "").result, CertSelection::NoSelector);
}

TEST(E2eCertSelection, MissedSelectorIsRefused)
{
    EXPECT_EQ(selectCertificate(kCerts, "zz").result, CertSelection::NoMatch);
}

TEST(E2eCertSelection, AmbiguousPrefixIsRefused)
{
    const auto c = selectCertificate(kCerts, "aa");
    EXPECT_EQ(c.result, CertSelection::Ambiguous);
    EXPECT_TRUE(c.id.empty());
}

TEST(E2eCertSelection, UniquePrefixIsChosen)
{
    const auto c = selectCertificate(kCerts, "aa2");
    EXPECT_EQ(c.result, CertSelection::Chosen);
    EXPECT_EQ(c.id, "aa22-sign");
}

TEST(E2eCertSelection, FullIdentityWinsOverALongerOneItPrefixes)
{
    const auto c = selectCertificate(kCerts, "cc44");
    EXPECT_EQ(c.result, CertSelection::Chosen);
    EXPECT_EQ(c.id, "cc44");
}

TEST(E2eCertSelection, AMatchThatCannotSignIsRefused)
{
    EXPECT_EQ(selectCertificate(kCerts, "bb33").result, CertSelection::NotSigning);
}

TEST(E2eAutoPrompter, AnswersByPinIdentity)
{
    const auto env = envOf({{"LIBRESCRS_TEST_SIGN_PIN", "s-secret"},
                            {"LIBRESCRS_TEST_SIGN_PIN_ID", "pin:02"},
                            {"LIBRESCRS_TEST_PIN", "u-secret"},
                            {"LIBRESCRS_TEST_PIN_ID", "pin:01"}});
    const auto sign = ask(pinRequest("sign", "pin:02"), env);
    ASSERT_TRUE(sign.answer);
    EXPECT_EQ(sign.secret, "s-secret");
    const auto user = ask(pinRequest("user", "pin:01"), env);
    ASSERT_TRUE(user.answer);
    EXPECT_EQ(user.secret, "u-secret");
}

TEST(E2eAutoPrompter, NeverSendsAPukEvenWithItsVariablesSet)
{
    namespace Wire = LibreLinux::PrompterWire;
    const auto env = envOf({{"LIBRESCRS_TEST_PUK", "p-secret"},
                            {"LIBRESCRS_TEST_PUK_ID", "puk:01"},
                            {"LIBRESCRS_TEST_PIN", "u-secret"},
                            {"LIBRESCRS_TEST_PIN_ID", "puk:01"},
                            {"LIBRESCRS_NEW_PIN", "n-secret"}});
    for (const auto purpose : {Wire::PromptPurpose::Use, Wire::PromptPurpose::Unblock, Wire::PromptPurpose::Change}) {
        for (const char* kind : {Wire::kKindPin, Wire::kKindChangePin}) {
            auto req = pinRequest("puk", "puk:01");
            req.kind = kind;
            req.purpose = Wire::purposeToken(purpose);
            const auto d = ask(req, env);
            EXPECT_FALSE(d.answer) << kind << ' ' << req.purpose;
            EXPECT_TRUE(d.secret.empty()) << kind << ' ' << req.purpose;
            // Where the purpose fits the form, the PUK is refused for what it is.
            const bool fits = (purpose == Wire::PromptPurpose::Use && kind == Wire::kKindPin) ||
                              (purpose == Wire::PromptPurpose::Change && kind == Wire::kKindChangePin);
            if (fits) {
                EXPECT_EQ(d.reason, "unknown-pin-kind");
            }
        }
    }
}

TEST(E2eAutoPrompter, DifferentPinIdIsCancelledNotAnsweredWithAnotherPin)
{
    const auto env = envOf({{"LIBRESCRS_TEST_SIGN_PIN", "s-secret"},
                            {"LIBRESCRS_TEST_SIGN_PIN_ID", "pin:02"},
                            {"LIBRESCRS_TEST_PIN", "u-secret"},
                            {"LIBRESCRS_TEST_PIN_ID", "pin:01"}});
    const auto d = ask(pinRequest("sign", "pin:09"), env);
    EXPECT_FALSE(d.answer);
    EXPECT_TRUE(d.secret.empty());
}

TEST(E2eAutoPrompter, UnknownPinIsCancelledEvenWhenAnotherPinIsSet)
{
    const auto env = envOf({{"LIBRESCRS_TEST_PIN", "u-secret"}, {"LIBRESCRS_TEST_PIN_ID", "pin:01"}});
    for (const char* kind : {"unknown", "", "other"}) {
        const auto d = ask(pinRequest(kind, "pin:01"), env);
        EXPECT_FALSE(d.answer) << kind;
        EXPECT_TRUE(d.secret.empty()) << kind;
    }
    // A role with no variable configured.
    EXPECT_FALSE(ask(pinRequest("sign", "pin:02"), env).answer);
}

TEST(E2eAutoPrompter, PinWithoutAnIdentityLockIsCancelled)
{
    const auto env = envOf({{"LIBRESCRS_TEST_SIGN_PIN", "s-secret"}});
    EXPECT_FALSE(ask(pinRequest("sign", "pin:02"), env).answer);
}

TEST(E2eAutoPrompter, AnyRetryContextIsCancelled)
{
    const auto env = envOf({{"LIBRESCRS_TEST_SIGN_PIN", "s-secret"}, {"LIBRESCRS_TEST_SIGN_PIN_ID", "pin:02"}});
    auto req = pinRequest("sign", "pin:02");
    EXPECT_TRUE(ask(req, env).answer);
    for (const std::uint32_t attempt : {1U, 2U, 7U}) {
        req.attempt = attempt;
        const auto d = ask(req, env);
        EXPECT_FALSE(d.answer) << attempt;
        EXPECT_TRUE(d.secret.empty()) << attempt;
    }
}

TEST(E2eAutoPrompter, SecondRequestForOnePinIdentityIsCancelled)
{
    const auto env = envOf({{"LIBRESCRS_TEST_SIGN_PIN", "s-secret"},
                            {"LIBRESCRS_TEST_SIGN_PIN_ID", "pin:02"},
                            {"LIBRESCRS_TEST_PIN", "u-secret"},
                            {"LIBRESCRS_TEST_PIN_ID", "pin:01"}});
    AnswerLedger ledger;
    ASSERT_TRUE(decideSecret(pinRequest("sign", "pin:02"), env, ledger).answer);
    const auto again = decideSecret(pinRequest("sign", "pin:02"), env, ledger);
    EXPECT_FALSE(again.answer);
    EXPECT_TRUE(again.secret.empty());
    EXPECT_EQ(again.reason, "already-answered");
    // Another identity is a different PIN, answered on its own first ask.
    EXPECT_TRUE(decideSecret(pinRequest("user", "pin:01"), env, ledger).answer);
}

TEST(E2eAutoPrompter, ARefusedRequestDoesNotUseUpTheIdentity)
{
    const auto env = envOf({{"LIBRESCRS_TEST_SIGN_PIN", "s-secret"}, {"LIBRESCRS_TEST_SIGN_PIN_ID", "pin:02"}});
    AnswerLedger ledger;
    auto wrongPurpose = pinRequest("sign", "pin:02");
    wrongPurpose.purpose = "activate_key";
    EXPECT_FALSE(decideSecret(wrongPurpose, env, ledger).answer);
    EXPECT_TRUE(decideSecret(pinRequest("sign", "pin:02"), env, ledger).answer);
}

TEST(E2eAutoPrompter, OnlyPurposeUseIsAnsweredForASingleFieldPin)
{
    const auto env = envOf({{"LIBRESCRS_TEST_SIGN_PIN", "s-secret"}, {"LIBRESCRS_TEST_SIGN_PIN_ID", "pin:02"}});
    for (const char* purpose : {"activate_key", "unblock", "change", "activate_pin", "", "other"}) {
        auto req = pinRequest("sign", "pin:02");
        req.purpose = purpose;
        const auto d = ask(req, env);
        EXPECT_FALSE(d.answer) << purpose;
        EXPECT_TRUE(d.secret.empty()) << purpose;
    }
    EXPECT_TRUE(ask(pinRequest("sign", "pin:02"), env).answer);
}

TEST(E2eAutoPrompter, ChangeIsAnsweredOnlyForPurposeChangeWithANonEmptyNewPin)
{
    const std::map<std::string, std::string> base{{"LIBRESCRS_TEST_PIN", "u-secret"},
                                                  {"LIBRESCRS_TEST_PIN_ID", "pin:01"}};
    auto request = [](std::string_view purpose) {
        auto r = pinRequest("user", "pin:01");
        r.kind = LibreLinux::PrompterWire::kKindChangePin;
        r.purpose = std::string{purpose};
        return r;
    };
    auto withNew = base;
    withNew["LIBRESCRS_NEW_PIN"] = "n-secret";
    const auto ok =
        ask(request(LibreLinux::PrompterWire::purposeToken(LibreLinux::PrompterWire::PromptPurpose::Change)),
            envOf(withNew));
    ASSERT_TRUE(ok.answer);
    EXPECT_EQ(ok.secret, "u-secret");
    EXPECT_EQ(ok.secondary, "n-secret");
    EXPECT_FALSE(ask(request("use"), envOf(withNew)).answer);
    EXPECT_FALSE(ask(request("unblock"), envOf(withNew)).answer);
    EXPECT_FALSE(ask(request(LibreLinux::PrompterWire::purposeToken(LibreLinux::PrompterWire::PromptPurpose::Change)),
                     envOf(base))
                     .answer);
    auto emptyNew = base;
    emptyNew["LIBRESCRS_NEW_PIN"] = "";
    const auto refused =
        ask(request(LibreLinux::PrompterWire::purposeToken(LibreLinux::PrompterWire::PromptPurpose::Change)),
            envOf(emptyNew));
    EXPECT_FALSE(refused.answer);
    EXPECT_EQ(refused.reason, "new-pin-unset");
    EXPECT_TRUE(refused.secret.empty());
    EXPECT_TRUE(refused.secondary.empty());
}

TEST(E2eAutoPrompter, ARefusedChangeDoesNotUseUpTheIdentity)
{
    const auto env = envOf({{"LIBRESCRS_TEST_PIN", "u-secret"}, {"LIBRESCRS_TEST_PIN_ID", "pin:01"}});
    AnswerLedger ledger;
    auto change = pinRequest("user", "pin:01");
    change.kind = LibreLinux::PrompterWire::kKindChangePin;
    change.purpose = LibreLinux::PrompterWire::purposeToken(LibreLinux::PrompterWire::PromptPurpose::Change);
    EXPECT_FALSE(decideSecret(change, env, ledger).answer); // no new PIN
    EXPECT_TRUE(decideSecret(pinRequest("user", "pin:01"), env, ledger).answer);
}

TEST(E2eAutoPrompter, UnreadableAttemptIsCancelled)
{
    const auto env = envOf({{"LIBRESCRS_TEST_SIGN_PIN", "s-secret"}, {"LIBRESCRS_TEST_SIGN_PIN_ID", "pin:02"}});
    auto req = pinRequest("sign", "pin:02");
    req.attemptMalformed = true;
    EXPECT_FALSE(ask(req, env).answer);
}

TEST(E2eAutoPrompter, CanAndMrzStayAnsweredFromTheirVariablesOnTheFirstAttempt)
{
    const auto env = envOf({{"LIBRESCRS_CAN", "123456"}, {"LIBRESCRS_MRZ", "mrz-line"}});
    SecretRequest can;
    can.kind = LibreLinux::PrompterWire::kKindCan;
    EXPECT_EQ(ask(can, env).secret, "123456");
    SecretRequest mrz;
    mrz.kind = LibreLinux::PrompterWire::kKindMrz;
    EXPECT_EQ(ask(mrz, env).secret, "mrz-line");
    can.attempt = 2;
    EXPECT_FALSE(ask(can, env).answer);
}

TEST(E2eAutoPrompter, TheDecisionNamesTheVariableNeverTheValue)
{
    const auto env = envOf({{"LIBRESCRS_TEST_SIGN_PIN", "s-secret"}, {"LIBRESCRS_TEST_SIGN_PIN_ID", "pin:02"}});
    const auto d = ask(pinRequest("sign", "pin:02"), env);
    EXPECT_EQ(d.source, "LIBRESCRS_TEST_SIGN_PIN");
    EXPECT_EQ(d.reason.find("s-secret"), std::string::npos);
}
