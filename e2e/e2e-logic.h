// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// The two decisions the e2e tools make before a card's counter can be spent,
// kept free of D-Bus so a test can drive them without a bus or a card:
//   * which certificate sign-proof signs with (selectCertificate), and
//   * whether the auto-prompter answers a secret request, and with what
//     (decideSecret).
// Both fail closed: when in doubt the answer is "no".
//
// What a PIN answer is protected by: the identity lock (a PIN goes only to the
// pin_id its *_ID variable names), the purpose lock, and the ledger that lets
// each PIN identity be answered at most once per process. The agent sends no
// retry context ("attempt") with a PIN request, so the ledger is the guard
// against a rejected PIN going out a second time; the attempt check is a
// defence for a hand-injected signal and for CAN/MRZ, which do carry it.
//
// Test harness only, like the tools that include it.

#pragma once

#include "PrompterWire.h" // the wire's kind and purpose words

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace LibreLinux::E2eLogic {

// ---- certificate selection ---------------------------------------------------

struct CertCandidate
{
    std::string id;
    bool signing = false;
};

enum class CertSelection {
    Chosen,     // exactly one certificate; `id` names it
    NoSelector, // nothing was asked for
    NoMatch,    // the selector names no certificate
    Ambiguous,  // a prefix several certificates share
    NotSigning, // the one match cannot sign
};

struct CertChoice
{
    CertSelection result = CertSelection::NoSelector;
    std::string id;
};

// An exact identity wins over a longer one it prefixes; otherwise the selector
// must be a prefix of exactly one identity. Never falls back to "the first".
inline CertChoice selectCertificate(const std::vector<CertCandidate>& certs, std::string_view selector)
{
    if (selector.empty()) {
        return {CertSelection::NoSelector, {}};
    }
    const CertCandidate* match = nullptr;
    std::size_t prefixed = 0;
    for (const auto& c : certs) {
        if (c.id == selector) {
            match = &c;
            prefixed = 1;
            break;
        }
        if (c.id.size() > selector.size() && std::string_view{c.id}.substr(0, selector.size()) == selector) {
            match = &c;
            ++prefixed;
        }
    }
    if (prefixed == 0) {
        return {CertSelection::NoMatch, {}};
    }
    if (prefixed > 1) {
        return {CertSelection::Ambiguous, {}};
    }
    if (!match->signing) {
        return {CertSelection::NotSigning, match->id};
    }
    return {CertSelection::Chosen, match->id};
}

// ---- secret requests ---------------------------------------------------------

// What the auto-prompter reads of a request. Only the metadata: no secret.
struct SecretRequest
{
    std::string kind;                     // a PrompterWire kind word
    std::string purpose;                  // what the dialog is for; empty when absent
    std::string pinKind;                  // "user" | "sign" | ... ; empty when absent
    std::string pinId;                    // the card's identity of that PIN; empty when absent
    std::optional<std::uint32_t> attempt; // retry context; absent on a first prompt
    bool attemptMalformed = false;        // present, but not an unsigned integer
};

using EnvLookup = std::function<const char*(const char*)>;

struct SecretDecision
{
    bool answer = false;
    std::string reason;    // why not, or empty
    std::string source;    // the variable the secret came from: a NAME, never a value
    std::string secret;    // meaningful only when answer is true
    std::string secondary; // the new PIN of a change; empty otherwise
};

// The PIN identities this process has already answered. Single-threaded by
// design: the prompter's adaptor is served from one event-loop thread, so the
// check and the record never interleave. A second request for
// one of them is refused: a PIN the card rejected would otherwise be sent
// again and spend another try.
class AnswerLedger
{
public:
    static std::string keyOf(const SecretRequest& req)
    {
        return req.pinKind + '\n' + req.pinId;
    }
    bool answered(const SecretRequest& req) const
    {
        return m_done.contains(keyOf(req));
    }
    void record(const SecretRequest& req)
    {
        m_done.insert(keyOf(req));
    }

private:
    std::set<std::string> m_done;
};

struct PinSlot
{
    const char* valueVar;
    const char* idVar;
};

// The variables behind each PIN role. The value variable holds the PIN; the id
// variable names the card identity (`pin_id`) it may be handed to.
inline std::optional<PinSlot> pinSlotFor(std::string_view pinKind)
{
    if (pinKind == "user") {
        return PinSlot{"LIBRESCRS_TEST_PIN", "LIBRESCRS_TEST_PIN_ID"};
    }
    if (pinKind == "sign") {
        return PinSlot{"LIBRESCRS_TEST_SIGN_PIN", "LIBRESCRS_TEST_SIGN_PIN_ID"};
    }
    // There is no "puk" slot, on purpose: this tool never sends a PUK.
    return std::nullopt;
}

// The variable holding the new PIN of a change.
inline constexpr const char* kNewPinVar = "LIBRESCRS_NEW_PIN";

// An unset variable and an empty one are the same: no secret.
inline const char* nonEmptyEnv(const EnvLookup& env, const char* name)
{
    const char* v = env(name);
    return (v != nullptr && *v != '\0') ? v : nullptr;
}

inline SecretDecision refuseSecret(std::string reason)
{
    SecretDecision d;
    d.reason = std::move(reason);
    return d;
}

inline SecretDecision giveSecret(const char* source, const char* value)
{
    SecretDecision d;
    d.answer = true;
    d.source = source;
    d.secret = value;
    return d;
}

// Answer a request for one secret, or refuse it.
//   * A retry context ("attempt" present and > 0, or unreadable) is refused.
//   * A PIN is answered only by the variable of its role AND only when the
//     request's pin_id equals that role's id variable. An unknown role, a
//     missing or different id, or an unset or empty variable is refused; no
//     other PIN is ever tried in its place.
//   * A single-field PIN is answered only for the purpose "use", and the
//     change form only for "change": activating a key or a PIN, or unblocking,
//     can change the card for good and is never answered here.
//   * Each PIN identity is answered at most once per process (the ledger).
//   * A change needs a non-empty new PIN in LIBRESCRS_NEW_PIN.
inline SecretDecision decideSecret(const SecretRequest& req, const EnvLookup& env, AnswerLedger& ledger)
{
    namespace Wire = LibreLinux::PrompterWire;

    if (req.attemptMalformed) {
        return refuseSecret("attempt-unreadable");
    }
    if (req.attempt.has_value() && *req.attempt > 0) {
        return refuseSecret("repeated-attempt");
    }

    if (req.kind == Wire::kKindCan) {
        const char* v = nonEmptyEnv(env, "LIBRESCRS_CAN");
        return v ? giveSecret("LIBRESCRS_CAN", v) : refuseSecret("env-unset");
    }
    if (req.kind == Wire::kKindMrz) {
        const char* v = nonEmptyEnv(env, "LIBRESCRS_MRZ");
        return v ? giveSecret("LIBRESCRS_MRZ", v) : refuseSecret("env-unset");
    }
    const bool change = req.kind == Wire::kKindChangePin;
    if (req.kind != Wire::kKindPin && !change) {
        return refuseSecret("unknown-kind");
    }
    if (req.purpose != Wire::purposeToken(change ? Wire::PromptPurpose::Change : Wire::PromptPurpose::Use)) {
        return refuseSecret("purpose-not-allowed");
    }

    const auto slot = pinSlotFor(req.pinKind);
    if (!slot) {
        return refuseSecret("unknown-pin-kind");
    }
    const char* wantId = nonEmptyEnv(env, slot->idVar);
    if (wantId == nullptr) {
        return refuseSecret("id-unset");
    }
    if (req.pinId != wantId) {
        return refuseSecret("pin-id-mismatch");
    }
    if (ledger.answered(req)) {
        return refuseSecret("already-answered");
    }
    const char* v = nonEmptyEnv(env, slot->valueVar);
    if (v == nullptr) {
        return refuseSecret("env-unset");
    }
    auto d = giveSecret(slot->valueVar, v);
    if (change) {
        const char* fresh = nonEmptyEnv(env, kNewPinVar);
        if (fresh == nullptr) {
            return refuseSecret("new-pin-unset");
        }
        d.secondary = fresh;
    }
    ledger.record(req);
    return d;
}

} // namespace LibreLinux::E2eLogic
