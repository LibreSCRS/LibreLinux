// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "EnvPrompterService.h"

#include "CallerAuthorizer.h"
#include "PrompterWire.h" // shared Prompter1 kind / option-key / status vocabulary
#include "SecretMemfd.h"

#include <sdbus-c++/Message.h>

#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <tuple>
#include <utility>

namespace LibreLinux::Prompter {

namespace {

// The ONLY two variables this prompter reads: the test PIN, and the identity
// of the PIN it may be handed to.
constexpr const char* kTestPinVar = "LIBRESCRS_TEST_PIN";
constexpr const char* kExpectedPinIdVar = "LIBRESCRS_TEST_PIN_ID";

std::optional<std::string> envValue(const char* name)
{
    const char* v = std::getenv(name);
    if (v == nullptr || *v == '\0') {
        return std::nullopt;
    }
    return std::string{v};
}

// True iff `options` carries the wire's retry-context `attempt` key with a
// value > 0 -- a genuine re-prompt (the previous answer for this kind was
// rejected by the card), never a first-ever ask. A missing or mistyped key
// answers false, same tolerant-lift convention as PrompterService's own
// option readers.
bool isRetryPrompt(const std::map<std::string, sdbus::Variant>& options)
{
    auto it = options.find(PrompterWire::kOptAttempt);
    if (it == options.end()) {
        return false;
    }
    try {
        return it->second.get<std::uint32_t>() > 0;
    } catch (const sdbus::Error&) {
        return false;
    }
}

std::tuple<std::string, sdbus::UnixFd, std::string> errorReply(const std::string& message)
{
    sdbus::UnixFd fd{makeEmptySealedFd(), sdbus::adopt_fd};
    return std::make_tuple(std::string{PrompterWire::replyStatusToken(PrompterWire::PromptReplyStatus::Error)},
                           std::move(fd), message);
}

std::tuple<std::string, sdbus::UnixFd, std::string> cancelledReply()
{
    sdbus::UnixFd fd{makeEmptySealedFd(), sdbus::adopt_fd};
    return std::make_tuple(std::string{PrompterWire::replyStatusToken(PrompterWire::PromptReplyStatus::Cancelled)},
                           std::move(fd), std::string{});
}

// A string option, or empty when absent or of another type.
std::string optionString(const std::map<std::string, sdbus::Variant>& options, const char* key)
{
    auto it = options.find(key);
    if (it == options.end()) {
        return {};
    }
    try {
        return it->second.get<std::string>();
    } catch (const sdbus::Error&) {
        return {};
    }
}

// What was refused, so an operator can see why a run was not answered. Only
// request metadata: no secret is read before the lock, so none can be logged.
void logRefusal(const char* method, const std::string& kind, const std::string& purpose, const std::string& pinKind,
                const std::string& pinId, bool expectedPinIdSet)
{
    std::fprintf(stderr,
                 "librescrs-pinentry-test: %s refused (cancelled): kind=%s purpose=%s pin_kind=%s pin_id=%s%s\n",
                 method, kind.c_str(), purpose.c_str(), pinKind.c_str(), pinId.c_str(),
                 expectedPinIdSet ? "" : " (no expected pin_id configured)");
}

} // namespace

EnvPrompterService::EnvPrompterService(sdbus::IConnection& connection, sdbus::ObjectPath path)
    : AdaptorInterfaces(connection, std::move(path))
{
    // Per sdbus-c++ contract: register at the END of the ctor.
    registerAdaptor();
}

EnvPrompterService::~EnvPrompterService()
{
    unregisterAdaptor();
}

std::tuple<std::string, sdbus::UnixFd, std::string>
EnvPrompterService::buildSecretReply(const std::string& kind, const std::map<std::string, sdbus::Variant>& options)
{
    const pid_t ownerPid = authorizeCaller("RequestSecret");
    if (ownerPid == 0) {
        sdbus::UnixFd fd{makeEmptySealedFd(), sdbus::adopt_fd};
        return std::make_tuple(
            std::string{PrompterWire::replyStatusToken(PrompterWire::PromptReplyStatus::Unauthorized)}, std::move(fd),
            std::string{});
    }

    // The lock, BEFORE any secret is read: this prompter answers one request
    // only -- a PIN to use, of role "user", whose identity is the one the
    // operator verified beforehand. Anything else is cancelled: a wrong
    // routing must never receive the test PIN, since presenting it to another
    // PIN of the card can change the card for good.
    const std::string purpose = optionString(options, PrompterWire::kOptPurpose);
    const std::string pinKind = optionString(options, PrompterWire::kOptPinKind);
    const std::string pinId = optionString(options, PrompterWire::kOptPinId);
    const auto expectedPinId = envValue(kExpectedPinIdVar);
    const bool expected = kind == PrompterWire::kKindPin &&
                          purpose == PrompterWire::purposeToken(PrompterWire::PromptPurpose::Use) &&
                          pinKind == "user" && expectedPinId.has_value() && pinId == *expectedPinId;
    if (!expected) {
        logRefusal("RequestSecret", kind, purpose, pinKind, pinId, expectedPinId.has_value());
        return cancelledReply();
    }

    // The real agent never attaches `attempt` to a PIN request (see the class
    // doc): this guard trips only on a hand-injected retry signal. A real
    // card's retry counter is protected by the lock above and the harness's
    // own discipline, not by this guard.
    if (m_pinFailed.load(std::memory_order_relaxed)) {
        return errorReply("test prompter: refusing pin -- a prior attempt was already rejected this run "
                          "(burn-through guard)");
    }
    if (isRetryPrompt(options)) {
        // The card rejected what we handed out last time. Trip the guard
        // BEFORE refusing so every later request in this process also refuses
        // -- mirrors g_pinFailed's "never present the secret again after the
        // first rejection."
        m_pinFailed.store(true, std::memory_order_relaxed);
        return errorReply("test prompter: refusing to retry pin after a rejected attempt (burn-through guard)");
    }

    const auto value = envValue(kTestPinVar);
    if (!value) {
        return errorReply(std::string{"test prompter: no test secret configured ("} + kTestPinVar + " unset)");
    }

    const int fd = makeSealedSecretFd(*value);
    if (fd < 0) {
        return errorReply("test prompter: failed to seal the test secret into a memfd");
    }
    sdbus::UnixFd wrapped{fd, sdbus::adopt_fd};
    return std::make_tuple(std::string{PrompterWire::replyStatusToken(PrompterWire::PromptReplyStatus::Ok)},
                           std::move(wrapped), std::string{});
}

std::tuple<std::string, sdbus::UnixFd, sdbus::UnixFd, std::string>
EnvPrompterService::buildSecretsReply(const std::string& kind, const std::map<std::string, sdbus::Variant>& options)
{
    const pid_t ownerPid = authorizeCaller("RequestSecrets");
    sdbus::UnixFd primary{makeEmptySealedFd(), sdbus::adopt_fd};
    sdbus::UnixFd secondary{makeEmptySealedFd(), sdbus::adopt_fd};
    if (ownerPid == 0) {
        return std::make_tuple(
            std::string{PrompterWire::replyStatusToken(PrompterWire::PromptReplyStatus::Unauthorized)},
            std::move(primary), std::move(secondary), std::string{});
    }
    // A change form is never the expected request (see the lock above).
    logRefusal("RequestSecrets", kind, optionString(options, PrompterWire::kOptPurpose),
               optionString(options, PrompterWire::kOptPinKind), optionString(options, PrompterWire::kOptPinId),
               envValue(kExpectedPinIdVar).has_value());
    return std::make_tuple(std::string{PrompterWire::replyStatusToken(PrompterWire::PromptReplyStatus::Cancelled)},
                           std::move(primary), std::move(secondary), std::string{});
}

void EnvPrompterService::RequestSecret(sdbus::Result<std::string, sdbus::UnixFd, std::string>&& result,
                                       std::string kind, std::map<std::string, sdbus::Variant> options)
{
    auto reply = buildSecretReply(kind, options);
    result.returnResults(std::get<0>(reply), std::get<1>(reply), std::get<2>(reply));
}

void EnvPrompterService::RequestSecrets(sdbus::Result<std::string, sdbus::UnixFd, sdbus::UnixFd, std::string>&& result,
                                        std::string kind, std::map<std::string, sdbus::Variant> options)
{
    auto reply = buildSecretsReply(kind, options);
    result.returnResults(std::get<0>(reply), std::get<1>(reply), std::get<2>(reply), std::get<3>(reply));
}

void EnvPrompterService::Reset()
{
    // Nothing to sweep -- this prompter raises no windows. Still gate on caller
    // identity for parity with the production contract.
    (void)authorizeCaller("Reset");
}

void EnvPrompterService::ShowNotice(sdbus::Result<std::string>&& result, std::string kind,
                                    std::map<std::string, sdbus::Variant> options)
{
    // The caller gate of every method here. Reset and Cancel do nothing
    // either way, so for them the gate only logs a rejection; ShowNotice
    // answers, and a non-agent caller is answered "unauthorized".
    if (authorizeCaller("ShowNotice") == 0) {
        result.returnResults(
            std::string{PrompterWire::replyStatusToken(PrompterWire::PromptReplyStatus::Unauthorized)});
        return;
    }
    // A notice is never the expected request.
    logRefusal("ShowNotice", kind, {}, optionString(options, PrompterWire::kOptPinKind),
               optionString(options, PrompterWire::kOptPinId), envValue(kExpectedPinIdVar).has_value());
    result.returnResults(std::string{PrompterWire::replyStatusToken(PrompterWire::PromptReplyStatus::Cancelled)});
}

uint32_t EnvPrompterService::ProtocolVersion()
{
    return PrompterWire::kProtocolVersion;
}

void EnvPrompterService::Cancel(const std::string& promptId)
{
    (void)promptId;
    // No real dialog is ever shown -- nothing to dismiss. Still gate on
    // caller identity for parity with the production contract (and so a
    // rejection is logged like every other method here).
    (void)authorizeCaller("Cancel");
}

pid_t EnvPrompterService::authorizeCaller(const char* method)
{
    pid_t callerPid = 0;
    try {
        callerPid = getObject().getCurrentlyProcessedMessage().getCredsPid();
    } catch (const sdbus::Error& e) {
        std::fprintf(stderr, "librescrs-pinentry-test: %s rejected: cannot resolve caller PID: %s\n", method,
                     e.getMessage().c_str());
        return 0;
    }

    const std::filesystem::path expectedPeer = CallerAuthorizer::resolveExpectedPeerPath();
    if (!CallerAuthorizer::isAuthorizedCaller(callerPid, expectedPeer)) {
        std::fprintf(stderr, "librescrs-pinentry-test: %s rejected: caller pid=%ld is not the agent (expected %s)\n",
                     method, static_cast<long>(callerPid), expectedPeer.c_str());
        return 0;
    }
    return callerPid;
}

} // namespace LibreLinux::Prompter
