// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// AUTONOMOUS TEST HARNESS — NOT part of the shipped product, not a CMake
// target. CI compiles it via e2e/build.sh but never runs it.
//
// Headless auto-prompter: implements org.librescrs.Prompter1 so a through-the-
// agent hardware smoke run needs NO human at the pinentry dialog. It answers
// RequestSecret(kind) — and RequestSecrets(kind) for the two-secret change_pin
// flow — from env-provided secrets and returns them in a sealed memfd
// (SCM_RIGHTS), exactly like the real KDE prompter, but only when a physical
// GATE FILE exists, so a PIN can never be released by accident.
//
// It REUSES the tree's own sealed-memfd creator (common/SealedMemfdCreator.h)
// and the generated Prompter1 adaptor, so the seal set it produces is byte-for-
// byte identical to the real prompter's and satisfies the agent's
// SecretMemfdReader contract.
//
// SAFETY: never logs secret bytes; fail-closed (cancelled) when the gate is
// absent or no variable matches the request.
//
// WHICH SECRET ANSWERS WHICH REQUEST. A PIN request is answered by the PIN's
// identity (the request's pin_kind and pin_id), never by "the" PIN:
//   pin_kind=user  LIBRESCRS_TEST_PIN       + LIBRESCRS_TEST_PIN_ID
//   pin_kind=sign  LIBRESCRS_TEST_SIGN_PIN  + LIBRESCRS_TEST_SIGN_PIN_ID
// The *_ID variable holds the card identity (pin_id) the PIN may be handed to;
// the refusal log prints the identity of a request it did not answer. A request
// with another role, another pin_id, or no variable pair is cancelled: no other
// PIN is sent in its place. LIBRESCRS_CAN / LIBRESCRS_MRZ answer the CAN / MRZ
// requests; LIBRESCRS_NEW_PIN is the new PIN of a change. A PUK is NEVER
// sent: a request for one is cancelled whatever variables are set.
//
// WHAT PROTECTS A CARD'S RETRY COUNTER. The agent sends no retry context
// ("attempt") with a PIN request, so that is not the guard. These are:
//   * the identity lock above (a PIN goes only to the pin_id it is bound to);
//   * the purpose lock: a single-field PIN is answered only for purpose "use",
//     a change only for "change"; activating or unblocking is never answered;
//   * each PIN identity is answered at most ONCE per process, so a PIN the card
//     rejected is not sent again by a second request in the same run.
// A request that does carry a retry context (attempt > 0, as a CAN or MRZ
// retry does) is cancelled too.

#include "org.librescrs.Prompter1_adaptor.h" // generated (build/*/generated)

#include "PrompterWire.h"       // LibreLinux::PrompterWire kind/status vocab
#include "e2e-logic.h"          // which request is answered, and from which variable
#include "SealedMemfdCreator.h" // LibreLinux::Common::makeSealedMemfd

#include <sdbus-c++/AdaptorInterfaces.h>
#include <sdbus-c++/IConnection.h>
#include <sdbus-c++/Types.h>

#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <pthread.h>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <unistd.h>
#include <vector>

namespace {

constexpr const char* kServiceName = "org.librescrs.Prompter1";
constexpr const char* kObjectPath = "/org/librescrs/Prompter1";
constexpr const char* kDefaultGate = "/tmp/librescrs-e2e/prompt.gate";

namespace wire = LibreLinux::PrompterWire;

std::string gatePath()
{
    const char* g = std::getenv("LIBRESCRS_PROMPTER_GATE");
    return (g && *g) ? std::string{g} : std::string{kDefaultGate};
}

bool gateOpen()
{
    return ::access(gatePath().c_str(), F_OK) == 0;
}

// Does the request's alternative-kind option name @p kind? A missing or
// mistyped entry reads as "not offered" — the same treated-as-absent tolerance
// the real prompter's option lifts have.
bool altKindsOffer(const std::map<std::string, sdbus::Variant>& options, std::string_view kind)
{
    const auto it = options.find(wire::kOptAltKinds);
    if (it == options.end()) {
        return false;
    }
    try {
        for (const auto& offered : it->second.get<std::vector<std::string>>()) {
            if (offered == kind) {
                return true;
            }
        }
    } catch (const sdbus::Error&) {
        return false;
    }
    return false;
}

// Does this run want the harness to take an offered switch to the MRZ form?
// A run that does not say so explicitly behaves byte-for-byte as before, so
// every existing leg keeps answering the requested kind.
bool mrzSwitchRequested()
{
    const char* v = std::getenv("LIBRESCRS_FORCE_MRZ");
    return v != nullptr && std::string_view{v} == "1";
}

// A sealed memfd built via the SAME shared creator the real prompter uses:
// F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE, SEAL_SEAL omitted. Never logs
// bytes. Empty span -> a valid 0-byte sealed fd (the cancellation carrier).
int sealedFd(std::string_view bytes)
{
    return LibreLinux::Common::makeSealedMemfd(
        "librescrs-e2e-secret",
        std::span<const std::uint8_t>{reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size()});
}

std::string optionString(const std::map<std::string, sdbus::Variant>& options, const char* key)
{
    const auto it = options.find(key);
    if (it == options.end()) {
        return {};
    }
    try {
        return it->second.get<std::string>();
    } catch (const sdbus::Error&) {
        return {};
    }
}

// What the request says about itself, without any secret.
LibreLinux::E2eLogic::SecretRequest requestOf(const std::string& kind,
                                              const std::map<std::string, sdbus::Variant>& options)
{
    LibreLinux::E2eLogic::SecretRequest r;
    r.kind = kind;
    r.purpose = optionString(options, wire::kOptPurpose);
    r.pinKind = optionString(options, wire::kOptPinKind);
    r.pinId = optionString(options, wire::kOptPinId);
    if (const auto it = options.find(wire::kOptAttempt); it != options.end()) {
        try {
            r.attempt = it->second.get<std::uint32_t>();
        } catch (const sdbus::Error&) {
            r.attemptMalformed = true;
        }
    }
    return r;
}

const char* envLookup(const char* name)
{
    return std::getenv(name);
}

// stderr log: the request's identity and purpose and whether it was answered,
// plus the NAME of the variable that answered. Never a secret.
void logDecision(const LibreLinux::E2eLogic::SecretRequest& req, const std::map<std::string, sdbus::Variant>& options,
                 bool answered, const std::string& why)
{
    const std::string attempt = req.attemptMalformed ? "unreadable"
                                : req.attempt        ? std::to_string(*req.attempt)
                                                     : "none";
    std::fprintf(stderr,
                 "[auto-prompter] RequestSecret kind=%s purpose=%s pin_kind=%s pin_id=%s key_label=\"%s\" "
                 "attempt=%s answered=%s%s%s\n",
                 req.kind.c_str(), req.purpose.c_str(), req.pinKind.c_str(), req.pinId.c_str(),
                 optionString(options, wire::kOptKeyLabel).c_str(), attempt.c_str(), answered ? "yes" : "no",
                 answered ? " from=" : " reason=", why.c_str());
}

class AutoPrompter final : public sdbus::AdaptorInterfaces<org::librescrs::Prompter1_adaptor>
{
public:
    AutoPrompter(sdbus::IConnection& connection, sdbus::ObjectPath path)
        : AdaptorInterfaces(connection, std::move(path))
    {
        registerAdaptor();
    }
    ~AutoPrompter()
    {
        unregisterAdaptor();
    }

    AutoPrompter(const AutoPrompter&) = delete;
    AutoPrompter& operator=(const AutoPrompter&) = delete;
    AutoPrompter(AutoPrompter&&) = delete;
    AutoPrompter& operator=(AutoPrompter&&) = delete;

private:
    LibreLinux::E2eLogic::AnswerLedger m_ledger;

    void RequestSecret(sdbus::Result<std::string, sdbus::UnixFd, std::string>&& result, std::string kind,
                       std::map<std::string, sdbus::Variant> options) override
    {
        // No window is raised here, so the reply is built and sent at once;
        // the adaptor is asynchronous for the production prompter's sake.
        auto reply = buildSecretReply(kind, options);
        result.returnResults(std::get<0>(reply), std::get<1>(reply), std::get<2>(reply));
    }

    std::tuple<std::string, sdbus::UnixFd, std::string>
    buildSecretReply(const std::string& kind, const std::map<std::string, sdbus::Variant>& options)
    {
        namespace logic = LibreLinux::E2eLogic;
        const auto cancelled = [] {
            return std::tuple<std::string, sdbus::UnixFd, std::string>{
                std::string{wire::replyStatusToken(wire::PromptReplyStatus::Cancelled)},
                sdbus::UnixFd{sealedFd({}), sdbus::adopt_fd}, std::string{}};
        };
        const auto req = requestOf(kind, options);

        // SAFETY GATE: no gate file -> never release anything.
        if (!gateOpen()) {
            logDecision(req, options, false, "no-gate");
            return cancelled();
        }

        // Stand in for a user who takes the offered switch to the MRZ form:
        // answer the alternative credential with the distinct status, so a leg
        // can drive the alternative-kind path with no human at the dialog. All
        // conditions must hold: the gate above, an explicit request from this
        // run, an actual offer on this prompt, and no retry context.
        if (kind == wire::kKindCan && mrzSwitchRequested() && altKindsOffer(options, wire::kKindMrz)) {
            auto mrzReq = req;
            mrzReq.kind = wire::kKindMrz;
            const auto d = logic::decideSecret(mrzReq, envLookup, m_ledger);
            logDecision(req, options, d.answer, d.answer ? d.source : d.reason);
            if (!d.answer) {
                return cancelled();
            }
            return {std::string{wire::replyStatusToken(wire::PromptReplyStatus::OkMrz)},
                    sdbus::UnixFd{sealedFd(d.secret), sdbus::adopt_fd}, std::string{}};
        }

        // The decision names the variable that answers by the request's own
        // identity; a request nothing matches is cancelled, never answered with
        // some other secret.
        const auto d = logic::decideSecret(req, envLookup, m_ledger);
        logDecision(req, options, d.answer, d.answer ? d.source : d.reason);
        if (!d.answer) {
            return cancelled();
        }
        // Exactly the env bytes, no trailing newline.
        return {std::string{wire::replyStatusToken(wire::PromptReplyStatus::Ok)},
                sdbus::UnixFd{sealedFd(d.secret), sdbus::adopt_fd}, std::string{}};
    }

    // The multi-secret path (change_pin): primary = current PIN, secondary =
    // new PIN. Same fail-closed discipline as the single-secret path: the gate
    // file, the current PIN by the identity of the request, and the new PIN's
    // variable (non-empty); nothing is released unless both are present.
    // Answering with a half-filled pair would let a change run with a
    // fabricated second secret, so the check is all-or-nothing.
    void RequestSecrets(sdbus::Result<std::string, sdbus::UnixFd, sdbus::UnixFd, std::string>&& result,
                        std::string kind, std::map<std::string, sdbus::Variant> options) override
    {
        auto reply = buildSecretsReply(kind, options);
        result.returnResults(std::get<0>(reply), std::get<1>(reply), std::get<2>(reply), std::get<3>(reply));
    }

    std::tuple<std::string, sdbus::UnixFd, sdbus::UnixFd, std::string>
    buildSecretsReply(const std::string& kind, const std::map<std::string, sdbus::Variant>& options)
    {
        namespace logic = LibreLinux::E2eLogic;
        const auto req = requestOf(kind, options);
        const auto refuse = [&](const std::string& reason) {
            logDecision(req, options, false, reason);
            return std::tuple{std::string{wire::replyStatusToken(wire::PromptReplyStatus::Cancelled)},
                              sdbus::UnixFd{sealedFd({}), sdbus::adopt_fd},
                              sdbus::UnixFd{sealedFd({}), sdbus::adopt_fd}, std::string{}};
        };

        if (!gateOpen()) {
            return refuse("no-gate");
        }
        if (kind != wire::kKindChangePin) {
            return refuse("unknown-kind");
        }

        const auto current = logic::decideSecret(req, envLookup, m_ledger);
        if (!current.answer) {
            return refuse(current.reason);
        }

        logDecision(req, options, true, current.source);
        return {std::string{wire::replyStatusToken(wire::PromptReplyStatus::Ok)},
                sdbus::UnixFd{sealedFd(current.secret), sdbus::adopt_fd},
                sdbus::UnixFd{sealedFd(current.secondary), sdbus::adopt_fd}, std::string{}};
    }

    void Reset() override
    {
        std::fprintf(stderr, "[auto-prompter] Reset (no-op)\n");
    }

    // Notices are not part of what this harness answers: "error", no window.
    void ShowNotice(sdbus::Result<std::string>&& result, std::string kind,
                    std::map<std::string, sdbus::Variant> /*options*/) override
    {
        std::fprintf(stderr, "[auto-prompter] ShowNotice kind=%s -> error\n", kind.c_str());
        result.returnResults(std::string{
            LibreLinux::PrompterWire::replyStatusToken(LibreLinux::PrompterWire::PromptReplyStatus::Error)});
    }

    uint32_t ProtocolVersion() override
    {
        return LibreLinux::PrompterWire::kProtocolVersion;
    }

    void Cancel(const std::string& promptId) override
    {
        // No dialog to dismiss — clean no-op.
        std::fprintf(stderr, "[auto-prompter] Cancel id=%s (no-op)\n", promptId.c_str());
    }
};

} // namespace

int main(int argc, char** argv)
{
    if (argc > 1) {
        const bool help = std::string_view{argv[1]} == "--help" || std::string_view{argv[1]} == "-h";
        std::fprintf(stderr, "usage: auto-prompter            (no arguments; configured by the environment)\n"
                             "\n"
                             "A PIN request is answered by the PIN's identity in the request:\n"
                             "  pin_kind=user  LIBRESCRS_TEST_PIN       (+ LIBRESCRS_TEST_PIN_ID)\n"
                             "  pin_kind=sign  LIBRESCRS_TEST_SIGN_PIN  (+ LIBRESCRS_TEST_SIGN_PIN_ID)\n"
                             "A PUK is never sent: a request for one is cancelled.\n"
                             "The *_ID variable is the card identity (pin_id) the PIN may be handed to;\n"
                             "a request for any other PIN is cancelled, and the log shows its identity.\n"
                             "Also: LIBRESCRS_CAN, LIBRESCRS_MRZ, LIBRESCRS_NEW_PIN (a change's new PIN),\n"
                             "LIBRESCRS_FORCE_MRZ=1, LIBRESCRS_PROMPTER_GATE (nothing is answered unless\n"
                             "that file exists). Each PIN identity is answered once per process, and only\n"
                             "for purpose use (a change: purpose change); a retry context is cancelled.\n"
                             "No PIN value is ever printed.\n");
        return help ? 0 : 2;
    }
    // Block the termination signals in every thread, then wait for one in main
    // while the sd-bus event loop runs async — a clean, race-free shutdown.
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &mask, nullptr);

    auto connection = sdbus::createSessionBusConnection();
    if (connection == nullptr) {
        std::fprintf(stderr, "[auto-prompter] FATAL: no session bus (run under dbus-run-session)\n");
        return 1;
    }

    try {
        connection->requestName(sdbus::ServiceName{kServiceName});
    } catch (const sdbus::Error& e) {
        std::fprintf(stderr, "[auto-prompter] FATAL: name %s taken: %s\n", kServiceName, e.getMessage().c_str());
        return 1;
    }

    AutoPrompter prompter(*connection, sdbus::ObjectPath{kObjectPath});
    connection->enterEventLoopAsync();

    std::fprintf(stderr, "[auto-prompter] ready: owns %s at %s (gate=%s)\n", kServiceName, kObjectPath,
                 gatePath().c_str());

    int sig = 0;
    sigwait(&mask, &sig);
    std::fprintf(stderr, "[auto-prompter] signal %d — leaving event loop\n", sig);
    connection->leaveEventLoop();
    return 0;
}
