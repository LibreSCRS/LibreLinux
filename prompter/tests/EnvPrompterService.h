// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once

#include "org.librescrs.Prompter1_adaptor.h"

#include <sdbus-c++/AdaptorInterfaces.h>
#include <sdbus-c++/IConnection.h>
#include <sdbus-c++/Types.h>

#include <sys/types.h> // pid_t

#include <atomic>
#include <map>
#include <string>
#include <tuple>

namespace LibreLinux::Prompter {

/// Headless @c org.librescrs.Prompter1 implementation for end-to-end tests:
/// answers ONE request instead of raising a dialog -- @c RequestSecret("pin")
/// with @c purpose "use", @c pin_kind "user" and a @c pin_id equal to
/// @c LIBRESCRS_TEST_PIN_ID -- from @c LIBRESCRS_TEST_PIN. Every other request
/// (another purpose, role or PIN identity, no expected identity configured,
/// any other kind, @c change_pin, @c ShowNotice) is answered "cancelled" and
/// logged without any secret. Those two are the only variables it reads.
///
/// Why a lock and not "any PIN request": the test PIN belongs to ONE PIN of
/// the card. Were the agent to route it to another -- a signing PIN still on
/// its issuance value, say -- one presentation could change the card for
/// good, and "one attempt" protects nothing against the first wrong one. The
/// operator records the expected identity (not a secret) after reading it from
/// the card, and this prompter hands the PIN to that identity only.
///
/// Built ONLY into the test tree (`prompter/tests/`), which carries no
/// `install()` rule for it -- the packaged prompter selection is file-only
/// config (`org.librescrs.Prompter1.service.in`'s `Exec=` line, always
/// `librescrs-pinentry-kde`), so this binary is reachable only by a test
/// harness or a lab operator that starts it explicitly on a bus, never by
/// production D-Bus activation.
///
/// Same binary-identity trust gate as the production prompter
/// (@ref CallerAuthorizer) -- a lab run authorises the real agent via the
/// @c LIBRELINUX_TESTING env-override escape hatch, so the trust boundary is
/// never silently bypassed just because this is a test tool.
///
/// Burn-through guard (mirrors the @c g_pinFailed test-guard pattern the HW
/// smoke suites use): the wire's `attempt` option on an expected request means
/// the previous answer was rejected by the card, and every later request is
/// refused for the rest of the process's life. The real agent never attaches
/// `attempt` to a PIN request -- the PIN is prompted fresh by every key
/// operation -- so in a real run this guard does not trip; the lock above and
/// the harness's own discipline are what protect a card's retry counter.
class EnvPrompterService final : public sdbus::AdaptorInterfaces<org::librescrs::Prompter1_adaptor>
{
public:
    EnvPrompterService(sdbus::IConnection& connection, sdbus::ObjectPath path);
    ~EnvPrompterService();

    EnvPrompterService(const EnvPrompterService&) = delete;
    EnvPrompterService& operator=(const EnvPrompterService&) = delete;
    EnvPrompterService(EnvPrompterService&&) = delete;
    EnvPrompterService& operator=(EnvPrompterService&&) = delete;

private:
    // The adaptor is asynchronous on the server side (the production prompter
    // needs to return while its window stands). This one raises no window, so
    // it builds its reply and sends it straight back.
    void RequestSecret(sdbus::Result<std::string, sdbus::UnixFd, std::string>&& result, std::string kind,
                       std::map<std::string, sdbus::Variant> options) override;

    std::tuple<std::string, sdbus::UnixFd, std::string>
    buildSecretReply(const std::string& kind, const std::map<std::string, sdbus::Variant>& options);

    // A change form is never the expected request: always "cancelled".
    void RequestSecrets(sdbus::Result<std::string, sdbus::UnixFd, sdbus::UnixFd, std::string>&& result,
                        std::string kind, std::map<std::string, sdbus::Variant> options) override;

    std::tuple<std::string, sdbus::UnixFd, sdbus::UnixFd, std::string>
    buildSecretsReply(const std::string& kind, const std::map<std::string, sdbus::Variant>& options);

    void Cancel(const std::string& promptId) override;

    // On the same contract as the production prompter, so an agent driving this
    // harness is not refused by the capability guard.
    // No window is ever raised here, so there is nothing to sweep.
    void Reset() override;

    // A notice is never the expected request: always "cancelled".
    void ShowNotice(sdbus::Result<std::string>&& result, std::string kind,
                    std::map<std::string, sdbus::Variant> options) override;

    uint32_t ProtocolVersion() override;

    // Resolves the in-flight caller's PID and checks it against the expected
    // agent binary (see CallerAuthorizer). Returns 0 (and logs, no secret
    // material) on any rejection.
    [[nodiscard]] pid_t authorizeCaller(const char* method);

    // Burn-through guard: true once a retry (the wire's `attempt` option > 0)
    // was observed on an expected request; every later request is refused for
    // the rest of the process's life. Inert in a real agent-driven run (see
    // the class doc).
    std::atomic<bool> m_pinFailed{false};
};

} // namespace LibreLinux::Prompter
