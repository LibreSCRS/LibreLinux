// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// End-to-end exercise of the headless environment-driven test prompter
// (EnvPrompterService) over a REAL private session bus: the same
// caller-identity trust gate as the production prompter (CallerAuthorizer,
// authorised here via the LIBRELINUX_TESTING env-override escape hatch, same
// convention as PrompterAuthIntegrationTest), the lock that answers ONLY the
// expected request -- a PIN to use, of role "user", whose pin_id is
// LIBRESCRS_TEST_PIN_ID -- and cancels every other, and the burn-through
// guard tripped by the wire's `attempt` retry-context option.
//
// Every secret and identifier here is made up; none is a real card's.
//
// No Qt/dialog involved (this prompter never shows UI), so unlike
// PrompterAuthIntegrationTest this needs no QApplication/event-loop dance —
// every call is synchronous and returns immediately. Runs under
// dbus-run-session (private bus); no display server needed at all.

#include "EnvPrompterService.h"

#include "org.librescrs.Prompter1_proxy.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <sdbus-c++/IConnection.h>
#include <sdbus-c++/IProxy.h>
#include <sdbus-c++/Types.h>

#include <gtest/gtest.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <map>
#include <memory>
#include <string>
#include <tuple>
#include <vector>

namespace {

constexpr const char* kServiceName = "org.librescrs.Prompter1.EnvTest";
constexpr const char* kObjectPath = "/org/librescrs/Prompter1";
constexpr const char* kPeerEnv = "LIBRESCRS_PROMPTER_EXPECTED_PEER";

// Canonical path of the running test executable -- the value the in-process
// caller's /proc/<pid>/exe resolves to (same technique as
// PrompterAuthIntegrationTest's selfExe()).
std::filesystem::path selfExe()
{
    std::error_code ec;
    auto p = std::filesystem::read_symlink("/proc/self/exe", ec);
    EXPECT_FALSE(ec) << "read /proc/self/exe failed: " << ec.message();
    return std::filesystem::weakly_canonical(p, ec);
}

// On-the-fly proxy over the generated Prompter1_proxy.
class Prompter1Client final : public sdbus::ProxyInterfaces<org::librescrs::Prompter1_proxy>
{
public:
    Prompter1Client(sdbus::IConnection& connection, std::string service, std::string path)
        : ProxyInterfaces(connection, sdbus::ServiceName{std::move(service)}, sdbus::ObjectPath{std::move(path)})
    {
        registerProxy();
    }
    ~Prompter1Client()
    {
        unregisterProxy();
    }
    Prompter1Client(const Prompter1Client&) = delete;
    Prompter1Client& operator=(const Prompter1Client&) = delete;
};

// Read the full contents of a (sealed, immutable) fd from the start.
std::string readAll(int fd)
{
    struct ::stat st{};
    if (fd < 0 || ::fstat(fd, &st) != 0) {
        return {};
    }
    std::string out(static_cast<std::size_t>(st.st_size), '\0');
    if (!out.empty()) {
        ::lseek(fd, 0, SEEK_SET);
        ssize_t got = ::read(fd, out.data(), out.size());
        if (got < 0 || static_cast<std::size_t>(got) != out.size()) {
            return {};
        }
    }
    return out;
}

// Made-up values: never a real card's PIN or PIN identity.
constexpr const char* kFakePin = "13579";
constexpr const char* kFakePinId = "test-pin-01@3f00";

// The one request the lock answers: a PIN to use, the user's, of the
// expected identity.
std::map<std::string, sdbus::Variant> expectedRequest()
{
    return {{"purpose", sdbus::Variant{std::string{"use"}}},
            {"pin_kind", sdbus::Variant{std::string{"user"}}},
            {"pin_id", sdbus::Variant{std::string{kFakePinId}}},
            {"key_label", sdbus::Variant{std::string{"Test Auth Key"}}}};
}

std::map<std::string, sdbus::Variant> with(std::map<std::string, sdbus::Variant> opts, const std::string& key,
                                           sdbus::Variant value)
{
    opts.insert_or_assign(key, std::move(value));
    return opts;
}

std::map<std::string, sdbus::Variant> attemptOptions(std::uint32_t attempt)
{
    return with(expectedRequest(), "attempt", sdbus::Variant{attempt});
}

// Everything this process writes to stderr while @p fn runs.
template <class Fn>
std::string stderrDuring(Fn&& fn)
{
    std::fflush(stderr);
    char path[] = "/tmp/env-prompter-log-XXXXXX";
    const int capture = ::mkstemp(path);
    EXPECT_GE(capture, 0);
    ::unlink(path);
    const int saved = ::dup(STDERR_FILENO);
    ::dup2(capture, STDERR_FILENO);
    fn();
    std::fflush(stderr);
    ::dup2(saved, STDERR_FILENO);
    ::close(saved);
    std::string out = readAll(capture);
    ::close(capture);
    return out;
}

class EnvPrompterServiceTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        ::setenv(kPeerEnv, selfExe().string().c_str(), 1);

        m_serverConn = sdbus::createSessionBusConnection();
        ASSERT_NE(m_serverConn, nullptr) << "private session bus (run under dbus-run-session)";
        m_serverConn->requestName(sdbus::ServiceName{kServiceName});
        m_service =
            std::make_unique<LibreLinux::Prompter::EnvPrompterService>(*m_serverConn, sdbus::ObjectPath{kObjectPath});
        m_serverConn->enterEventLoopAsync();

        m_clientConn = sdbus::createSessionBusConnection();
        m_clientConn->enterEventLoopAsync();
        m_client = std::make_unique<Prompter1Client>(*m_clientConn, kServiceName, kObjectPath);
    }

    void TearDown() override
    {
        m_client.reset();
        m_clientConn->leaveEventLoop();
        m_service.reset();
        m_serverConn->leaveEventLoop();
        ::unsetenv(kPeerEnv);
        ::unsetenv("LIBRESCRS_TEST_PIN");
        ::unsetenv("LIBRESCRS_TEST_PIN_ID");
    }

    std::unique_ptr<sdbus::IConnection> m_serverConn;
    std::unique_ptr<sdbus::IConnection> m_clientConn;
    std::unique_ptr<LibreLinux::Prompter::EnvPrompterService> m_service;
    std::unique_ptr<Prompter1Client> m_client;
};

} // namespace

// --- The lock: only the expected request is answered ----------------------

TEST_F(EnvPrompterServiceTest, AnswersOnlyTheExpectedUsePromptForTheUserPin)
{
    ::setenv("LIBRESCRS_TEST_PIN", kFakePin, 1);
    ::setenv("LIBRESCRS_TEST_PIN_ID", kFakePinId, 1);
    auto result = m_client->RequestSecret("pin", expectedRequest());
    EXPECT_EQ(std::get<0>(result), "ok");
    EXPECT_EQ(readAll(std::get<1>(result).get()), kFakePin);
    EXPECT_TRUE(std::get<2>(result).empty());
}

TEST_F(EnvPrompterServiceTest, WithoutAnExpectedPinIdEveryPinRequestIsCancelled)
{
    ::setenv("LIBRESCRS_TEST_PIN", kFakePin, 1);
    // LIBRESCRS_TEST_PIN_ID unset: no request can be the expected one.
    auto result = m_client->RequestSecret("pin", expectedRequest());
    EXPECT_EQ(std::get<0>(result), "cancelled");
    EXPECT_EQ(readAll(std::get<1>(result).get()), "");

    ::setenv("LIBRESCRS_TEST_PIN_ID", "", 1); // set but empty is no identity either
    auto empty = m_client->RequestSecret("pin", with(expectedRequest(), "pin_id", sdbus::Variant{std::string{}}));
    EXPECT_EQ(std::get<0>(empty), "cancelled");
    EXPECT_EQ(readAll(std::get<1>(empty).get()), "");
}

TEST_F(EnvPrompterServiceTest, AnotherPinIdIsCancelled)
{
    ::setenv("LIBRESCRS_TEST_PIN", kFakePin, 1);
    ::setenv("LIBRESCRS_TEST_PIN_ID", kFakePinId, 1);
    auto other = m_client->RequestSecret(
        "pin", with(expectedRequest(), "pin_id", sdbus::Variant{std::string{"test-pin-02@3f00"}}));
    EXPECT_EQ(std::get<0>(other), "cancelled");
    EXPECT_EQ(readAll(std::get<1>(other).get()), "");

    auto opts = expectedRequest();
    opts.erase("pin_id");
    auto absent = m_client->RequestSecret("pin", opts);
    EXPECT_EQ(std::get<0>(absent), "cancelled") << "a request that does not say whose PIN is not the expected one";
}

TEST_F(EnvPrompterServiceTest, AnotherPinKindIsCancelled)
{
    ::setenv("LIBRESCRS_TEST_PIN", kFakePin, 1);
    ::setenv("LIBRESCRS_TEST_PIN_ID", kFakePinId, 1);
    for (const char* kind : {"sign", "puk", "can", "unknown"}) {
        auto result = m_client->RequestSecret("pin", with(expectedRequest(), "pin_kind", sdbus::Variant{kind}));
        EXPECT_EQ(std::get<0>(result), "cancelled") << kind;
        EXPECT_EQ(readAll(std::get<1>(result).get()), "") << kind;
    }
    auto opts = expectedRequest();
    opts.erase("pin_kind");
    EXPECT_EQ(std::get<0>(m_client->RequestSecret("pin", opts)), "cancelled");
}

TEST_F(EnvPrompterServiceTest, AnotherPurposeIsCancelled)
{
    ::setenv("LIBRESCRS_TEST_PIN", kFakePin, 1);
    ::setenv("LIBRESCRS_TEST_PIN_ID", kFakePinId, 1);
    for (const char* purpose : {"activate_key", "unblock", "change", "activate_pin", "bogus"}) {
        auto result = m_client->RequestSecret("pin", with(expectedRequest(), "purpose", sdbus::Variant{purpose}));
        EXPECT_EQ(std::get<0>(result), "cancelled") << purpose;
        EXPECT_EQ(readAll(std::get<1>(result).get()), "") << purpose;
    }
    auto opts = expectedRequest();
    opts.erase("purpose");
    EXPECT_EQ(std::get<0>(m_client->RequestSecret("pin", opts)), "cancelled");
}

TEST_F(EnvPrompterServiceTest, OtherSecretKindsAreCancelled)
{
    ::setenv("LIBRESCRS_TEST_PIN", kFakePin, 1);
    ::setenv("LIBRESCRS_TEST_PIN_ID", kFakePinId, 1);
    for (const char* kind : {"can", "mrz", "bogus"}) {
        auto result = m_client->RequestSecret(kind, expectedRequest());
        EXPECT_EQ(std::get<0>(result), "cancelled") << kind;
        EXPECT_EQ(readAll(std::get<1>(result).get()), "") << kind;
    }
}

TEST_F(EnvPrompterServiceTest, ChangePinRequestIsCancelled)
{
    ::setenv("LIBRESCRS_TEST_PIN", kFakePin, 1);
    ::setenv("LIBRESCRS_TEST_PIN_ID", kFakePinId, 1);
    auto result = m_client->RequestSecrets("change_pin", with(expectedRequest(), "purpose", sdbus::Variant{"change"}));
    EXPECT_EQ(std::get<0>(result), "cancelled");
    EXPECT_EQ(readAll(std::get<1>(result).get()), "");
    EXPECT_EQ(readAll(std::get<2>(result).get()), "");
}

TEST_F(EnvPrompterServiceTest, NoticeIsCancelled)
{
    ::setenv("LIBRESCRS_TEST_PIN_ID", kFakePinId, 1);
    EXPECT_EQ(m_client->ShowNotice("pin_blocked", expectedRequest()), "cancelled");
    EXPECT_EQ(m_client->ShowNotice("no_such_notice", {}), "cancelled");
}

TEST_F(EnvPrompterServiceTest, RefusalIsLoggedWithoutTheSecret)
{
    ::setenv("LIBRESCRS_TEST_PIN", kFakePin, 1);
    ::setenv("LIBRESCRS_TEST_PIN_ID", kFakePinId, 1);
    const std::string log = stderrDuring([this] {
        auto result = m_client->RequestSecret("pin", with(expectedRequest(), "pin_kind", sdbus::Variant{"sign"}));
        EXPECT_EQ(std::get<0>(result), "cancelled");
        auto change = m_client->RequestSecrets("change_pin", expectedRequest());
        EXPECT_EQ(std::get<0>(change), "cancelled");
        EXPECT_EQ(m_client->ShowNotice("key_not_active", {}), "cancelled");
    });
    EXPECT_NE(log.find("refused"), std::string::npos) << log;
    EXPECT_NE(log.find("pin_kind=sign"), std::string::npos) << "the log says what was refused: " << log;
    EXPECT_NE(log.find("change_pin"), std::string::npos) << log;
    EXPECT_NE(log.find("key_not_active"), std::string::npos) << log;
    EXPECT_EQ(log.find(kFakePin), std::string::npos) << "the secret never reaches the log";
}

TEST_F(EnvPrompterServiceTest, MissingTestPinReturnsErrorNotASecret)
{
    ::setenv("LIBRESCRS_TEST_PIN_ID", kFakePinId, 1);
    // LIBRESCRS_TEST_PIN deliberately unset.
    auto result = m_client->RequestSecret("pin", expectedRequest());
    EXPECT_EQ(std::get<0>(result), "error");
    EXPECT_EQ(readAll(std::get<1>(result).get()), "");
}

// --- Burn-through guard: a retry-context request refuses, and TRIPS the
// guard so every LATER request also refuses -- mirroring g_pinFailed's "never
// present the secret again" discipline. The real agent never attaches
// `attempt` to a PIN request (see EnvPrompterService.h): `attempt` here is
// hand-injected to exercise the mechanism. Real PIN burn-through protection
// is the lock above plus the harness's own discipline, not this guard. ---

TEST_F(EnvPrompterServiceTest, RetryContextRequestIsRefusedAndTripsTheGuard)
{
    ::setenv("LIBRESCRS_TEST_PIN", kFakePin, 1);
    ::setenv("LIBRESCRS_TEST_PIN_ID", kFakePinId, 1);

    // A re-prompt (attempt > 0): the previous answer was rejected by the card.
    // The service must refuse rather than hand it out again.
    auto retry = m_client->RequestSecret("pin", attemptOptions(2));
    EXPECT_EQ(std::get<0>(retry), "error");
    EXPECT_EQ(readAll(std::get<1>(retry).get()), "");

    // A LATER request, even the expected first-ever ask, must still be
    // refused: the guard is per-process, not per-request.
    auto again = m_client->RequestSecret("pin", expectedRequest());
    EXPECT_EQ(std::get<0>(again), "error") << "the burn-through guard must persist past the tripping request";
    EXPECT_EQ(readAll(std::get<1>(again).get()), "");
}

// --- Cancel: nothing to dismiss, must never throw ---------------------------

TEST_F(EnvPrompterServiceTest, CancelIsANoOpAndNeverThrows)
{
    EXPECT_NO_THROW(m_client->Cancel("nonce:1"));
}

// --- Same trust boundary as the production prompter -------------------------

TEST_F(EnvPrompterServiceTest, UnauthorizedCallerGetsUnauthorizedStatus)
{
    ::setenv(kPeerEnv, "/usr/bin/true", 1); // re-point: our own exe no longer matches
    ::setenv("LIBRESCRS_TEST_PIN", kFakePin, 1);
    ::setenv("LIBRESCRS_TEST_PIN_ID", kFakePinId, 1);

    auto result = m_client->RequestSecret("pin", expectedRequest());
    EXPECT_EQ(std::get<0>(result), "unauthorized");
    EXPECT_EQ(readAll(std::get<1>(result).get()), "") << "an unauthorized caller must never receive the env secret";
}

TEST_F(EnvPrompterServiceTest, ShowNoticeIsGatedOnTheCallerLikeEveryOtherMethod)
{
    ::setenv(kPeerEnv, "/usr/bin/true", 1); // re-point: our own exe no longer matches
    EXPECT_EQ(m_client->ShowNotice("pin_blocked", {}), "unauthorized");
}
