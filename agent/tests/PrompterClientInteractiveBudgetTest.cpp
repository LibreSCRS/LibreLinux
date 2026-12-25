// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Interactive prompts are answered at HUMAN speed. The regression under test:
// PrompterClient's RequestSecret ran on the D-Bus DEFAULT method timeout
// (~25 s), so any entry slower than that — reading the MRZ off a lifted
// passport, calendar date entry, careful PIN typing — aborted the call while
// the user was still typing: the agent logged "Connection timed out", the
// dialog stayed up, and the eventual submit had no consumer. Observed on real
// hardware with the MRZ form; latent for every interactive kind.
//
// The mock prompter here answers only after a delay LONGER than the D-Bus
// default timeout. The client must still receive the reply: interactive
// requests carry an explicit generous budget, and prompt teardown is
// event-driven (CancelCurrent), never wall-clock-driven. Deliberately a slow
// test (~half a minute) — it is the only honest end-to-end proof.

#include "PrompterClient.h"
#include "PrompterWire.h"

#include <LibreSCRS/Agent/operations/PromptPolicy.h>
#include "org.librescrs.Prompter1_adaptor.h"

#include "SealedMemfdCreator.h"

#include <sdbus-c++/AdaptorInterfaces.h>
#include <sdbus-c++/IConnection.h>
#include <sdbus-c++/Types.h>
#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>

using namespace LibreSCRS::Agent;

// m-5: every prompt deadline must stay strictly BELOW the transport's own call
// budget. If one ever exceeded it, the D-Bus call would time out FIRST and
// leave the window standing with no consumer -- reproducing exactly the defect
// the deadline exists to remove. Pinned here, beside the budget it constrains,
// rather than left to whoever next edits a number.
static_assert(LibreSCRS::Agent::Operations::kLongestDeadline <
                  std::chrono::duration_cast<std::chrono::milliseconds>(
                      LibreSCRS::Agent::PrompterClient::kDefaultInteractiveBudget),
              "every prompt deadline must stay strictly below the interactive call budget");

// The longest chain of dialogs one request may run is the agent library's
// number, and every transport that carries a request through its prompting
// sizes itself from it. One call here carries one dialog of that chain, so the
// call budget covers the whole chain with room to spare.
static_assert(LibreSCRS::Agent::Operations::kMaxSequentialPromptBudget <
                  std::chrono::duration_cast<std::chrono::milliseconds>(
                      LibreSCRS::Agent::PrompterClient::kDefaultInteractiveBudget),
              "the interactive call budget must cover the longest prompt chain");

namespace {

constexpr const char* kMockServiceName = "org.librescrs.Prompter1.BudgetTest";
constexpr const char* kMockObjectPath = "/org/librescrs/Prompter1";

// Longer than the sd-bus default method timeout (25 s) by a safe margin, so
// the pre-fix client deterministically times out and the post-fix client
// deterministically survives.
constexpr std::chrono::seconds kReplyDelay{27};

constexpr std::string_view kSecretBytes = "L898902C36\n7408122\n1204159";

int makeSealedFd(std::string_view bytes)
{
    return LibreLinux::Common::makeSealedMemfd(
        "librescrs-test-secret",
        std::span<const std::uint8_t>{reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size()});
}

// Prompter that behaves like a real human-paced dialog: the reply arrives
// only after a configurable delay.
class SlowMockPrompter final : public sdbus::AdaptorInterfaces<org::librescrs::Prompter1_adaptor>
{
public:
    SlowMockPrompter(sdbus::IConnection& connection, sdbus::ObjectPath path,
                     std::chrono::seconds replyDelay = kReplyDelay)
        : AdaptorInterfaces(connection, std::move(path)), m_replyDelay(replyDelay)
    {
        registerAdaptor();
    }
    ~SlowMockPrompter()
    {
        unregisterAdaptor();
    }

    SlowMockPrompter(const SlowMockPrompter&) = delete;
    SlowMockPrompter& operator=(const SlowMockPrompter&) = delete;
    SlowMockPrompter(SlowMockPrompter&&) = delete;
    SlowMockPrompter& operator=(SlowMockPrompter&&) = delete;

    // Number of CancelCurrent calls the mock has served (dispatched once the
    // sleeping handler yields the event loop).
    int cancelCount() const
    {
        return m_cancelCount.load();
    }

private:
    void RequestSecret(sdbus::Result<std::string, sdbus::UnixFd, std::string>&& result, std::string kind,
                       std::map<std::string, sdbus::Variant> options) override
    {
        // No window is raised here, so the reply is built and sent at once;
        // the adaptor is asynchronous for the production prompter's sake.
        auto reply = buildSecretReply(kind, options);
        result.returnResults(std::get<0>(reply), std::get<1>(reply), std::get<2>(reply));
    }

    std::tuple<std::string, sdbus::UnixFd, std::string>
    buildSecretReply(const std::string& /*kind*/, const std::map<std::string, sdbus::Variant>& /*options*/)
    {
        // Blocking the adaptor's event-loop thread is exactly the shape of a
        // modal dialog waiting on the user.
        std::this_thread::sleep_for(m_replyDelay);
        return std::make_tuple(std::string{"ok"}, sdbus::UnixFd{makeSealedFd(kSecretBytes), sdbus::adopt_fd},
                               std::string{});
    }

    void RequestSecrets(sdbus::Result<std::string, sdbus::UnixFd, sdbus::UnixFd, std::string>&& result,
                        std::string kind, std::map<std::string, sdbus::Variant> options) override
    {
        auto reply = buildSecretsReply(kind, options);
        result.returnResults(std::get<0>(reply), std::get<1>(reply), std::get<2>(reply), std::get<3>(reply));
    }

    std::tuple<std::string, sdbus::UnixFd, sdbus::UnixFd, std::string>
    buildSecretsReply(const std::string& /*kind*/, const std::map<std::string, sdbus::Variant>& /*options*/)
    {
        return std::make_tuple(std::string{"error"}, sdbus::UnixFd{makeSealedFd(""), sdbus::adopt_fd},
                               sdbus::UnixFd{makeSealedFd(""), sdbus::adopt_fd},
                               std::string{"RequestSecrets not scripted in this mock"});
    }

    // This double shows no notice: "error", as a prompter that cannot.
    void ShowNotice(sdbus::Result<std::string>&& result, std::string, std::map<std::string, sdbus::Variant>) override
    {
        result.returnResults(std::string{
            LibreLinux::PrompterWire::replyStatusToken(LibreLinux::PrompterWire::PromptReplyStatus::Error)});
    }
    // No window is raised here, so the startup sweep has nothing to do.
    void Reset() override {}

    // On the same contract as the production prompter, so an agent driving this
    // mock is not refused by the capability guard.
    uint32_t ProtocolVersion() override
    {
        return LibreLinux::PrompterWire::kProtocolVersion;
    }

    void Cancel(const std::string& promptId) override
    {
        (void)promptId;
        m_cancelCount.fetch_add(1);
    }

    std::chrono::seconds m_replyDelay;
    std::atomic<int> m_cancelCount{0};
};

} // namespace

TEST(PrompterClientInteractiveBudget, SurvivesHumanPacedReplyBeyondDbusDefaultTimeout)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr) << "private session bus (run under dbus-run-session)";
    serverConn->requestName(sdbus::ServiceName{kMockServiceName});
    SlowMockPrompter mock{*serverConn, sdbus::ObjectPath{kMockObjectPath}};
    serverConn->enterEventLoopAsync();

    std::shared_ptr<sdbus::IConnection> clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    PrompterClient client{kMockServiceName, kMockObjectPath};

    const auto result = client.requestMrz({});

    EXPECT_EQ(result.status, PromptStatus::Ok)
        << "a reply slower than the D-Bus default method timeout must still be received: " << result.userMessage;
    ASSERT_TRUE(result.secret.has_value());
    EXPECT_EQ(result.secret->view(), kSecretBytes);

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

// When the budget DOES expire, the user must not be left typing into a prompt
// with no consumer: the client dismisses the orphaned dialog via
// CancelCurrent. (The prompter cannot observe a caller-side timeout itself —
// dismissal must come from the abandoning caller.)
TEST(PrompterClientInteractiveBudget, BudgetExpiryDismissesTheOrphanedPrompt)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr) << "private session bus (run under dbus-run-session)";
    serverConn->requestName(sdbus::ServiceName{kMockServiceName});
    // Reply after 5 s against a 2 s budget: the call must time out first.
    SlowMockPrompter mock{*serverConn, sdbus::ObjectPath{kMockObjectPath}, std::chrono::seconds{5}};
    serverConn->enterEventLoopAsync();

    std::shared_ptr<sdbus::IConnection> clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    PrompterClient client{kMockServiceName, kMockObjectPath, std::chrono::seconds{2}};

    const auto result = client.requestMrz({});
    EXPECT_EQ(result.status, PromptStatus::Error) << "a 2 s budget must expire against a 5 s reply";

    // The mock serves the queued CancelCurrent once its sleeping handler
    // yields the loop; poll briefly for it.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{15};
    while (mock.cancelCount() == 0 && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
    EXPECT_GE(mock.cancelCount(), 1) << "the abandoning caller must dismiss the orphaned prompt";

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

// The chain budget this host is built against: MRZ, an unblock (code and new
// PIN), a change of a transport PIN, then the PIN of the signature: the longest
// chain the agent can run. Pinned beside the call budget it bounds, so a change
// of the agent library's number is a reviewed change here too.
TEST(PrompterClientInteractiveBudget, TheChainBudgetFollowsTheAgentLibrary)
{
    using LibreSCRS::Agent::Operations::deadlineFor;
    using LibreSCRS::Agent::Operations::kMaxSequentialPromptBudget;
    using LibreSCRS::Agent::Operations::PromptKind;
    EXPECT_EQ(kMaxSequentialPromptBudget, std::chrono::milliseconds{720'000});
    EXPECT_EQ(kMaxSequentialPromptBudget,
              deadlineFor(PromptKind::Mrz) + 2 * deadlineFor(PromptKind::ChangePin) + deadlineFor(PromptKind::Pin));
    EXPECT_LT(kMaxSequentialPromptBudget, PrompterClient::kDefaultInteractiveBudget);
}
