// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// PrompterClient::showNotice against a mock Prompter1 adaptor on a private
// session bus (dbus-run-session; see CMakeLists.txt). A notice asks for
// nothing and returns no secret: the call answers one status word. What is
// pinned here is what the notice says (its kind and the keys around it) and
// that no answer, however odd, is read as more than a status.

#include "PrompterClient.h"
#include "PrompterWire.h"
#include "org.librescrs.Prompter1_adaptor.h"

#include "SealedMemfdCreator.h"

#include <LibreSCRS/Agent/backend/PromptTypes.h>
#include <LibreSCRS/Agent/wire/ReaderInterface.h>

#include <sdbus-c++/AdaptorInterfaces.h>
#include <sdbus-c++/Error.h>
#include <sdbus-c++/IConnection.h>
#include <sdbus-c++/Types.h>
#include <gtest/gtest.h>

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

using namespace LibreSCRS::Agent;

namespace {

namespace wire = LibreLinux::PrompterWire;

constexpr const char* kMockServiceName = "org.librescrs.Prompter1.NoticeTest";
constexpr const char* kMockObjectPath = "/org/librescrs/Prompter1";

int makeSealedFd(std::string_view bytes)
{
    return LibreLinux::Common::makeSealedMemfd(
        "librescrs-test-secret",
        std::span<const std::uint8_t>{reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size()});
}

struct CapturedNotice
{
    std::string kind;
    std::map<std::string, sdbus::Variant> options;
    int calls = 0;
};

class NoticeMockPrompter final : public sdbus::AdaptorInterfaces<org::librescrs::Prompter1_adaptor>
{
public:
    NoticeMockPrompter(sdbus::IConnection& connection, sdbus::ObjectPath path)
        : AdaptorInterfaces(connection, std::move(path))
    {
        registerAdaptor();
    }
    ~NoticeMockPrompter()
    {
        unregisterAdaptor();
    }

    NoticeMockPrompter(const NoticeMockPrompter&) = delete;
    NoticeMockPrompter& operator=(const NoticeMockPrompter&) = delete;
    NoticeMockPrompter(NoticeMockPrompter&&) = delete;
    NoticeMockPrompter& operator=(NoticeMockPrompter&&) = delete;

    void answer(std::string status)
    {
        const std::lock_guard lock{m_mutex};
        m_status = std::move(status);
    }
    void reportProtocolVersion(std::uint32_t version)
    {
        const std::lock_guard lock{m_mutex};
        m_version = version;
    }
    CapturedNotice captured() const
    {
        const std::lock_guard lock{m_mutex};
        return m_captured;
    }

private:
    void ShowNotice(sdbus::Result<std::string>&& result, std::string kind,
                    std::map<std::string, sdbus::Variant> options) override
    {
        std::string status;
        {
            const std::lock_guard lock{m_mutex};
            m_captured.kind = std::move(kind);
            m_captured.options = std::move(options);
            ++m_captured.calls;
            status = m_status;
        }
        result.returnResults(status);
    }

    // Not scripted here: a notice is the only call this suite makes.
    void RequestSecret(sdbus::Result<std::string, sdbus::UnixFd, std::string>&& result, std::string,
                       std::map<std::string, sdbus::Variant>) override
    {
        result.returnResults(std::string{"error"}, sdbus::UnixFd{makeSealedFd(""), sdbus::adopt_fd}, std::string{});
    }
    void RequestSecrets(sdbus::Result<std::string, sdbus::UnixFd, sdbus::UnixFd, std::string>&& result, std::string,
                        std::map<std::string, sdbus::Variant>) override
    {
        result.returnResults(std::string{"error"}, sdbus::UnixFd{makeSealedFd(""), sdbus::adopt_fd},
                             sdbus::UnixFd{makeSealedFd(""), sdbus::adopt_fd}, std::string{});
    }
    void Reset() override {}
    void Cancel(const std::string&) override {}
    uint32_t ProtocolVersion() override
    {
        const std::lock_guard lock{m_mutex};
        return m_version;
    }

    mutable std::mutex m_mutex;
    std::string m_status{"ok"};
    std::uint32_t m_version{wire::kProtocolVersion};
    CapturedNotice m_captured;
};

class PrompterClientNoticeTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        m_serverConn = sdbus::createSessionBusConnection();
        ASSERT_NE(m_serverConn, nullptr) << "private session bus (run under dbus-run-session)";
        m_serverConn->requestName(sdbus::ServiceName{kMockServiceName});
        m_mock = std::make_unique<NoticeMockPrompter>(*m_serverConn, sdbus::ObjectPath{kMockObjectPath});
        m_serverConn->enterEventLoopAsync();
        m_client = std::make_unique<PrompterClient>(kMockServiceName, kMockObjectPath);
    }

    void TearDown() override
    {
        m_client.reset();
        m_mock.reset();
        m_serverConn->leaveEventLoop();
    }

    std::unique_ptr<sdbus::IConnection> m_serverConn;
    std::unique_ptr<NoticeMockPrompter> m_mock;
    std::unique_ptr<PrompterClient> m_client;
};

} // namespace

// The notice names what it tells (its kind word) and carries the card's own
// guidance, the PIN and key it concerns, and the window's chrome. It is no PIN
// dialog: nothing that bounds or titles an entry field rides it.
TEST_F(PrompterClientNoticeTest, SendsKindAndGuidance)
{
    PromptOptions opts;
    opts.requester = "TestRequester";
    opts.artifact = "doc.pdf";
    opts.promptId = "nonce:7";
    opts.deadlineMs = 60'000;
    opts.reader.model = "Reader 1";
    opts.reader.iface = ReaderInterface::Contact;
    opts.reader.full = "Reader 1 [CCID] 00 00";
    opts.cardLabel = "Holder Name";
    opts.pinKind = "sign";
    opts.pinId = "pin:02";
    opts.pinLabel = "Signature PIN";
    opts.keyLabel = "Signing key";
    opts.recovery = "issuerProcess";
    opts.guidanceKey = "librescrs.pin.blocked.issuer";
    opts.guidanceFallback = "Contact the card issuer.";
    // Set, yet not the notice's to carry.
    opts.title = "Unused title";
    opts.minLength = 4U;
    opts.retriesLeft = 1U;
    opts.purpose = LibreSCRS::PrompterWire::PromptPurpose::Use;

    EXPECT_EQ(m_client->showNotice(wire::NoticeKind::PinBlocked, opts), PromptStatus::Ok);

    const auto c = m_mock->captured();
    ASSERT_EQ(c.calls, 1);
    EXPECT_EQ(c.kind, "pin_blocked");
    const auto& o = c.options;
    const std::vector<std::pair<const char*, std::string>> strings{
        {"requester", "TestRequester"},
        {"artifact", "doc.pdf"},
        {"prompt_id", "nonce:7"},
        {"reader_model", "Reader 1"},
        {"reader_interface", "contact"},
        {"reader_full", "Reader 1 [CCID] 00 00"},
        {"card_label", "Holder Name"},
        {"pin_kind", "sign"},
        {"pin_id", "pin:02"},
        {"pin_label", "Signature PIN"},
        {"key_label", "Signing key"},
        {"recovery", "issuerProcess"},
        {"guidance_key", "librescrs.pin.blocked.issuer"},
        {"guidance_fallback", "Contact the card issuer."},
    };
    for (const auto& [key, value] : strings) {
        ASSERT_TRUE(o.contains(key)) << key;
        EXPECT_EQ(o.at(key).get<std::string>(), value) << key;
    }
    ASSERT_TRUE(o.contains("deadline_ms"));
    EXPECT_EQ(o.at("deadline_ms").get<std::uint32_t>(), 60'000U);
    for (const char* key : {"title", "description", "min_length", "max_length", "purpose", "retries_left",
                            "retries_max", "new_pin_optional", "key_activation"}) {
        EXPECT_FALSE(o.contains(key)) << key;
    }
}

// How a blocked PIN can be recovered belongs to the blocked-PIN notice alone.
TEST_F(PrompterClientNoticeTest, RecoveryRidesOnlyTheBlockedPinNotice)
{
    PromptOptions opts;
    opts.recovery = "none";
    opts.guidanceFallback = "Activate the key at the issuer.";

    for (const auto kind :
         {wire::NoticeKind::PinNeedsChange, wire::NoticeKind::PinTransport, wire::NoticeKind::KeyNotActive}) {
        EXPECT_EQ(m_client->showNotice(kind, opts), PromptStatus::Ok);
        const auto c = m_mock->captured();
        EXPECT_EQ(c.kind, wire::noticeKindToken(kind));
        EXPECT_FALSE(c.options.contains("recovery")) << c.kind;
        EXPECT_TRUE(c.options.contains("guidance_fallback")) << c.kind;
    }
}

// Every word a prompter may answer maps onto a status, and no word reads as
// more than that: the success words of the secret requests are errors here.
TEST_F(PrompterClientNoticeTest, EveryReplyStatusMapsWithoutASecret)
{
    const std::vector<std::pair<std::string, PromptStatus>> table{
        {"ok", PromptStatus::Ok},
        {"cancelled", PromptStatus::Cancelled},
        {"timeout", PromptStatus::Timeout},
        {"error", PromptStatus::Error},
        {"unauthorized", PromptStatus::Error},
        {"ok_mrz", PromptStatus::Error},
        {"ok_no_new", PromptStatus::Error},
        {"something-a-future-helper-invents", PromptStatus::Error},
    };
    for (const auto& [word, expected] : table) {
        m_mock->answer(word);
        EXPECT_EQ(m_client->showNotice(wire::NoticeKind::KeyNotActive, PromptOptions{}), expected) << word;
    }
}

// No helper on the bus: the notice is an error, and nothing else is tried in
// its place.
TEST(PrompterClientNoticeReachability, MissingHelperIsAnErrorNotAPrompt)
{
    PrompterClient client("org.librescrs.Prompter1.NoticeTest.Nobody", kMockObjectPath);

    EXPECT_EQ(client.showNotice(wire::NoticeKind::PinBlocked, PromptOptions{}), PromptStatus::Error);
}

// A helper too old to show a notice is refused before any call, as for every
// other window.
TEST_F(PrompterClientNoticeTest, AnOutOfDateHelperIsShownNoNotice)
{
    m_mock->reportProtocolVersion(wire::kProtocolVersion - 1);

    EXPECT_EQ(m_client->showNotice(wire::NoticeKind::PinTransport, PromptOptions{}), PromptStatus::HelperTooOld);
    EXPECT_EQ(m_mock->captured().calls, 0);
}
