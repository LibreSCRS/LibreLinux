// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// End-to-end: agent (CardObject hosting Card1 + Credentials1) over the key card
// (KeyCardPlugin, answered from memory), a scriptable CredentialManager seam and
// FakePrompterService on a private session bus (dbus-run-session). Covers:
//   * introspection exposes Credentials1 on the card path;
//   * entry gating: unknown verb / stray options key / bad pinId / missing
//     PinManagement capability / activateKey that is not a 32-byte key
//     identity -> the exact typed D-Bus error, NO op;
//   * the complementary rule: a card WITH the capability whose seam answers
//     Unsupported yields a well-formed Unsupported *Result* (op IS created);
//   * ListCredentials empty -> Ok empty list, and populated -> records with the
//     exact snake_case keys + camelCase value tokens, protects, unblocked_by,
//     and nothing about key activation;
//   * the ManagePin change happy path -> Credentials1.Result outcome=ok with the
//     pinned payload keys and the PIN's state after, before Operation1.Finished(Ok);
//   * ActivateSigningKey and ManagePin's activateKey name the key by identity;
//   * the mutation ops route through the Authorizer + RateLimiter (over-cap ->
//     RateLimited BEFORE any prompt);
//   * card removal drops the snapshot (the AgentService removal-lambda contract).

#include "AgentErrorNames.h"
#include "AgentInterfaceNames.h"
#include "AllowAllAuthorizer.h" // test support: grants every action
#include <LibreSCRS/Agent/OperationPhase.h>
#include <LibreSCRS/Agent/backend/Authorizer.h>
#include <LibreSCRS/Agent/cache/CardRemovalCaches.h> // invalidateCardRemovalCaches (the production removal-invalidation code)
#include "dbus/CardObject.h"
#include <LibreSCRS/Agent/cache/CardReadCache.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/cache/CredentialSnapshotCache.h>
#include "PrompterClient.h"
#include "PrompterWire.h"
#include "KeyCardPlugin.h"
#include "TestAgentCore.h"
#include <LibreSCRS/Agent/operations/LmSeams.h> // LmCredentialManager
#include <LibreSCRS/Agent/operations/OperationLauncher.h>
#include <LibreSCRS/Agent/operations/OperationManager.h>
#include <LibreSCRS/Agent/operations/RateLimiter.h>
#include <LibreSCRS/Agent/operations/Seams.h> // CredentialManager
#include <LibreSCRS/Agent/value/CredentialRecord.h>
#include "org.librescrs.Prompter1_adaptor.h"

#include "SealedMemfdCreator.h"

#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <LibreSCRS/Secure/String.h>

#include <sdbus-c++/sdbus-c++.h>

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <condition_variable>
#include <expected>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;
using namespace std::chrono_literals;
using LibreSCRS::Agent::Testing::KeyCardPlugin;

namespace {

constexpr const char* kPrompterObject = "/org/librescrs/Prompter1";
constexpr const char* kReaderPath = "/org/librescrs/Agent/reader/0";
constexpr const char* kCardPath = "/org/librescrs/Agent/card/2";
constexpr std::uint32_t kPinMgmtBit = static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::PinManagement);

using ResultDict = std::map<std::string, sdbus::Variant>;
using RecordsWire = std::vector<std::map<std::string, sdbus::Variant>>;

int makeSealedMemfd(std::string_view bytes)
{
    return LibreLinux::Common::makeSealedMemfd(
        "librescrs-cred-e2e",
        std::span<const std::uint8_t>{reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size()});
}

// Hosts org.librescrs.Prompter1: RequestSecrets (change_pin) returns current
// "111111" + new "222222" as sealed memfds, so the change flow gets deterministic
// secrets. RequestSecret answers "111111" at once, or -- with holdPinWindow() --
// stands like an open window until a Cancel names it.
class FakePrompterService final : public sdbus::AdaptorInterfaces<org::librescrs::Prompter1_adaptor>
{
public:
    using SecretResult = sdbus::Result<std::string, sdbus::UnixFd, std::string>;

    FakePrompterService(sdbus::IConnection& connection, sdbus::ObjectPath path)
        : AdaptorInterfaces(connection, std::move(path))
    {
        registerAdaptor();
    }
    ~FakePrompterService()
    {
        unregisterAdaptor();
    }
    FakePrompterService(const FakePrompterService&) = delete;
    FakePrompterService& operator=(const FakePrompterService&) = delete;
    FakePrompterService(FakePrompterService&&) = delete;
    FakePrompterService& operator=(FakePrompterService&&) = delete;

    // The next RequestSecret is left unanswered, as a window the user has not
    // dealt with yet.
    void holdPinWindow()
    {
        const std::lock_guard lock{m_mutex};
        m_holdNext = true;
    }
    // The prompt id of the window being held, once one is.
    std::optional<std::string> waitForHeldWindow(std::chrono::milliseconds timeout)
    {
        std::unique_lock lock{m_mutex};
        if (!m_cv.wait_for(lock, timeout, [this] { return m_held.has_value(); })) {
            return std::nullopt;
        }
        return m_heldId;
    }
    std::vector<std::string> cancelledIds()
    {
        const std::lock_guard lock{m_mutex};
        return m_cancelledIds;
    }
    // Answers a window still held as dismissed, so no request outlives the test.
    void dismissHeldWindow()
    {
        std::optional<SecretResult> held;
        {
            const std::lock_guard lock{m_mutex};
            held = std::exchange(m_held, std::nullopt);
        }
        if (held) {
            answerDismissed(std::move(*held));
        }
    }

private:
    static void answerDismissed(SecretResult&& result)
    {
        result.returnResults(std::string{LibreLinux::PrompterWire::replyStatusToken(
                                 LibreLinux::PrompterWire::PromptReplyStatus::Cancelled)},
                             sdbus::UnixFd{makeSealedMemfd(""), sdbus::adopt_fd}, std::string{});
    }

    // Asynchronous on the server side (the production prompter returns while
    // its window stands); unless told to hold, this fake raises none, so it
    // answers at once.
    void RequestSecret(SecretResult&& result, std::string, std::map<std::string, sdbus::Variant> options) override
    {
        {
            const std::lock_guard lock{m_mutex};
            if (m_holdNext) {
                m_holdNext = false;
                const auto id = options.find(LibreLinux::PrompterWire::kOptPromptId);
                m_heldId = id != options.end() ? id->second.get<std::string>() : std::string{};
                m_held.emplace(std::move(result));
                m_cv.notify_all();
                return;
            }
        }
        result.returnResults(std::string{"ok"}, sdbus::UnixFd{makeSealedMemfd("111111"), sdbus::adopt_fd},
                             std::string{});
    }
    void RequestSecrets(sdbus::Result<std::string, sdbus::UnixFd, sdbus::UnixFd, std::string>&& result, std::string,
                        std::map<std::string, sdbus::Variant>) override
    {
        result.returnResults(std::string{"ok"}, sdbus::UnixFd{makeSealedMemfd("111111"), sdbus::adopt_fd},
                             sdbus::UnixFd{makeSealedMemfd("222222"), sdbus::adopt_fd}, std::string{});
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

    // Closes the held window when the dismissal names it, the way the
    // production prompter answers a request whose window it took down.
    void Cancel(const std::string& promptId) override
    {
        std::optional<SecretResult> held;
        {
            const std::lock_guard lock{m_mutex};
            m_cancelledIds.push_back(promptId);
            if (m_held && promptId == m_heldId) {
                held = std::exchange(m_held, std::nullopt);
            }
        }
        if (held) {
            answerDismissed(std::move(*held));
        }
    }

    std::mutex m_mutex;
    std::condition_variable m_cv;
    bool m_holdNext = false;
    std::optional<SecretResult> m_held;
    std::string m_heldId;
    std::vector<std::string> m_cancelledIds;
};

// Scriptable CredentialManager seam (test double). It lists what the card view
// lists -- the production listing over the key card -- unless a test puts its
// own entries in place; every step is counted and answered as scripted, and a
// change the script answers Ok is also taken on the key card, so the state the
// agent reads afterwards is the card's. An optional delay lets the client
// subscribe to the Result signal before it fires.
class FakeCredentialManager final : public CredentialManager
{
public:
    std::optional<std::vector<LibreSCRS::Plugin::PinStatusEntry>> listOverride;
    LibreSCRS::Plugin::PINResult changePinResult;
    LibreSCRS::Plugin::PINResult transportResult;
    LibreSCRS::Plugin::PINResult activateSigningKeyResult;
    std::chrono::milliseconds seamDelay{0};
    std::atomic<int> changeCalls{0};
    std::atomic<int> transportCalls{0};
    std::atomic<int> activateCalls{0};

    // The two change secrets AS THEY ARRIVED at the seam, captured under the mutex
    // by changePIN and read after the op completes. Lets the happy-path test pin
    // the end-to-end current->oldPin / new->newPin mapping across the real bus.
    std::mutex captureMutex;
    std::string capturedOldPinValue;
    std::string capturedNewPinValue;
    std::optional<LibreSCRS::Plugin::KeyId> capturedKeyValue;
    [[nodiscard]] std::string capturedOldPin()
    {
        const std::lock_guard<std::mutex> lock(captureMutex);
        return capturedOldPinValue;
    }
    [[nodiscard]] std::string capturedNewPin()
    {
        const std::lock_guard<std::mutex> lock(captureMutex);
        return capturedNewPinValue;
    }
    [[nodiscard]] std::optional<LibreSCRS::Plugin::KeyId> capturedKey()
    {
        const std::lock_guard<std::mutex> lock(captureMutex);
        return capturedKeyValue;
    }

    CredentialListing list(const CardView& view) override
    {
        auto listing = m_real.list(view);
        if (listOverride) {
            listing.entries = *listOverride;
        }
        return listing;
    }
    LibreSCRS::Plugin::PINResult changePIN(LibreSCRS::SmartCard::CardSession& session,
                                           const LibreSCRS::Plugin::CardPlugin& plugin,
                                           const LibreSCRS::Plugin::PinId& pin, const LibreSCRS::Secure::String& oldPin,
                                           const LibreSCRS::Secure::String& newPin) override
    {
        ++changeCalls;
        {
            // Snapshot the two secrets as the seam received them. Fixed test
            // values (not a real PIN), so a plain-string copy is acceptable here.
            const std::lock_guard<std::mutex> lock(captureMutex);
            capturedOldPinValue = std::string{oldPin.view()};
            capturedNewPinValue = std::string{newPin.view()};
        }
        if (seamDelay.count() > 0) {
            std::this_thread::sleep_for(seamDelay);
        }
        if (changePinResult.ok()) {
            static_cast<void>(m_real.changePIN(session, plugin, pin, oldPin, newPin));
        }
        return changePinResult;
    }
    LibreSCRS::Plugin::PINResult unblockPIN(LibreSCRS::SmartCard::CardSession&, const LibreSCRS::Plugin::CardPlugin&,
                                            const LibreSCRS::Plugin::PinId&, const LibreSCRS::Plugin::PinId&,
                                            const LibreSCRS::Secure::String&, const LibreSCRS::Secure::String&) override
    {
        return {};
    }
    LibreSCRS::Plugin::PINResult activateTransportPin(LibreSCRS::SmartCard::CardSession&,
                                                      const LibreSCRS::Plugin::CardPlugin&,
                                                      const LibreSCRS::Plugin::PinId&, const LibreSCRS::Secure::String&,
                                                      const LibreSCRS::Secure::String&) override
    {
        ++transportCalls;
        return transportResult;
    }
    LibreSCRS::Plugin::PINResult activateSigningKey(LibreSCRS::SmartCard::CardSession&,
                                                    const LibreSCRS::Plugin::CardPlugin&,
                                                    const LibreSCRS::Plugin::KeyId& key,
                                                    const LibreSCRS::Secure::String&) override
    {
        ++activateCalls;
        {
            const std::lock_guard<std::mutex> lock(captureMutex);
            capturedKeyValue = key;
        }
        if (seamDelay.count() > 0) {
            std::this_thread::sleep_for(seamDelay);
        }
        return activateSigningKeyResult;
    }

private:
    LmCredentialManager m_real;
};

// Fail-closed authorizer double: rejects every action, so a test can pin that
// the authorization gate fires BEFORE any validation side effect.
class DenyAllAuthorizer final : public Authorizer
{
public:
    [[nodiscard]] AuthorizationOutcome authorize(std::string_view, const CallerToken&) override
    {
        return AuthorizationOutcome::Denied;
    }
};

// An authority that keeps its answer: authorizeAsync() parks the completion
// for the test to answer -- or to drop, as an authorizer torn down while a
// question is outstanding does.
class HoldingAuthorizer final : public Authorizer
{
public:
    [[nodiscard]] AuthorizationOutcome authorize(std::string_view, const CallerToken&) override
    {
        return AuthorizationOutcome::Granted;
    }
    void authorizeAsync(std::string_view, const CallerToken&, Completion done) override
    {
        const std::lock_guard lock{m_mutex};
        m_held = std::move(done);
        m_cv.notify_all();
    }
    // The completion of the question asked, once one is.
    Completion waitForQuestion(std::chrono::milliseconds timeout)
    {
        std::unique_lock lock{m_mutex};
        m_cv.wait_for(lock, timeout, [this] { return static_cast<bool>(m_held); });
        return std::exchange(m_held, {});
    }

private:
    std::mutex m_mutex;
    std::condition_variable m_cv;
    Completion m_held;
};

SessionFactory fakeSessionFactory()
{
    return [](const std::string& r)
               -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
        return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
    };
}

// The wire id of the key card's PIN, and of the code that unblocks it.
std::string pinWireId()
{
    return pinIdText(KeyCardPlugin::pinId()).value_or("");
}
std::string unblockingCodeWireId()
{
    return pinIdText(KeyCardPlugin::unblockingCodeId()).value_or("");
}

// A hand-built listing record (bypasses the list flow) to seed the snapshot cache
// for the entry-validation tests, which judge the request before the card.
CredentialRecord makeRecord(std::string id, std::string kind, bool canChange)
{
    CredentialRecord r;
    r.id = std::move(id);
    r.label = "test-pin";
    r.kind = std::move(kind);
    r.state = "operational";
    r.minLength = 4;
    r.maxLength = 8;
    r.canChange = canChange;
    return r;
}

// The whole agent-side composition for one test: three connections (agent bus
// [async, hosts the CardObject], prompter bus [async, hosts the fake prompter],
// and a dedicated prompter-client connection the worker pumps inline for its
// blocking RequestSecrets), a client connection, the agent core over the
// prompter client and the authorizer the test asks for, and the CardObject
// launching through a launcher whose credential seam is the fake. The card in
// the reader is the key card, answered from memory.
struct Harness
{
    std::shared_ptr<sdbus::IConnection> agentBus;
    std::shared_ptr<sdbus::IConnection> prompterBus;
    std::shared_ptr<sdbus::IConnection> prompterClientConn;
    std::unique_ptr<FakePrompterService> prompterHost;
    std::shared_ptr<FakeCredentialManager> credMgrShare = std::make_shared<FakeCredentialManager>();
    FakeCredentialManager& credMgr = *credMgrShare;
    AllowAllAuthorizer authorizer;
    DenyAllAuthorizer denyAuthorizer;
    HoldingAuthorizer holdingAuthorizer;
    std::shared_ptr<KeyCardPlugin> plugin;
    std::optional<Testing::OnePluginResolver> resolver;
    std::optional<AgentCore> core;
    std::optional<OperationLauncher> launcher;
    std::unique_ptr<CardObject> card;
    std::shared_ptr<sdbus::IConnection> client;
    std::string agentName;

    Harness(const std::string& suffix, std::uint32_t capabilities, bool denyMutations = false,
            bool holdAuthorization = false, KeyCardPlugin::State cardState = {})
    {
        plugin = std::make_shared<KeyCardPlugin>(Testing::mintRsaCertificate("Credentials"), cardState);
        resolver.emplace(plugin);
        agentName = "org.librescrs.Agent.Test.Cred." + suffix;
        const std::string prompterName = "org.librescrs.Prompter1.Test.Cred." + suffix;
        agentBus = sdbus::createSessionBusConnection();
        agentBus->requestName(sdbus::ServiceName{agentName});
        prompterBus = sdbus::createSessionBusConnection();
        prompterBus->requestName(sdbus::ServiceName{prompterName});
        prompterHost = std::make_unique<FakePrompterService>(*prompterBus, sdbus::ObjectPath{kPrompterObject});
        agentBus->enterEventLoopAsync();
        prompterBus->enterEventLoopAsync();
        prompterClientConn = sdbus::createSessionBusConnection(); // no async loop: worker pumps it inline
        Authorizer& authority = denyMutations       ? static_cast<Authorizer&>(denyAuthorizer)
                                : holdAuthorization ? static_cast<Authorizer&>(holdingAuthorizer)
                                                    : static_cast<Authorizer&>(authorizer);
        const auto dir = Testing::testCoreDir("cred-" + suffix);
        core.emplace(*resolver, authority, std::make_shared<PrompterClient>(prompterName, kPrompterObject),
                     dir / "agent.conf", dir / "cache", Testing::noReaderCard(), Testing::noCardKey());
        core->operationManager().setSessionFactoryForTest(fakeSessionFactory());
        auto seams = Testing::unusedSeams();
        seams.credentials = credMgrShare;
        launcher.emplace(*core, std::move(seams));

        CardOperationDeps deps;
        deps.cardKey = kCardPath;
        deps.readerName = "FakeReader";
        card = std::make_unique<CardObject>(*agentBus, sdbus::ObjectPath{kCardPath}, capabilities,
                                            sdbus::ObjectPath{kReaderPath}, *core, *launcher, std::move(deps));

        client = sdbus::createSessionBusConnection();
        client->enterEventLoopAsync();
    }
    ~Harness()
    {
        if (client) {
            client->leaveEventLoop();
        }
        if (prompterBus) {
            prompterBus->leaveEventLoop();
        }
        if (agentBus) {
            agentBus->leaveEventLoop();
        }
    }
    Harness(const Harness&) = delete;
    Harness& operator=(const Harness&) = delete;

    [[nodiscard]] std::unique_ptr<sdbus::IProxy> cardProxy() const
    {
        return sdbus::createProxy(*client, sdbus::ServiceName{agentName}, sdbus::ObjectPath{kCardPath});
    }
    [[nodiscard]] std::unique_ptr<sdbus::IProxy> opProxy(const sdbus::ObjectPath& op) const
    {
        return sdbus::createProxy(*client, sdbus::ServiceName{agentName}, op);
    }
    [[nodiscard]] std::vector<std::uint8_t> keyIdentity() const
    {
        return plugin->keyIdentityBytes();
    }
};

// Poll the op's terminal properties until Completed==true; return the Status enum
// (race-free late-subscriber recovery, no reliance on catching the one-shot signal).
int waitCompleted(sdbus::IProxy& op)
{
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    while (std::chrono::steady_clock::now() < deadline) {
        sdbus::Variant completed;
        op.callMethod("Get")
            .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.Properties"})
            .withArguments(std::string{LibreLinux::AgentWire::kOperation1Iface}, std::string{"Completed"})
            .storeResultsTo(completed);
        if (completed.get<bool>()) {
            sdbus::Variant status;
            op.callMethod("Get")
                .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.Properties"})
                .withArguments(std::string{LibreLinux::AgentWire::kOperation1Iface}, std::string{"Status"})
                .storeResultsTo(status);
            return static_cast<int>(status.get<std::uint32_t>());
        }
        std::this_thread::sleep_for(20ms);
    }
    return -1;
}

// Fetch the Credentials1 payload via GetResult (re-serves the exact Result payload
// while the op survives the cleanup grace).
std::pair<ResultDict, RecordsWire> getResult(sdbus::IProxy& op)
{
    ResultDict result;
    RecordsWire records;
    op.callMethod("GetResult")
        .onInterface(sdbus::InterfaceName{"org.librescrs.Agent.Operation.Credentials1"})
        .storeResultsTo(result, records);
    return {result, records};
}

sdbus::ObjectPath callManagePin(sdbus::IProxy& card, const std::string& pinId, const std::string& verb,
                                const std::map<std::string, sdbus::Variant>& options)
{
    sdbus::ObjectPath op;
    card.callMethod("ManagePin")
        .onInterface(sdbus::InterfaceName{"org.librescrs.Agent.Credentials1"})
        .withArguments(pinId, verb, options)
        .storeResultsTo(op);
    return op;
}

sdbus::ObjectPath callActivateSigningKey(sdbus::IProxy& card, const std::vector<std::uint8_t>& keyIdentity)
{
    sdbus::ObjectPath op;
    card.callMethod("ActivateSigningKey")
        .onInterface(sdbus::InterfaceName{"org.librescrs.Agent.Credentials1"})
        .withArguments(keyIdentity)
        .storeResultsTo(op);
    return op;
}

// Runs ListCredentials to completion, as a client does before it names a PIN:
// the records it answers, or nullopt if it did not end Ok.
std::optional<RecordsWire> listCredentials(const Harness& h)
{
    auto card = h.cardProxy();
    sdbus::ObjectPath opPath;
    card->callMethod("ListCredentials")
        .onInterface(sdbus::InterfaceName{"org.librescrs.Agent.Credentials1"})
        .storeResultsTo(opPath);
    auto op = h.opProxy(opPath);
    if (waitCompleted(*op) != 0) {
        return std::nullopt;
    }
    return getResult(*op).second;
}

// The record of @p records whose id is @p id; nullptr if there is none.
const std::map<std::string, sdbus::Variant>* recordNamed(const RecordsWire& records, const std::string& id)
{
    for (const auto& record : records) {
        const auto it = record.find("id");
        if (it != record.end() && it->second.get<std::string>() == id) {
            return &record;
        }
    }
    return nullptr;
}

} // namespace

TEST(CredentialsDbus, IntrospectionExposesCredentials1OnCardPath)
{
    Harness h("Introspect", kPinMgmtBit);
    auto card = h.cardProxy();
    std::string xml;
    card->callMethod("Introspect")
        .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.Introspectable"})
        .storeResultsTo(xml);
    EXPECT_NE(xml.find("org.librescrs.Agent.Credentials1"), std::string::npos)
        << "Credentials1 must be introspectable on the card path";
    EXPECT_NE(xml.find("ManagePin"), std::string::npos);
    EXPECT_NE(xml.find("ListCredentials"), std::string::npos);
}

TEST(CredentialsDbus, ManagePinUnknownVerbRejectedAtEntry)
{
    Harness h("BadVerb", kPinMgmtBit);
    h.core->credentialSnapshotCache().put(kCardPath,
                                          CredentialSnapshot{.records = {makeRecord(pinWireId(), "sign", true)}});
    auto card = h.cardProxy();
    try {
        static_cast<void>(callManagePin(*card, pinWireId(), "frobnicate", {}));
        FAIL() << "unknown verb must be rejected at entry (no Operation)";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), std::string{LibreLinux::AgentWire::kErrInvalidRequest});
    }
}

TEST(CredentialsDbus, ManagePinStrayOptionsKeyRejectedAtEntry)
{
    Harness h("StrayOption", kPinMgmtBit);
    h.core->credentialSnapshotCache().put(kCardPath,
                                          CredentialSnapshot{.records = {makeRecord(pinWireId(), "sign", true)}});
    auto card = h.cardProxy();
    std::map<std::string, sdbus::Variant> options;
    options.emplace("nonsenseKey", sdbus::Variant{true});
    try {
        static_cast<void>(callManagePin(*card, pinWireId(), "change", options));
        FAIL() << "undefined options key must be rejected at entry (no Operation)";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), std::string{LibreLinux::AgentWire::kErrInvalidRequest});
    }
}

TEST(CredentialsDbus, ManagePinBadPinIdRejectedAtEntry)
{
    Harness h("BadPin", kPinMgmtBit);
    // No snapshot yet (client never listed) -> UnknownCredential.
    auto card = h.cardProxy();
    try {
        static_cast<void>(callManagePin(*card, pinWireId(), "change", {}));
        FAIL() << "a pinId with no snapshot must be rejected at entry";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), std::string{"org.librescrs.Agent.Error.UnknownCredential"});
    }
    // Snapshot present but the id is absent -> still UnknownCredential.
    h.core->credentialSnapshotCache().put(kCardPath,
                                          CredentialSnapshot{.records = {makeRecord(pinWireId(), "sign", true)}});
    try {
        static_cast<void>(callManagePin(*card, "0xff", "change", {}));
        FAIL() << "an unlisted pinId must be rejected at entry";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), std::string{"org.librescrs.Agent.Error.UnknownCredential"});
    }
}

TEST(CredentialsDbus, MissingCapabilityRejectedAtEntry)
{
    Harness h("NoCap", 0u); // capabilities = 0: no PinManagement bit
    h.core->credentialSnapshotCache().put(kCardPath,
                                          CredentialSnapshot{.records = {makeRecord(pinWireId(), "sign", true)}});
    auto card = h.cardProxy();
    for (const char* method : {"ManagePin", "ActivateSigningKey", "ListCredentials"}) {
        try {
            sdbus::ObjectPath op;
            if (std::string{method} == "ManagePin") {
                op = callManagePin(*card, pinWireId(), "change", {});
            } else if (std::string{method} == "ActivateSigningKey") {
                op = callActivateSigningKey(*card, h.keyIdentity());
            } else {
                card->callMethod(method)
                    .onInterface(sdbus::InterfaceName{"org.librescrs.Agent.Credentials1"})
                    .storeResultsTo(op);
            }
            FAIL() << method << " must be refused without the PinManagement capability";
        } catch (const sdbus::Error& e) {
            EXPECT_EQ(e.getName(), std::string{LibreLinux::AgentWire::kErrUnsupportedOnThisCard})
                << "method " << method;
        }
    }
}

TEST(CredentialsDbus, ManagePinChangeHappyPathEmitsOkResultBeforeFinished)
{
    Harness h("ChangeOk", kPinMgmtBit);
    ASSERT_TRUE(listCredentials(h));
    h.credMgr.changePinResult.outcome = LibreSCRS::Plugin::PINResultOutcome::Ok;
    h.credMgr.changePinResult.retriesLeft = 3;
    h.credMgr.seamDelay = 250ms; // let the client subscribe before Result fires

    auto card = h.cardProxy();
    const auto opPath = callManagePin(*card, pinWireId(), "change", {});
    ASSERT_FALSE(std::string{opPath}.empty());

    std::atomic<bool> sawResult{false};
    std::atomic<int> orderedResultBeforeFinished{-1};
    auto op = h.opProxy(opPath);
    op->uponSignal(sdbus::SignalName{"Result"})
        .onInterface(sdbus::InterfaceName{"org.librescrs.Agent.Operation.Credentials1"})
        .call([&](const ResultDict&, const RecordsWire&) { sawResult.store(true); });
    op->uponSignal(sdbus::SignalName{"Finished"})
        .onInterface(sdbus::InterfaceName{LibreLinux::AgentWire::kOperation1Iface})
        .call([&](std::uint32_t, std::uint32_t, const std::string&, const std::string&) {
            orderedResultBeforeFinished.store(sawResult.load() ? 1 : 0);
        });

    ASSERT_EQ(waitCompleted(*op), 0) << "change must finish Ok";
    EXPECT_EQ(orderedResultBeforeFinished.load(), 1) << "Credentials1.Result must fire BEFORE Operation1.Finished";
    EXPECT_EQ(h.credMgr.changeCalls.load(), 1) << "the change seam must have been driven";

    // End-to-end secret mapping across the REAL path (prompter memfds ->
    // PrompterClient decode -> flow -> seam): the fake prompter returns fixed
    // current "111111" / new "222222". A swap or marshaling bug (passing the new
    // PIN as the old, burning a retry with the wrong value) is caught here — the
    // two composed half-tests (PrompterClient, PinChangeFlow) never cover the wire.
    EXPECT_EQ(h.credMgr.capturedOldPin(), "111111") << "the CURRENT secret must arrive at the seam as oldPin";
    EXPECT_EQ(h.credMgr.capturedNewPin(), "222222") << "the NEW secret must arrive at the seam as newPin";

    // Verify the pinned payload keys (via GetResult, the race-free re-serve).
    const auto [result, records] = getResult(*op);
    ASSERT_TRUE(records.empty()) << "a mutation carries no listing records";
    ASSERT_TRUE(result.count("outcome"));
    EXPECT_EQ(result.at("outcome").get<std::string>(), "ok");
    ASSERT_TRUE(result.count("blocked"));
    EXPECT_FALSE(result.at("blocked").get<bool>());
    ASSERT_TRUE(result.count("retries_left"));
    EXPECT_EQ(result.at("retries_left").get<int>(), 3);
}

// After a step the card took, the result says the state the card reads in
// now: a PIN the card wanted changed is in use once it is changed.
TEST(CredentialsDbus, ResultCarriesPinStateAfter)
{
    Harness h("StateAfter", kPinMgmtBit, false, false,
              KeyCardPlugin::State{.pinState = LibreSCRS::Plugin::PinState::NeedsChange});
    const auto listed = listCredentials(h);
    ASSERT_TRUE(listed);
    const auto* before = recordNamed(*listed, pinWireId());
    ASSERT_NE(before, nullptr);
    ASSERT_EQ(before->at("state").get<std::string>(), "needsChange");
    h.credMgr.changePinResult.outcome = LibreSCRS::Plugin::PINResultOutcome::Ok;

    auto card = h.cardProxy();
    auto op = h.opProxy(callManagePin(*card, pinWireId(), "change", {}));
    ASSERT_EQ(waitCompleted(*op), 0);
    const auto [result, records] = getResult(*op);
    EXPECT_EQ(result.at("outcome").get<std::string>(), "ok");
    ASSERT_TRUE(result.count("pin_state_after")) << "the card was read after the step";
    EXPECT_EQ(result.at("pin_state_after").get<std::string>(), "operational");
}

TEST(CredentialsDbus, ManagePinChangeUnsupportedSeamYieldsUnsupportedResult)
{
    // Capability present but the seam advertises nothing -> the Operation IS
    // created and the Result carries outcome=unsupported (NOT an entry error).
    Harness h("ChangeUnsupported", kPinMgmtBit);
    ASSERT_TRUE(listCredentials(h));
    h.credMgr.changePinResult.outcome = LibreSCRS::Plugin::PINResultOutcome::Unsupported;

    auto card = h.cardProxy();
    const auto opPath = callManagePin(*card, pinWireId(), "change", {});
    ASSERT_FALSE(std::string{opPath}.empty()) << "the op IS created (not gated at entry)";

    auto op = h.opProxy(opPath);
    ASSERT_GE(waitCompleted(*op), 0);
    const auto [result, records] = getResult(*op);
    ASSERT_TRUE(result.count("outcome"));
    EXPECT_EQ(result.at("outcome").get<std::string>(), "unsupported");
    EXPECT_FALSE(result.count("pin_state_after")) << "a step the card was not asked for leaves no state after";
}

TEST(CredentialsDbus, ListCredentialsEmptyReturnsOkEmptyList)
{
    Harness h("ListEmpty", kPinMgmtBit);
    h.credMgr.listOverride.emplace(); // card advertises the capability but exposes nothing
    const auto records = listCredentials(h);
    ASSERT_TRUE(records) << "an empty listing is a valid Ok result";
    EXPECT_TRUE(records->empty());
}

TEST(CredentialsDbus, ListCredentialsReturnsRecordsWithWireKeys)
{
    Harness h("ListRecords", kPinMgmtBit);

    auto card = h.cardProxy();
    sdbus::ObjectPath opPath;
    card->callMethod("ListCredentials")
        .onInterface(sdbus::InterfaceName{"org.librescrs.Agent.Credentials1"})
        .storeResultsTo(opPath);
    ASSERT_FALSE(std::string{opPath}.empty());

    auto op = h.opProxy(opPath);
    ASSERT_EQ(waitCompleted(*op), 0);
    const auto [result, records] = getResult(*op);
    EXPECT_EQ(result.at("outcome").get<std::string>(), "ok");
    ASSERT_EQ(records.size(), 1u);
    const auto& rec = records.front();
    // Exact snake_case keys + camelCase value tokens.
    ASSERT_TRUE(rec.count("id"));
    EXPECT_EQ(rec.at("id").get<std::string>(), pinWireId());
    EXPECT_EQ(rec.at("kind").get<std::string>(), "sign");
    EXPECT_EQ(rec.at("state").get<std::string>(), "operational");
    EXPECT_EQ(rec.at("label").get<std::string>(), "Signing PIN");
    ASSERT_TRUE(rec.count("can_change"));
    EXPECT_TRUE(rec.at("can_change").get<bool>());
    ASSERT_TRUE(rec.count("retries_left"));
    EXPECT_EQ(rec.at("retries_left").get<int>(), 3);

    // The listing was cached under the card path so ManagePin can address it.
    const auto cached = h.core->credentialSnapshotCache().get(kCardPath);
    ASSERT_TRUE(cached);
    ASSERT_EQ(cached->records.size(), 1u);
    EXPECT_EQ(cached->records.front().id, pinWireId());
}

// A record names the keys its PIN protects, by identity, and the PIN that
// unblocks it -- only when there is one.
TEST(CredentialsDbus, RecordCarriesProtectsAndUnblockedBy)
{
    Harness h("Protects", kPinMgmtBit, false, false,
              KeyCardPlugin::State{.pinState = LibreSCRS::Plugin::PinState::Blocked, .withUnblockingCode = true});
    const auto records = listCredentials(h);
    ASSERT_TRUE(records);
    ASSERT_EQ(records->size(), 2u);

    const auto* pin = recordNamed(*records, pinWireId());
    ASSERT_NE(pin, nullptr);
    ASSERT_TRUE(pin->count("protects"));
    EXPECT_EQ(pin->at("protects").get<std::vector<std::vector<std::uint8_t>>>(),
              std::vector<std::vector<std::uint8_t>>{h.keyIdentity()});
    ASSERT_TRUE(pin->count("unblocked_by"));
    EXPECT_EQ(pin->at("unblocked_by").get<std::string>(), unblockingCodeWireId());

    const auto* code = recordNamed(*records, unblockingCodeWireId());
    ASSERT_NE(code, nullptr);
    ASSERT_TRUE(code->count("protects")) << "protects is always present, empty for a PIN that guards no key";
    EXPECT_TRUE(code->at("protects").get<std::vector<std::vector<std::uint8_t>>>().empty());
    EXPECT_FALSE(code->count("unblocked_by")) << "nothing unblocks the unblocking code";
}

// A PIN in use has nothing to unblock: no unblock is offered, and no code named.
TEST(CredentialsDbus, APinThatIsNotBlockedNamesNoUnblockingCode)
{
    Harness h("NotBlocked", kPinMgmtBit, false, false, KeyCardPlugin::State{.withUnblockingCode = true});
    const auto records = listCredentials(h);
    ASSERT_TRUE(records);
    const auto* pin = recordNamed(*records, pinWireId());
    ASSERT_NE(pin, nullptr);
    EXPECT_FALSE(pin->at("unblockable").get<bool>());
    EXPECT_FALSE(pin->count("unblocked_by"));
}

// What a key waits for is the key's to say, in the certificate read's key
// records; a PIN record carries nothing about key activation.
TEST(CredentialsDbus, RecordHasNoKeyActivationKeys)
{
    Harness h("NoKeyActivation", kPinMgmtBit, false, false,
              KeyCardPlugin::State{.keyActivationPending = true, .keyActivatable = true});
    const auto records = listCredentials(h);
    ASSERT_TRUE(records);
    ASSERT_FALSE(records->empty());
    for (const auto& record : *records) {
        for (const auto& [key, value] : record) {
            EXPECT_FALSE(key.starts_with("key_activation")) << "a PIN record carries " << key;
        }
    }
}

// ManagePin's activateKey names the key to activate with the new PIN by its
// identity: the transport PIN is replaced, then that key -- the one the client
// named -- is activated.
TEST(CredentialsDbus, ManagePinActivateKeyAsBytes)
{
    Harness h("ActivateKeyBytes", kPinMgmtBit, false, false,
              KeyCardPlugin::State{.pinState = LibreSCRS::Plugin::PinState::Transport,
                                   .pinActivatable = true,
                                   .keyActivationPending = true,
                                   .keyActivatable = true});
    ASSERT_TRUE(listCredentials(h));
    h.credMgr.transportResult.outcome = LibreSCRS::Plugin::PINResultOutcome::Ok;
    h.credMgr.activateSigningKeyResult.outcome = LibreSCRS::Plugin::PINResultOutcome::Ok;

    auto card = h.cardProxy();
    std::map<std::string, sdbus::Variant> options;
    options.emplace("activateKey", sdbus::Variant{h.keyIdentity()});
    auto op = h.opProxy(callManagePin(*card, pinWireId(), "activate_pin", options));
    ASSERT_EQ(waitCompleted(*op), 0);
    const auto [result, records] = getResult(*op);
    EXPECT_EQ(result.at("outcome").get<std::string>(), "ok");
    EXPECT_EQ(h.credMgr.transportCalls.load(), 1);
    EXPECT_EQ(h.credMgr.activateCalls.load(), 1);
    EXPECT_EQ(h.credMgr.capturedKey(), std::optional{h.plugin->keyId()});
}

// activateKey is a key identity, never a flag: a bool -- what it used to be --
// or any other type is refused at entry, before an operation exists, rather
// than coerced into a step the client did not ask for.
TEST(CredentialsDbus, ManagePinActivateKeyBoolIsInvalidRequest)
{
    Harness h("ActivateKeyBool", kPinMgmtBit);
    h.core->credentialSnapshotCache().put(kCardPath,
                                          CredentialSnapshot{.records = {makeRecord(pinWireId(), "sign", true)}});
    auto card = h.cardProxy();
    for (auto value : {sdbus::Variant{true}, sdbus::Variant{std::string{"true"}}}) {
        std::map<std::string, sdbus::Variant> options;
        options.emplace("activateKey", value);
        try {
            static_cast<void>(callManagePin(*card, pinWireId(), "activate_pin", options));
            ADD_FAILURE() << "a mistyped activateKey must be rejected at entry (no Operation)";
        } catch (const sdbus::Error& e) {
            EXPECT_EQ(e.getName(), std::string{LibreLinux::AgentWire::kErrInvalidRequest});
        }
    }
    EXPECT_EQ(h.credMgr.transportCalls.load(), 0);
}

// A key identity is 32 bytes; one of any other length names no key and is
// refused at entry, on ManagePin and on ActivateSigningKey alike.
TEST(CredentialsDbus, ActivateKeyOfWrongLengthIsInvalidRequest)
{
    Harness h("ActivateKeyLength", kPinMgmtBit, false, false,
              KeyCardPlugin::State{.pinState = LibreSCRS::Plugin::PinState::Transport,
                                   .pinActivatable = true,
                                   .keyActivationPending = true,
                                   .keyActivatable = true});
    ASSERT_TRUE(listCredentials(h));
    auto card = h.cardProxy();
    auto shorter = h.keyIdentity();
    shorter.pop_back();
    auto longer = h.keyIdentity();
    longer.push_back(0x00);
    for (const auto& key : {shorter, longer}) {
        std::map<std::string, sdbus::Variant> options;
        options.emplace("activateKey", sdbus::Variant{key});
        try {
            static_cast<void>(callManagePin(*card, pinWireId(), "activate_pin", options));
            ADD_FAILURE() << "ManagePin with a " << key.size() << "-byte key must be refused at entry";
        } catch (const sdbus::Error& e) {
            EXPECT_EQ(e.getName(), std::string{LibreLinux::AgentWire::kErrInvalidRequest});
        }
        try {
            static_cast<void>(callActivateSigningKey(*card, key));
            ADD_FAILURE() << "ActivateSigningKey with a " << key.size() << "-byte key must be refused at entry";
        } catch (const sdbus::Error& e) {
            EXPECT_EQ(e.getName(), std::string{LibreLinux::AgentWire::kErrInvalidRequest});
        }
    }
    EXPECT_EQ(h.credMgr.transportCalls.load(), 0);
    EXPECT_EQ(h.credMgr.activateCalls.load(), 0);
}

// ActivateSigningKey names the key by identity, and the card is asked to
// activate exactly that key.
TEST(CredentialsDbus, ActivateSigningKeyTakesKeyIdentity)
{
    Harness h("ActivateOk", kPinMgmtBit, false, false,
              KeyCardPlugin::State{.keyActivationPending = true, .keyActivatable = true});
    ASSERT_TRUE(listCredentials(h)) << "a client lists the card before it names a key";
    h.credMgr.activateSigningKeyResult.outcome = LibreSCRS::Plugin::PINResultOutcome::Ok;

    auto card = h.cardProxy();
    const auto opPath = callActivateSigningKey(*card, h.keyIdentity());
    ASSERT_FALSE(std::string{opPath}.empty());

    auto op = h.opProxy(opPath);
    ASSERT_EQ(waitCompleted(*op), 0);
    EXPECT_EQ(h.credMgr.activateCalls.load(), 1);
    EXPECT_EQ(h.credMgr.capturedKey(), std::optional{h.plugin->keyId()});
    const auto [result, records] = getResult(*op);
    EXPECT_EQ(result.at("outcome").get<std::string>(), "ok");
}

// Operation1.Cancel while the PIN window stands: the window the operation
// raised is closed by name, the operation ends Cancelled, and the card is
// never asked to activate anything.
TEST(CredentialsDbus, CancelWhileThePinWindowStandsClosesItAndEndsTheOp)
{
    Harness h("CancelAtPrompt", kPinMgmtBit, false, false,
              KeyCardPlugin::State{.keyActivationPending = true, .keyActivatable = true});
    ASSERT_TRUE(listCredentials(h)) << "a client lists the card before it names a key";
    h.credMgr.activateSigningKeyResult.outcome = LibreSCRS::Plugin::PINResultOutcome::Ok;
    h.prompterHost->holdPinWindow();

    auto card = h.cardProxy();
    const auto opPath = callActivateSigningKey(*card, h.keyIdentity());
    ASSERT_FALSE(std::string{opPath}.empty());

    const auto promptId = h.prompterHost->waitForHeldWindow(3s);
    ASSERT_TRUE(promptId.has_value()) << "the operation never asked for the PIN";
    ASSERT_FALSE(promptId->empty()) << "a window with no id cannot be dismissed by name";
    auto op = h.opProxy(opPath);
    sdbus::Variant phase;
    op->callMethod("Get")
        .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.Properties"})
        .withArguments(std::string{LibreLinux::AgentWire::kOperation1Iface}, std::string{"Phase"})
        .storeResultsTo(phase);
    ASSERT_EQ(phase.get<std::uint32_t>(), static_cast<std::uint32_t>(OperationPhase::AwaitingConsent));

    op->callMethod("Cancel").onInterface(sdbus::InterfaceName{LibreLinux::AgentWire::kOperation1Iface});

    const int status = waitCompleted(*op);
    const auto cancelled = h.prompterHost->cancelledIds();
    h.prompterHost->dismissHeldWindow(); // a no-op once the Cancel closed it
    EXPECT_EQ(cancelled, std::vector<std::string>{*promptId}) << "the standing window was not closed";
    EXPECT_EQ(status, static_cast<int>(OperationStatus::Cancelled));
    EXPECT_EQ(h.credMgr.activateCalls.load(), 0) << "a cancelled activation must not reach the card";
}

TEST(CredentialsDbus, ActivateSigningKeyNotActivatableIsUnsupportedNotEntryError)
{
    // Card WITH the bit but the key cannot be activated -> op created,
    // Result outcome=unsupported, seam never driven (capability short-circuit).
    Harness h("ActivateUnsupported", kPinMgmtBit, false, false,
              KeyCardPlugin::State{.keyActivationPending = true, .keyActivatable = false});
    ASSERT_TRUE(listCredentials(h)) << "a client lists the card before it names a key";
    auto card = h.cardProxy();
    const auto opPath = callActivateSigningKey(*card, h.keyIdentity());
    ASSERT_FALSE(std::string{opPath}.empty());
    auto op = h.opProxy(opPath);
    ASSERT_GE(waitCompleted(*op), 0);
    const auto [result, records] = getResult(*op);
    EXPECT_EQ(result.at("outcome").get<std::string>(), "unsupported");
    EXPECT_EQ(h.credMgr.activateCalls.load(), 0) << "not-activatable must not prompt or drive the seam";
}

TEST(CredentialsDbus, MutationRateLimitedBeforePrompt)
{
    Harness h("RateLimit", kPinMgmtBit);
    // Pre-exhaust the shared limiter for THIS client's caller token (the same key
    // CardObject rate-limits on: the message sender). RateLimiter::kMaxPerWindow is
    // 5, so five accepted attempts leave the sixth (the real ActivateSigningKey) denied.
    const CallerToken caller{std::string{h.client->getUniqueName()}};
    for (int i = 0; i < 5; ++i) {
        ASSERT_TRUE(h.core->rateLimiter().allow(caller));
    }
    auto card = h.cardProxy();
    try {
        static_cast<void>(callActivateSigningKey(*card, h.keyIdentity()));
        FAIL() << "an over-cap caller must be rejected with RateLimited before any prompt";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), std::string{LibreLinux::AgentWire::kErrRateLimited});
    }
    EXPECT_EQ(h.credMgr.activateCalls.load(), 0) << "the seam (and prompt) must not be reached when rate-limited";
}

// Authorization must precede validation (same posture as Card1.Sign): an
// unauthorized caller gets NotAuthorized even for a request that would fail
// validation, and no validation side effect (snapshot get / entry-error
// classification) runs on its behalf.
TEST(CredentialsDbus, ManagePinUnauthorizedBeforeValidation)
{
    Harness h("DenyAuth", kPinMgmtBit, /*denyMutations=*/true);
    // No snapshot and a nonsense verb: validation would answer InvalidRequest /
    // UnknownCredential — NotAuthorized proves the gate fired first.
    auto card = h.cardProxy();
    try {
        static_cast<void>(callManagePin(*card, pinWireId(), "frobnicate", {}));
        FAIL() << "an unauthorized caller must be rejected before validation";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), std::string{LibreLinux::AgentWire::kErrNotAuthorized});
    }
}

// A card pulled while the authority is still deciding (a password dialog
// open): the grant that arrives afterwards runs nothing on the withdrawn card,
// and the caller is told that nothing was changed.
TEST(CredentialsDbus, ACardPulledWhileTheAuthorityDecidesChangesNothing)
{
    Harness h("PulledMidAuth", kPinMgmtBit, /*denyMutations=*/false, /*holdAuthorization=*/true);
    h.core->credentialSnapshotCache().put(kCardPath,
                                          CredentialSnapshot{.records = {makeRecord(pinWireId(), "sign", true)}});
    auto card = h.cardProxy();
    auto pending = std::async(std::launch::async, [&card]() -> std::pair<std::string, std::string> {
        try {
            static_cast<void>(callManagePin(*card, pinWireId(), "change", {}));
            return {};
        } catch (const sdbus::Error& e) {
            return {e.getName(), e.getMessage()};
        }
    });
    auto answer = h.holdingAuthorizer.waitForQuestion(5s);
    ASSERT_TRUE(answer) << "the authority was never asked";
    h.card.reset(); // the reader monitor withdraws the card
    answer(AuthorizationOutcome::Granted);
    const auto [name, message] = pending.get();
    EXPECT_EQ(name, std::string{LibreLinux::AgentWire::kErrCommunication});
    EXPECT_NE(message.find("went away"), std::string::npos) << message;
    EXPECT_EQ(h.credMgr.changeCalls.load(), 0);
}

// An authorizer torn down with a question outstanding (the agent stopping)
// drops its completion unanswered. The caller still hears that nothing was
// changed, at once, instead of nothing until its own timeout.
TEST(CredentialsDbus, AQuestionTheAuthorizerDropsIsStillAnswered)
{
    Harness h("DroppedQuestion", kPinMgmtBit, /*denyMutations=*/false, /*holdAuthorization=*/true);
    auto card = h.cardProxy();
    const auto start = std::chrono::steady_clock::now();
    auto pending = std::async(std::launch::async, [&card]() -> std::string {
        try {
            static_cast<void>(callManagePin(*card, pinWireId(), "change", {}));
            return {};
        } catch (const sdbus::Error& e) {
            return e.getName();
        }
    });
    {
        auto answer = h.holdingAuthorizer.waitForQuestion(5s);
        ASSERT_TRUE(answer) << "the authority was never asked";
    } // dropped unanswered
    const auto name = pending.get();
    EXPECT_EQ(name, std::string{LibreLinux::AgentWire::kErrCommunication});
    EXPECT_LT(std::chrono::steady_clock::now() - start, 5s) << "the caller waited for its own timeout";
}

// The rate limit shares the pre-validation posture: an over-cap caller is
// answered RateLimited, not with a validation verdict computed on its behalf.
TEST(CredentialsDbus, ManagePinRateLimitedBeforeValidation)
{
    Harness h("RateLimitOrder", kPinMgmtBit);
    const CallerToken caller{std::string{h.client->getUniqueName()}};
    for (int i = 0; i < 5; ++i) {
        ASSERT_TRUE(h.core->rateLimiter().allow(caller));
    }
    auto card = h.cardProxy();
    try {
        static_cast<void>(callManagePin(*card, pinWireId(), "frobnicate", {}));
        FAIL() << "an over-cap caller must be rejected before validation";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), std::string{LibreLinux::AgentWire::kErrRateLimited});
    }
}

// A label names nothing: two records with one label and distinct ids are two
// PINs, and each is addressed by its id. Neither is refused at entry.
TEST(CredentialsDbus, TwoRecordsWithOneLabelAreBothAcceptedAtEntry)
{
    Harness h("SameLabel", kPinMgmtBit);
    const auto first = makeRecord(pinWireId(), "sign", true);
    const auto second = makeRecord(unblockingCodeWireId(), "sign", true); // the same "test-pin" label
    ASSERT_EQ(first.label, second.label);
    ASSERT_NE(first.id, second.id);
    h.core->credentialSnapshotCache().put(kCardPath, CredentialSnapshot{.records = {first, second}});
    auto card = h.cardProxy();
    for (const auto& id : {first.id, second.id}) {
        sdbus::ObjectPath opPath;
        try {
            opPath = callManagePin(*card, id, "change", {});
        } catch (const sdbus::Error& e) {
            ADD_FAILURE() << id << " was refused at entry: " << e.getName();
            continue;
        }
        EXPECT_TRUE(std::string{opPath}.starts_with("/org/librescrs/Agent/op/")) << id;
        auto op = h.opProxy(opPath);
        EXPECT_GE(waitCompleted(*op), 0) << id; // let it end before the harness goes
    }
}

// Card removal must drop the per-card ListCredentials snapshot. Rather than
// hand-mirroring the invalidation set (which would pass even if the real hook
// forgot the snapshot), this drives invalidateCardRemovalCaches() — the SHARED
// helper the production AgentService::setOnKeyRemoved lambda actually calls. A
// regression that drops the snapshot cache from that helper fails here AND in
// production together, so the hook's cache set is genuinely under test.
TEST(CredentialsDbus, CardRemovalDropsSnapshot)
{
    CredentialCache credCache;
    CardReadCache readCache;
    CredentialSnapshotCache snapshotCache;
    const std::string cardPath = kCardPath;
    snapshotCache.put(cardPath, CredentialSnapshot{.records = {makeRecord(pinWireId(), "sign", true)}});
    ASSERT_TRUE(snapshotCache.get(cardPath).has_value());

    // The exact production removal-invalidation code (not a re-implementation).
    invalidateCardRemovalCaches(credCache, readCache, snapshotCache, cardPath);

    EXPECT_FALSE(snapshotCache.get(cardPath).has_value()) << "card removal must drop the credential snapshot";
}
