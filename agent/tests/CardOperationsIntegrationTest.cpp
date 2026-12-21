// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// End-to-end: agent (CardObject + OperationManager) + Fake prompter on a
// private session bus (dbus-run-session). Two scenarios:
//   * Happy path — client calls Card1.ReadIdentity, the agent returns an
//     Operation path, then Identity1.Result fires before
//     Operation1.Finished(Ok) on the same path.
//   * Cancel path — client drops its bus connection mid-read; the agent's
//     NameOwnerChanged listener (owned by the BusExporter and
//     forwarded to OperationManager::dispatchClientDisconnect, fed by
//     CardObject::callerSender on the inbound method) propagates the cancel,
//     the in-flight read returns Status::Cancelled, and the Operation
//     transitions to OperationPhase::Done.
//
// The production CardObject auto-records the inbound sender via
// getCurrentlyProcessedMessage(); the cancel test deliberately does
// NOT call OperationManager::recordSenderForTest -- the real wiring is
// the contract under test.

#include "AgentCoreSeams.h"
#include "AllowAllAuthorizer.h" // test support: grants every action
#include "KeyCardPlugin.h"
#include "TestAgentCore.h"
#include <LibreSCRS/Agent/backend/Authorizer.h>
#include "AgentFrontend.h"
#include <LibreSCRS/Agent/CryptoWorkerContext.h>
#include "BusExporter.h"
#include <LibreSCRS/Agent/presence/CapabilityResolver.h>
#include <LibreSCRS/Agent/cache/CardReadCache.h>
#include <LibreSCRS/Agent/value/CardReadSnapshot.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include "EventLoopPoster.h"
#include <LibreSCRS/Agent/presence/ObjectRegistry.h>
#include <LibreSCRS/Agent/presence/PresenceModel.h>
#include "PrompterClient.h"
#include "PrompterWire.h"
#include <LibreSCRS/Agent/config/ConfigStore.h>
#include "dbus/CardObject.h"
#include "operations/Operation1Adaptor.h" // Certificates1Wire, Certificates1KeysWire
#include <LibreSCRS/Agent/operations/OperationManager.h>
#include <LibreSCRS/Agent/operations/PromptSerializer.h>
#include <LibreSCRS/Agent/operations/RateLimiter.h>
#include <LibreSCRS/Agent/operations/Seams.h>
#include <LibreSCRS/Agent/operations/SigningEngineProvider.h>
#include <LibreSCRS/Agent/pkcs11/LeaseManager.h>
#include "org.librescrs.Prompter1_adaptor.h"

#include "SealedMemfdCreator.h" // shared sealed-memfd creator

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Auth/ErrorKeys.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>

#include <openssl/evp.h>
#include <openssl/x509.h>
#include <systemd/sd-event.h>

#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <sdbus-c++/AdaptorInterfaces.h>
#include <sdbus-c++/IConnection.h>
#include <sdbus-c++/IProxy.h>
#include <sdbus-c++/Types.h>
#include <sdbus-c++/sdbus-c++.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <span>
#include <expected>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <semaphore>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;
using namespace std::chrono_literals;

namespace {

constexpr const char* kAgentServiceHappy = "org.librescrs.Agent.Test.E2E.Happy";
constexpr const char* kAgentServiceCancel = "org.librescrs.Agent.Test.E2E.Cancel";
constexpr const char* kAgentServiceGroupStream = "org.librescrs.Agent.Test.E2E.GroupStream";
constexpr const char* kPrompterServiceHappy = "org.librescrs.Prompter1.Test.E2E.Happy";
constexpr const char* kPrompterServiceCancel = "org.librescrs.Prompter1.Test.E2E.Cancel";
constexpr const char* kPrompterServiceGroupStream = "org.librescrs.Prompter1.Test.E2E.GroupStream";
constexpr const char* kAgentServiceClientCancel = "org.librescrs.Agent.Test.E2E.ClientCancel";
constexpr const char* kPrompterServiceClientCancel = "org.librescrs.Prompter1.Test.E2E.ClientCancel";
constexpr const char* kAgentServiceForeignCancel = "org.librescrs.Agent.Test.E2E.ForeignCancel";
constexpr const char* kPrompterServiceForeignCancel = "org.librescrs.Prompter1.Test.E2E.ForeignCancel";
constexpr const char* kPrompterObject = "/org/librescrs/Prompter1";
constexpr const char* kReaderPath = "/org/librescrs/Agent/reader/0";
// The single global opaque counter mints the first reader ("R0") as id 1 and its
// card as id 2 -> card/2 in the PresenceModel-driven tests; the hand-constructed
// CardObject tests reuse this path self-consistently.
constexpr const char* kCardPath = "/org/librescrs/Agent/card/2";
constexpr const char* kCard1Iface = "org.librescrs.Agent.Card1";
constexpr const char* kIdentity1Iface = "org.librescrs.Agent.Operation.Identity1";
constexpr const char* kOperation1Iface = "org.librescrs.Agent.Operation1";

// Build a sealed memfd containing @p bytes via the shared creator (the same one
// the prompter + agent use). Returns -1 on failure.
int makeSealedMemfd(std::string_view bytes)
{
    return LibreLinux::Common::makeSealedMemfd(
        "librescrs-e2e-secret",
        std::span<const std::uint8_t>{reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size()});
}

// Mirrors PrompterIntegrationTest's MockPrompter — hosts org.librescrs.Prompter1
// on the test bus and returns a canned sealed memfd. The flow under test goes
// through PreReadAuthMethod::None so RequestSecret is never called in either
// scenario, but the host is exported anyway for wire-realism.
class FakePrompterService final : public sdbus::AdaptorInterfaces<org::librescrs::Prompter1_adaptor>
{
public:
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
        const int fd = makeSealedMemfd("111111");
        return std::make_tuple(std::string{"ok"}, sdbus::UnixFd{fd, sdbus::adopt_fd}, std::string{});
    }

    // Multi-secret variant (kind "change_pin"): scripted fixed values —
    // "111111" as the current secret (matching RequestSecret above) and
    // "222222" as the new one — so broker-side suites can drive the full
    // change flow against deterministic prompter output.
    void RequestSecrets(sdbus::Result<std::string, sdbus::UnixFd, sdbus::UnixFd, std::string>&& result,
                        std::string kind, std::map<std::string, sdbus::Variant> options) override
    {
        auto reply = buildSecretsReply(kind, options);
        result.returnResults(std::get<0>(reply), std::get<1>(reply), std::get<2>(reply), std::get<3>(reply));
    }

    std::tuple<std::string, sdbus::UnixFd, sdbus::UnixFd, std::string>
    buildSecretsReply(const std::string& /*kind*/, const std::map<std::string, sdbus::Variant>& /*options*/)
    {
        const int primary = makeSealedMemfd("111111");
        const int secondary = makeSealedMemfd("222222");
        return std::make_tuple(std::string{"ok"}, sdbus::UnixFd{primary, sdbus::adopt_fd},
                               sdbus::UnixFd{secondary, sdbus::adopt_fd}, std::string{});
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
    }
};

// Fake session factory — same shape as the other suites. The session is
// constructed via the LM test factory so the flow's run() can pass a
// CardSession& to downstream seams. Installed on the OperationManager via
// setSessionFactoryForTest so the per-reader holder reuses it.
inline LibreSCRS::Agent::Operations::SessionFactory fakeSessionFactory()
{
    return [](const std::string& r)
               -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
        return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
    };
}

// Happy-path reader — returns a one-field snapshot after a brief delay.
// The delay gives the test thread time to construct the opProxy and
// register both signal subscriptions BEFORE the worker emits them; without
// it the read finishes microseconds after the method-call return and the
// signals land before any client-side subscription exists.
class OkReader final : public CardReader
{
public:
    ReadOutcome read(LibreSCRS::SmartCard::CardSession&, const CandidateList&, LibreSCRS::CancelToken,
                     GroupReadCallback onGroup = {}) override
    {
        std::this_thread::sleep_for(300ms);
        CardReadSnapshot snap;
        snap.cardType = "fake-card";
        GroupSnapshot group;
        group.groupKey = "personal";
        group.labelKey = "g.personal";
        group.labelFallback = "Personal";
        FieldSnapshot field;
        field.fieldKey = "given_name";
        field.labelKey = "f.given_name";
        field.labelFallback = "Given name";
        field.type = FieldType::Text;
        field.textValue = "ANA";
        group.fields.push_back(std::move(field));
        // Stream the group before it lands in the snapshot below, exactly
        // like a real plugin's onGroup callback fires ahead of its own
        // aggregate ReadResult.
        if (onGroup) {
            onGroup(group);
        }
        snap.groups.push_back(std::move(group));
        return ReadOutcome{ReadOutcome::Status::Ok, std::move(snap), ""};
    }
    // Not exercised by this suite; a well-formed default keeps this class
    // non-abstract.
    GroupSnapshot readTokenInfo(LibreSCRS::SmartCard::CardSession&, const CandidateList&,
                                LibreSCRS::CancelToken) override
    {
        return {};
    }
};

// Streams 2 groups via onGroup, in order, before returning a snapshot whose
// own groups are the SAME 2 -- proves the wire-level ordering guarantee
// (Group signals before Result) end to end, over a real bus.
class TwoGroupStreamingReader final : public CardReader
{
public:
    ReadOutcome read(LibreSCRS::SmartCard::CardSession&, const CandidateList&, LibreSCRS::CancelToken,
                     GroupReadCallback onGroup = {}) override
    {
        std::this_thread::sleep_for(300ms);

        GroupSnapshot personal;
        personal.groupKey = "personal";
        personal.labelKey = "g.personal";
        personal.labelFallback = "Personal";
        FieldSnapshot givenName;
        givenName.fieldKey = "given_name";
        givenName.labelKey = "f.given_name";
        givenName.labelFallback = "Given name";
        givenName.type = FieldType::Text;
        givenName.textValue = "ANA";
        personal.fields.push_back(std::move(givenName));

        GroupSnapshot address;
        address.groupKey = "address";
        address.labelKey = "g.address";
        address.labelFallback = "Address";
        FieldSnapshot city;
        city.fieldKey = "city";
        city.labelKey = "f.city";
        city.labelFallback = "City";
        city.type = FieldType::Text;
        city.textValue = "Belgrade";
        address.fields.push_back(std::move(city));

        if (onGroup) {
            onGroup(personal);
            onGroup(address);
        }

        CardReadSnapshot snap;
        snap.cardType = "fake-card";
        snap.groups.push_back(personal);
        snap.groups.push_back(address);
        return ReadOutcome{ReadOutcome::Status::Ok, std::move(snap), ""};
    }
    GroupSnapshot readTokenInfo(LibreSCRS::SmartCard::CardSession&, const CandidateList&,
                                LibreSCRS::CancelToken) override
    {
        return {};
    }
};

// Cancellable reader — checks the token in a tight loop so the in-flight
// read aborts within ~50 ms once the cancel propagates.
class CancellableReader final : public CardReader
{
public:
    ReadOutcome read(LibreSCRS::SmartCard::CardSession&, const CandidateList&, LibreSCRS::CancelToken token,
                     GroupReadCallback = {}) override
    {
        // Up to 5 s of wait — well past the test deadline. Polled at 20 ms
        // to honour cancel quickly.
        for (int i = 0; i < 250; ++i) {
            if (token.isCancelled()) {
                return ReadOutcome{ReadOutcome::Status::Cancelled, std::nullopt, "cancelled"};
            }
            std::this_thread::sleep_for(20ms);
        }
        return ReadOutcome{ReadOutcome::Status::CommunicationError, std::nullopt, "timeout"};
    }
    GroupSnapshot readTokenInfo(LibreSCRS::SmartCard::CardSession&, const CandidateList&,
                                LibreSCRS::CancelToken) override
    {
        return {};
    }
};

// The agent core over @p prompter and a launcher whose identity reader is
// @p reader (every other seam fails its call); the card sessions are detached
// fakes. The scratch configuration is named after the running test.
struct ReadHost
{
    ReadHost(std::shared_ptr<PrompterClientBase> prompter, std::shared_ptr<CardReader> reader)
        : core(Testing::makeTestCore(std::string{"integration-"} +
                                         ::testing::UnitTest::GetInstance()->current_test_info()->name(),
                                     resolver, authorizer, std::move(prompter))),
          launcher(core, seamsReadingWith(std::move(reader)))
    {
        core.operationManager().setSessionFactoryForTest(fakeSessionFactory());
    }

    static OperationSeams seamsReadingWith(std::shared_ptr<CardReader> reader)
    {
        auto seams = Testing::unusedSeams();
        seams.reader = std::move(reader);
        return seams;
    }

    Testing::NoCandidates resolver;
    AllowAllAuthorizer authorizer;
    AgentCore core;
    OperationLauncher launcher;
};

CardOperationDeps cardDeps()
{
    CardOperationDeps deps;
    deps.cardKey = kCardPath;
    deps.readerName = "FakeReader";
    return deps;
}

} // namespace

TEST(CardOperationsIntegration, ReadIdentityHappyPathEmitsResultThenFinishedOk)
{
    // Three separate bus connections per the dbus-run-session pattern from
    // PrompterIntegrationTest: agent (hosts Card1 + Operation paths),
    // prompter (hosts org.librescrs.Prompter1), and a client that consumes
    // both. Distinct connections avoid sd-bus self-call rejection.
    std::shared_ptr<sdbus::IConnection> agentBus = sdbus::createSessionBusConnection();
    ASSERT_NE(agentBus, nullptr) << "run under dbus-run-session";
    agentBus->requestName(sdbus::ServiceName{kAgentServiceHappy});

    auto prompterBus = sdbus::createSessionBusConnection();
    ASSERT_NE(prompterBus, nullptr);
    prompterBus->requestName(sdbus::ServiceName{kPrompterServiceHappy});
    FakePrompterService prompterHost(*prompterBus, sdbus::ObjectPath{kPrompterObject});

    agentBus->enterEventLoopAsync();
    prompterBus->enterEventLoopAsync();

    // Agent-side state.
    auto prompterClient = std::make_shared<PrompterClient>(kPrompterServiceHappy, kPrompterObject);
    auto reader = std::make_shared<OkReader>();
    ReadHost host{prompterClient, reader};
    // Happy path: the client stays connected through every assertion, so no
    // client-disconnect watch is needed here (that path is exercised by
    // ClientDisconnectCancelsInflightOp below).

    constexpr std::uint32_t kIdentityBit =
        static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::IdentityData);
    CardObject card(*agentBus, sdbus::ObjectPath{kCardPath}, kIdentityBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, cardDeps());

    // Client connection.
    auto client = sdbus::createSessionBusConnection();
    ASSERT_NE(client, nullptr);
    client->enterEventLoopAsync();

    // Call ReadIdentity and capture the returned Operation path.
    auto cardProxy = sdbus::createProxy(*client, sdbus::ServiceName{kAgentServiceHappy}, sdbus::ObjectPath{kCardPath});
    sdbus::ObjectPath opPath;
    cardProxy->callMethod("ReadIdentity").onInterface(sdbus::InterfaceName{kCard1Iface}).storeResultsTo(opPath);
    ASSERT_FALSE(std::string{opPath}.empty());

    // Subscribe to Identity1.Result + Operation1.Finished on the returned path.
    // sdbus-c++ delivers signals via the proxy's owning connection (the
    // client) — both signals are observed on the client's async event loop.
    // Every piece of state the handlers capture is declared BEFORE the proxy
    // that owns them: a handler stays armed for as long as its proxy lives, so
    // the proxy has to be the first of these to be destroyed.
    std::atomic<bool> sawResult{false};
    std::atomic<int> finishedStatus{-1};
    std::atomic<int> finishOrderingObservedResult{0};

    using IdentityFieldsMap =
        std::map<std::string,
                 std::map<std::string, sdbus::Struct<std::string, std::string, std::string, sdbus::Variant>>>;

    std::mutex resultMutex;
    IdentityFieldsMap signalledFields;

    auto opProxy = sdbus::createProxy(*client, sdbus::ServiceName{kAgentServiceHappy}, opPath);
    opProxy->uponSignal(sdbus::SignalName{"Result"})
        .onInterface(sdbus::InterfaceName{kIdentity1Iface})
        .call([&sawResult, &resultMutex, &signalledFields](const IdentityFieldsMap& fields) {
            {
                std::lock_guard lock(resultMutex);
                signalledFields = fields;
            }
            sawResult.store(true, std::memory_order_release);
        });

    opProxy->uponSignal(sdbus::SignalName{"Finished"})
        .onInterface(sdbus::InterfaceName{kOperation1Iface})
        .call([&](std::uint32_t status, std::uint32_t /*errorCode*/, const std::string& /*msgKey*/,
                  const std::string& /*msgFallback*/) {
            // Capture whether Result had landed BEFORE Finished — the spec
            // requires this ordering. Done as an int (1 if seen before, 0
            // otherwise) so a late Result doesn't retroactively pass us.
            finishOrderingObservedResult.store(sawResult.load(std::memory_order_acquire) ? 1 : 0,
                                               std::memory_order_release);
            finishedStatus.store(static_cast<int>(status), std::memory_order_release);
        });

    // Wait for Finished. The FakeReader is synchronous; the round-trip
    // through the worker + cleanup-grace queue is bounded by tens of ms.
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    while (finishedStatus.load(std::memory_order_acquire) < 0 && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(20ms);
    }
    EXPECT_EQ(finishedStatus.load(std::memory_order_acquire), 0) << "Operation1.Finished should report Ok (0)";
    EXPECT_EQ(finishOrderingObservedResult.load(std::memory_order_acquire), 1)
        << "Identity1.Result must fire BEFORE Operation1.Finished";
    EXPECT_TRUE(sawResult.load(std::memory_order_acquire));

    // Late-subscriber recovery over the real bus: Identity1.GetResult (the pull
    // a client whose match rules raced the one-shot Result signal falls back
    // to) must re-serve the EXACT payload the signal carried, for as long as
    // the op survives the cleanup grace. Field-wise comparison (sdbus::Variant
    // has no operator==; the frozen `type` string selects the variant arm).
    {
        IdentityFieldsMap recovered;
        opProxy->callMethod("GetResult").onInterface(sdbus::InterfaceName{kIdentity1Iface}).storeResultsTo(recovered);
        std::lock_guard lock(resultMutex);
        EXPECT_FALSE(recovered.empty()) << "Identity1.GetResult must recover the finished-Ok payload";
        ASSERT_EQ(recovered.size(), signalledFields.size());
        for (const auto& [groupKey, group] : signalledFields) {
            const auto rg = recovered.find(groupKey);
            ASSERT_NE(rg, recovered.end()) << "GetResult dropped group " << groupKey;
            ASSERT_EQ(rg->second.size(), group.size());
            for (const auto& [fieldKey, field] : group) {
                const auto rf = rg->second.find(fieldKey);
                ASSERT_NE(rf, rg->second.end()) << "GetResult dropped field " << groupKey << ":" << fieldKey;
                EXPECT_EQ(std::get<0>(rf->second), std::get<0>(field)); // labelKey
                EXPECT_EQ(std::get<1>(rf->second), std::get<1>(field)); // labelFallback
                ASSERT_EQ(std::get<2>(rf->second), std::get<2>(field)); // type
                if (std::get<2>(field) == "binary") {
                    EXPECT_EQ(std::get<3>(rf->second).get<std::vector<std::uint8_t>>(),
                              std::get<3>(field).get<std::vector<std::uint8_t>>());
                } else {
                    EXPECT_EQ(std::get<3>(rf->second).get<std::string>(), std::get<3>(field).get<std::string>());
                }
            }
        }
    }

    client->leaveEventLoop();
    prompterBus->leaveEventLoop();
    agentBus->leaveEventLoop();
}

TEST(CardOperationsIntegration, GroupSignalsStreamInOrderBeforeResult)
{
    std::shared_ptr<sdbus::IConnection> agentBus = sdbus::createSessionBusConnection();
    ASSERT_NE(agentBus, nullptr) << "run under dbus-run-session";
    agentBus->requestName(sdbus::ServiceName{kAgentServiceGroupStream});

    auto prompterBus = sdbus::createSessionBusConnection();
    ASSERT_NE(prompterBus, nullptr);
    prompterBus->requestName(sdbus::ServiceName{kPrompterServiceGroupStream});
    FakePrompterService prompterHost(*prompterBus, sdbus::ObjectPath{kPrompterObject});

    agentBus->enterEventLoopAsync();
    prompterBus->enterEventLoopAsync();

    auto prompterClient = std::make_shared<PrompterClient>(kPrompterServiceGroupStream, kPrompterObject);
    auto reader = std::make_shared<TwoGroupStreamingReader>();
    ReadHost host{prompterClient, reader};

    constexpr std::uint32_t kIdentityBit =
        static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::IdentityData);
    CardObject card(*agentBus, sdbus::ObjectPath{kCardPath}, kIdentityBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, cardDeps());

    auto client = sdbus::createSessionBusConnection();
    ASSERT_NE(client, nullptr);
    client->enterEventLoopAsync();

    auto cardProxy =
        sdbus::createProxy(*client, sdbus::ServiceName{kAgentServiceGroupStream}, sdbus::ObjectPath{kCardPath});
    sdbus::ObjectPath opPath;
    cardProxy->callMethod("ReadIdentity").onInterface(sdbus::InterfaceName{kCard1Iface}).storeResultsTo(opPath);
    ASSERT_FALSE(std::string{opPath}.empty());

    // Subscribe to Identity1.Group + Identity1.Result + Operation1.Finished,
    // all on the returned path, and record their arrival ORDER — the
    // invariant under test is that both Group signals precede Result, over a
    // REAL bus (not just "the production code calls them in this order",
    // which the unit-level flow test already covers — this proves the wire
    // delivers them in that order too).
    using IdentityGroupFieldsMap =
        std::map<std::string, sdbus::Struct<std::string, std::string, std::string, sdbus::Variant>>;
    using IdentityFieldsMap = std::map<std::string, IdentityGroupFieldsMap>;

    // State first, proxy second: the proxy must die before what its handlers
    // capture.
    std::mutex orderMutex;
    std::vector<std::string> arrivalOrder;
    std::atomic<int> finishedStatus{-1};

    auto opProxy = sdbus::createProxy(*client, sdbus::ServiceName{kAgentServiceGroupStream}, opPath);

    opProxy->uponSignal(sdbus::SignalName{"Group"})
        .onInterface(sdbus::InterfaceName{kIdentity1Iface})
        .call([&](const std::string& groupKey, const IdentityGroupFieldsMap&) {
            std::lock_guard lock(orderMutex);
            arrivalOrder.push_back("group:" + groupKey);
        });

    opProxy->uponSignal(sdbus::SignalName{"Result"})
        .onInterface(sdbus::InterfaceName{kIdentity1Iface})
        .call([&](const IdentityFieldsMap&) {
            std::lock_guard lock(orderMutex);
            arrivalOrder.emplace_back("result");
        });

    opProxy->uponSignal(sdbus::SignalName{"Finished"})
        .onInterface(sdbus::InterfaceName{kOperation1Iface})
        .call([&](std::uint32_t status, std::uint32_t /*errorCode*/, const std::string& /*msgKey*/,
                  const std::string& /*msgFallback*/) { finishedStatus.store(static_cast<int>(status)); });

    const auto deadline = std::chrono::steady_clock::now() + 3s;
    while (finishedStatus.load(std::memory_order_acquire) < 0 && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(20ms);
    }
    EXPECT_EQ(finishedStatus.load(std::memory_order_acquire), 0) << "Operation1.Finished should report Ok (0)";

    {
        std::lock_guard lock(orderMutex);
        ASSERT_EQ(arrivalOrder.size(), 3u) << "expected 2 Group signals + 1 Result, in that order";
        EXPECT_EQ(arrivalOrder[0], "group:personal");
        EXPECT_EQ(arrivalOrder[1], "group:address");
        EXPECT_EQ(arrivalOrder[2], "result");
    }

    client->leaveEventLoop();
    prompterBus->leaveEventLoop();
    agentBus->leaveEventLoop();
}

namespace {

// Phase and Status of the operation at @p opPath, read through @p bus.
std::pair<std::uint32_t, std::uint32_t> phaseAndStatus(sdbus::IConnection& bus, const char* service,
                                                       const sdbus::ObjectPath& opPath)
{
    auto proxy = sdbus::createProxy(bus, sdbus::ServiceName{service}, opPath);
    sdbus::Variant phase;
    sdbus::Variant status;
    proxy->callMethod("Get")
        .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.Properties"})
        .withArguments(std::string{kOperation1Iface}, std::string{"Phase"})
        .storeResultsTo(phase);
    proxy->callMethod("Get")
        .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.Properties"})
        .withArguments(std::string{kOperation1Iface}, std::string{"Status"})
        .storeResultsTo(status);
    return {phase.get<std::uint32_t>(), status.get<std::uint32_t>()};
}

// Polls until the operation is Done or @p budget runs out; returns the last reading.
std::pair<std::uint32_t, std::uint32_t> waitForDone(sdbus::IConnection& bus, const char* service,
                                                    const sdbus::ObjectPath& opPath, std::chrono::milliseconds budget)
{
    const auto deadline = std::chrono::steady_clock::now() + budget;
    auto reading = phaseAndStatus(bus, service, opPath);
    while (reading.first != static_cast<std::uint32_t>(OperationPhase::Done) &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(20ms);
        reading = phaseAndStatus(bus, service, opPath);
    }
    return reading;
}

void callCancel(sdbus::IConnection& bus, const char* service, const sdbus::ObjectPath& opPath)
{
    auto proxy = sdbus::createProxy(bus, sdbus::ServiceName{service}, opPath);
    proxy->callMethod("Cancel").onInterface(sdbus::InterfaceName{kOperation1Iface});
}

// Polls until the operation reaches @p phase or @p budget runs out; true once it
// has. Used to time a cancel against a read that is already on the card instead
// of guessing how long the worker takes to get there.
bool waitForPhase(sdbus::IConnection& bus, const char* service, const sdbus::ObjectPath& opPath, OperationPhase phase,
                  std::chrono::milliseconds budget)
{
    const auto deadline = std::chrono::steady_clock::now() + budget;
    while (phaseAndStatus(bus, service, opPath).first != static_cast<std::uint32_t>(phase)) {
        if (std::chrono::steady_clock::now() >= deadline) {
            return false;
        }
        std::this_thread::sleep_for(5ms);
    }
    return true;
}

} // namespace

TEST(CardOperationsIntegration, ClientDisconnectCancelsInflightOp)
{
    std::shared_ptr<sdbus::IConnection> agentBus = sdbus::createSessionBusConnection();
    ASSERT_NE(agentBus, nullptr);
    agentBus->requestName(sdbus::ServiceName{kAgentServiceCancel});

    auto prompterBus = sdbus::createSessionBusConnection();
    ASSERT_NE(prompterBus, nullptr);
    prompterBus->requestName(sdbus::ServiceName{kPrompterServiceCancel});
    FakePrompterService prompterHost(*prompterBus, sdbus::ObjectPath{kPrompterObject});

    agentBus->enterEventLoopAsync();
    prompterBus->enterEventLoopAsync();

    auto prompterClient = std::make_shared<PrompterClient>(kPrompterServiceCancel, kPrompterObject);
    auto reader = std::make_shared<CancellableReader>(); // blocks on the token, honours cancel
    ReadHost host{prompterClient, reader};

    // The client-disconnect watch now lives in the BusExporter:
    // its ctor installs the org.freedesktop.DBus NameOwnerChanged proxy on the
    // agent bus, and each unique-name drop (empty new-owner) fires the registered
    // handlers. We wire the op auto-cancel handler exactly as AgentService does, so
    // this test drives the real production path end to end (bus drop -> proxy ->
    // handler -> dispatchClientDisconnect -> cancel). Only the transport wire (the
    // NameOwnerChanged watch) is needed here; the CardObject is built directly.
    ObjectRegistry registry;
    BusExporter exporter(*agentBus, registry);
    exporter.onClientDisconnect(
        [&host](CallerToken caller) { host.core.operationManager().dispatchClientDisconnect(caller); });

    constexpr std::uint32_t kIdentityBit =
        static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::IdentityData);
    CardObject card(*agentBus, sdbus::ObjectPath{kCardPath}, kIdentityBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, cardDeps());

    auto client = sdbus::createSessionBusConnection();
    ASSERT_NE(client, nullptr);
    client->enterEventLoopAsync();

    auto cardProxy = sdbus::createProxy(*client, sdbus::ServiceName{kAgentServiceCancel}, sdbus::ObjectPath{kCardPath});
    sdbus::ObjectPath opPath;
    cardProxy->callMethod("ReadIdentity").onInterface(sdbus::InterfaceName{kCard1Iface}).storeResultsTo(opPath);
    ASSERT_FALSE(std::string{opPath}.empty());

    // Production CardObject::ReadIdentity has already called
    // OperationManager::recordSender() with the client's unique name --
    // captured automatically via getCurrentlyProcessedMessage(). No
    // test-side simulation here; that is the contract under test.

    // Wait until the read is on the card, so the cancel hits it mid-flight
    // rather than as a pre-flight bypass.
    ASSERT_TRUE(waitForPhase(*client, kAgentServiceCancel, opPath, OperationPhase::Reading, 1500ms));

    // Drop the client connection -- bus dispatches NameOwnerChanged on
    // agentBus with empty new-owner for the client's unique name. The
    // agent's listener picks it up and triggers cancel, which trips
    // the CancellableReader's cancel poll.
    client.reset();

    // Allow time for: NameOwnerChanged dispatch + cancel propagation +
    // CancellableReader exit + IdentityReadFlow tail + finish() +
    // OperationManager's cleanup-grace queue. The op object stays
    // exported for 5 s post-finish, so a property Get within ~1 s of the
    // disconnect lands while it is still on the bus.
    std::this_thread::sleep_for(1500ms);

    // Verify the op transitioned to Done -- Properties.Get on Phase via a
    // fresh client connection.
    auto checker = sdbus::createSessionBusConnection();
    ASSERT_NE(checker, nullptr);
    checker->enterEventLoopAsync();
    auto opProxy = sdbus::createProxy(*checker, sdbus::ServiceName{kAgentServiceCancel}, opPath);
    sdbus::Variant phase;
    opProxy->callMethod("Get")
        .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.Properties"})
        .withArguments(std::string{kOperation1Iface}, std::string{"Phase"})
        .storeResultsTo(phase);
    EXPECT_EQ(phase.get<std::uint32_t>(), static_cast<std::uint32_t>(OperationPhase::Done))
        << "expected OperationPhase::Done (7) after disconnect-driven cancel";

    checker->leaveEventLoop();
    prompterBus->leaveEventLoop();
    agentBus->leaveEventLoop();
}

// Operation1.Cancel from the client that launched a read ends it: the read's
// cancel token trips, so the operation finishes Cancelled well inside the 5 s
// the reader would otherwise wait for the card.
TEST(CardOperationsIntegration, CancelFromTheLaunchingClientEndsInflightOp)
{
    std::shared_ptr<sdbus::IConnection> agentBus = sdbus::createSessionBusConnection();
    ASSERT_NE(agentBus, nullptr);
    agentBus->requestName(sdbus::ServiceName{kAgentServiceClientCancel});
    auto prompterBus = sdbus::createSessionBusConnection();
    ASSERT_NE(prompterBus, nullptr);
    prompterBus->requestName(sdbus::ServiceName{kPrompterServiceClientCancel});
    FakePrompterService prompterHost(*prompterBus, sdbus::ObjectPath{kPrompterObject});
    agentBus->enterEventLoopAsync();
    prompterBus->enterEventLoopAsync();

    auto prompterClient = std::make_shared<PrompterClient>(kPrompterServiceClientCancel, kPrompterObject);
    ReadHost host{prompterClient, std::make_shared<CancellableReader>()};
    constexpr std::uint32_t kIdentityBit =
        static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::IdentityData);
    CardObject card(*agentBus, sdbus::ObjectPath{kCardPath}, kIdentityBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, cardDeps());

    auto client = sdbus::createSessionBusConnection();
    ASSERT_NE(client, nullptr);
    client->enterEventLoopAsync();
    auto cardProxy =
        sdbus::createProxy(*client, sdbus::ServiceName{kAgentServiceClientCancel}, sdbus::ObjectPath{kCardPath});
    sdbus::ObjectPath opPath;
    cardProxy->callMethod("ReadIdentity").onInterface(sdbus::InterfaceName{kCard1Iface}).storeResultsTo(opPath);
    ASSERT_FALSE(std::string{opPath}.empty());

    ASSERT_TRUE(waitForPhase(*client, kAgentServiceClientCancel, opPath, OperationPhase::Reading, 1500ms));
    callCancel(*client, kAgentServiceClientCancel, opPath);

    const auto [phase, status] = waitForDone(*client, kAgentServiceClientCancel, opPath, 1500ms);
    EXPECT_EQ(phase, static_cast<std::uint32_t>(OperationPhase::Done))
        << "Operation1.Cancel from the launching client did not end the read";
    EXPECT_EQ(status, static_cast<std::uint32_t>(OperationStatus::Cancelled));

    client->leaveEventLoop();
    prompterBus->leaveEventLoop();
    agentBus->leaveEventLoop();
}

// Operation paths are sequential, so any client can name another's operation.
// A Cancel from a client that did not launch the read leaves it running; the
// launching client can still end it.
TEST(CardOperationsIntegration, CancelFromAnotherClientLeavesTheOpRunning)
{
    std::shared_ptr<sdbus::IConnection> agentBus = sdbus::createSessionBusConnection();
    ASSERT_NE(agentBus, nullptr);
    agentBus->requestName(sdbus::ServiceName{kAgentServiceForeignCancel});
    auto prompterBus = sdbus::createSessionBusConnection();
    ASSERT_NE(prompterBus, nullptr);
    prompterBus->requestName(sdbus::ServiceName{kPrompterServiceForeignCancel});
    FakePrompterService prompterHost(*prompterBus, sdbus::ObjectPath{kPrompterObject});
    agentBus->enterEventLoopAsync();
    prompterBus->enterEventLoopAsync();

    auto prompterClient = std::make_shared<PrompterClient>(kPrompterServiceForeignCancel, kPrompterObject);
    ReadHost host{prompterClient, std::make_shared<CancellableReader>()};
    constexpr std::uint32_t kIdentityBit =
        static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::IdentityData);
    CardObject card(*agentBus, sdbus::ObjectPath{kCardPath}, kIdentityBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, cardDeps());

    auto owner = sdbus::createSessionBusConnection();
    ASSERT_NE(owner, nullptr);
    owner->enterEventLoopAsync();
    auto other = sdbus::createSessionBusConnection();
    ASSERT_NE(other, nullptr);
    other->enterEventLoopAsync();
    auto cardProxy =
        sdbus::createProxy(*owner, sdbus::ServiceName{kAgentServiceForeignCancel}, sdbus::ObjectPath{kCardPath});
    sdbus::ObjectPath opPath;
    cardProxy->callMethod("ReadIdentity").onInterface(sdbus::InterfaceName{kCard1Iface}).storeResultsTo(opPath);
    ASSERT_FALSE(std::string{opPath}.empty());

    ASSERT_TRUE(waitForPhase(*owner, kAgentServiceForeignCancel, opPath, OperationPhase::Reading, 1500ms));
    callCancel(*other, kAgentServiceForeignCancel, opPath); // answered like any Cancel, and ignored

    std::this_thread::sleep_for(500ms);
    EXPECT_NE(phaseAndStatus(*other, kAgentServiceForeignCancel, opPath).first,
              static_cast<std::uint32_t>(OperationPhase::Done))
        << "a client that did not launch the read cancelled it";

    callCancel(*owner, kAgentServiceForeignCancel, opPath);
    const auto [phase, status] = waitForDone(*owner, kAgentServiceForeignCancel, opPath, 1500ms);
    EXPECT_EQ(phase, static_cast<std::uint32_t>(OperationPhase::Done));
    EXPECT_EQ(status, static_cast<std::uint32_t>(OperationStatus::Cancelled));

    other->leaveEventLoop();
    owner->leaveEventLoop();
    prompterBus->leaveEventLoop();
    agentBus->leaveEventLoop();
}

// ---------------------------------------------------------------------------
// The deferred-async PKCS#11 worker hop (OperationManager::enqueueOnReaderWorker
// — used by Login/SignRaw/Decrypt/CertDer/PublicKey) MUST thread the real PC/SC
// reader name through to workerFor -> the per-reader CardSessionHolder. A
// regression here (an empty name) makes the CACHED holder open
// CardSession::open("") and fail every op on a first-touch sign/login, poisoning
// the reader; the read paths (enqueue*) thread deps.readerName, so the
// divergence would be sign-first-only.
//
// enqueueOnReaderWorker requires the production-bus ctor (it throws when !m_bus),
// so the bus-less OperationManagerTest cannot reach it — this lives here, under
// dbus-run-session, with a name-recording SessionFactory.
// ---------------------------------------------------------------------------
TEST(CardOperationsIntegration, EnqueueOnReaderWorkerBuildsHolderWithRealReaderName)
{
    auto agentBus = sdbus::createSessionBusConnection();
    ASSERT_NE(agentBus, nullptr) << "run under dbus-run-session";
    agentBus->enterEventLoopAsync();

    OperationManager mgr(nullptr); // production (cleanup-grace) mode; no resolver

    // Capture the reader name the per-reader holder opens with (production opens
    // CardSession::open(readerName); the bug opened CardSession::open("")).
    auto recorded = std::make_shared<std::string>("<<factory-not-called>>");
    mgr.setSessionFactoryForTest(
        [recorded](const std::string& r)
            -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
            *recorded = r;
            return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
        });

    // Drive the worker hop as the FIRST op on this reader, so workerFor CREATES
    // the holder here (the only moment readerName is consumed). enqueue is async,
    // so poll for the worker thread to run the probe before asserting.
    constexpr const char* kRealReaderName = "Gemalto PC Twin Reader (69988A87) 00 00";
    auto acquired = std::make_shared<std::atomic<bool>>(false);
    const bool queued = mgr.enqueueOnReaderWorker(ObjectId{1}, kRealReaderName, [acquired](CardSessionHolder& holder) {
        acquired->store(holder.acquire().has_value());
    });
    ASSERT_TRUE(queued) << "enqueueOnReaderWorker should accept the first op on the reader";

    for (int i = 0; i < 200 && !acquired->load(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }

    EXPECT_TRUE(acquired->load()) << "holder.acquire() should succeed against the detached fake session";
    EXPECT_EQ(*recorded, kRealReaderName)
        << "enqueueOnReaderWorker must build the per-reader CardSessionHolder with the REAL reader name, never an "
           "empty string (an empty name fails CardSession::open and poisons a first-touch SignRaw/Login)";

    agentBus->leaveEventLoop();
}

namespace {
constexpr const char* kAgentServiceLoad = "org.librescrs.Agent.Test.E2E.Load";
constexpr const char* kPrompterServiceLoad = "org.librescrs.Prompter1.Test.E2E.Load";

// Near-instant reader: no sleep, so each ReadIdentity finishes microseconds after
// the worker picks it up and lands in the 5 s cleanup-grace queue. A sustained
// burst therefore keeps the cleanup-grace thread DESTROYING expired ops (each
// destructor unregisters its Operation1 adaptor from the bus) WHILE the dispatch
// thread is enqueuing fresh ops — the exact overlap that exposes the bus<->agent
// lock-order inversion if cleanupLoop holds m_pathMutex/m_finishedMutex across the
// adaptor's Object::unregister.
class InstantReader final : public CardReader
{
public:
    ReadOutcome read(LibreSCRS::SmartCard::CardSession&, const CandidateList&, LibreSCRS::CancelToken,
                     GroupReadCallback = {}) override
    {
        CardReadSnapshot snap;
        snap.cardType = "fake-card";
        return ReadOutcome{ReadOutcome::Status::Ok, std::move(snap), ""};
    }
    GroupSnapshot readTokenInfo(LibreSCRS::SmartCard::CardSession&, const CandidateList&,
                                LibreSCRS::CancelToken) override
    {
        return {};
    }
};
} // namespace

// Regression for the sustained-load dispatch-thread wedge (lock-order inversion
// between the sd_bus connection mutex and m_pathMutex). cleanupLoop used to
// destroy each expired op — running its Operation1 adaptor's Object::unregister,
// which takes the sd_bus connection mutex — WHILE holding m_finishedMutex +
// m_pathMutex. The single bus dispatch thread holds the connection mutex across
// every method-call slot and, inside ReadIdentity -> enqueueIdentity, blocks on
// m_pathMutex to publish the new op. Under sustained load the two orderings cross
// and the whole agent deadlocks (D-Bus goes unresponsive, SIGTERM is ignored).
//
// This test drives a sustained ReadIdentity burst for longer than the 5 s grace
// so the cleanup-grace destruction overlaps live enqueues, then asserts the bus
// is STILL responsive (a fresh method call returns within a tight deadline). If
// the inversion regressed, the dispatch thread wedges and this final call hangs
// past the gtest timeout.
TEST(CardOperationsIntegration, SustainedReadLoadKeepsDispatchThreadResponsive)
{
    std::shared_ptr<sdbus::IConnection> agentBus = sdbus::createSessionBusConnection();
    ASSERT_NE(agentBus, nullptr) << "run under dbus-run-session";
    agentBus->requestName(sdbus::ServiceName{kAgentServiceLoad});

    auto prompterBus = sdbus::createSessionBusConnection();
    ASSERT_NE(prompterBus, nullptr);
    prompterBus->requestName(sdbus::ServiceName{kPrompterServiceLoad});
    FakePrompterService prompterHost(*prompterBus, sdbus::ObjectPath{kPrompterObject});

    agentBus->enterEventLoopAsync();
    prompterBus->enterEventLoopAsync();

    auto prompterClient = std::make_shared<PrompterClient>(kPrompterServiceLoad, kPrompterObject);
    auto reader = std::make_shared<InstantReader>();
    ReadHost host{prompterClient, reader};
    // This test asserts dispatch-thread responsiveness under sustained load, not
    // disconnect-cancel, so no client-disconnect watch is wired.

    constexpr std::uint32_t kIdentityBit =
        static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::IdentityData);
    CardObject card(*agentBus, sdbus::ObjectPath{kCardPath}, kIdentityBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, cardDeps());

    auto client = sdbus::createSessionBusConnection();
    ASSERT_NE(client, nullptr);
    client->enterEventLoopAsync();
    auto cardProxy = sdbus::createProxy(*client, sdbus::ServiceName{kAgentServiceLoad}, sdbus::ObjectPath{kCardPath});

    // One ReadIdentity round-trip. Returns:
    //   true   = the dispatch thread answered (either an op path, or the BENIGN,
    //            by-design RateLimited backpressure when the per-reader backlog is
    //            momentarily full — both prove the bus is alive).
    //   false  = a connection/timeout error, i.e. the dispatch thread is WEDGED.
    constexpr const char* kRateLimited = "org.librescrs.Agent.Error.RateLimited";
    auto pokeDispatch = [&]() -> bool {
        try {
            sdbus::ObjectPath p;
            cardProxy->callMethod("ReadIdentity").onInterface(sdbus::InterfaceName{kCard1Iface}).storeResultsTo(p);
            return true;
        } catch (const sdbus::Error& e) {
            // RateLimited is the backpressure cap doing its job (the dispatch
            // thread replied synchronously) — NOT a wedge. Anything else
            // (Error.Timeout / NoReply / Disconnected) is the wedge signature.
            return e.getName() == kRateLimited;
        }
    };

    // Drive ReadIdentity for > the 5 s cleanup grace so expired-op destruction
    // (adaptor unregister) overlaps live enqueues. A tiny pace keeps the single
    // worker draining (so the backlog cap is not permanently saturated) while
    // still sustaining heavy concurrent enqueue/cleanup pressure on m_pathMutex.
    const auto loadDeadline = std::chrono::steady_clock::now() + 6500ms;
    std::uint64_t issued = 0;
    while (std::chrono::steady_clock::now() < loadDeadline) {
        ASSERT_TRUE(pokeDispatch()) << "dispatch thread wedged after " << issued
                                    << " reads (bus<->m_pathMutex lock-order inversion regressed)";
        ++issued;
        std::this_thread::sleep_for(2ms);
    }
    EXPECT_GT(issued, 50u) << "expected a sustained burst of reads across the cleanup grace window";

    // The decisive assertion: AFTER the sustained load, the dispatch thread must
    // still answer promptly. A wedged agent (the bug) leaves this hanging until
    // the sdbus call timeout; a healthy agent returns within milliseconds. Allow a
    // brief settle for any transient backlog-full to clear.
    bool responsive = false;
    const auto settleDeadline = std::chrono::steady_clock::now() + 2s;
    while (!responsive && std::chrono::steady_clock::now() < settleDeadline) {
        responsive = pokeDispatch();
        if (!responsive) {
            std::this_thread::sleep_for(20ms);
        }
    }
    EXPECT_TRUE(responsive) << "D-Bus must stay RESPONSIVE after the sustained read flood (no dispatch-thread wedge)";

    client->leaveEventLoop();
    prompterBus->leaveEventLoop();
    agentBus->leaveEventLoop();
}

// ---------------------------------------------------------------------------
// A standing credential window must not take the bus dispatch thread with it.
//
// A prompt is answered at HUMAN speed, so the per-reader worker sits inside
// Prompter1.RequestSecret for as long as the window stands -- up to the ten
// minute interactive budget. For that whole time the agent still has to serve
// everyone else: property reads and the ObjectManager roster must be answered
// from state the dispatch thread already holds, never queued behind the flow
// that is waiting on a human. When they are not, one unanswered dialog takes
// the agent off the bus: clients time out, their rosters come back empty, and
// nothing on any other reader can be started.
//
// The prompt here is raised straight from the reader double rather than through
// the middleware's activation callback -- what the case pins is the DISPATCH
// THREAD while a real Prompter1.RequestSecret is outstanding on a real bus, and
// which layer issued it does not change that. The prompter never answers, which
// is exactly what a window on screen with nobody typing looks like.
// ---------------------------------------------------------------------------
namespace {

constexpr const char* kAgentServicePrompted = "org.librescrs.Agent.Test.E2E.Prompted";
constexpr const char* kPrompterServicePrompted = "org.librescrs.Prompter1.Test.E2E.Prompted";

// Prompter host that raises the window and never answers: it parks the
// asynchronous reply and only completes it when the test releases it. That is
// the whole point -- a mock that answers immediately never puts a worker in the
// state this case is about.
class HoldingPrompterService final : public sdbus::AdaptorInterfaces<org::librescrs::Prompter1_adaptor>
{
public:
    HoldingPrompterService(sdbus::IConnection& connection, sdbus::ObjectPath path)
        : AdaptorInterfaces(connection, std::move(path))
    {
        registerAdaptor();
    }
    ~HoldingPrompterService()
    {
        release();
        unregisterAdaptor();
    }

    HoldingPrompterService(const HoldingPrompterService&) = delete;
    HoldingPrompterService& operator=(const HoldingPrompterService&) = delete;
    HoldingPrompterService(HoldingPrompterService&&) = delete;
    HoldingPrompterService& operator=(HoldingPrompterService&&) = delete;

    [[nodiscard]] bool windowStands() const noexcept
    {
        return m_standing.load(std::memory_order_acquire);
    }

    // Close the window the way a dismissal does, so the blocked worker returns
    // and the suite can tear down without a wedged thread.
    void release()
    {
        std::optional<sdbus::Result<std::string, sdbus::UnixFd, std::string>> pending;
        {
            const std::lock_guard lock{m_mutex};
            pending.swap(m_pending);
        }
        if (pending.has_value()) {
            m_standing.store(false, std::memory_order_release);
            pending->returnResults(std::string{LibreLinux::PrompterWire::replyStatusToken(
                                       LibreLinux::PrompterWire::PromptReplyStatus::Cancelled)},
                                   sdbus::UnixFd{makeSealedMemfd(""), sdbus::adopt_fd}, std::string{});
        }
    }

private:
    void RequestSecret(sdbus::Result<std::string, sdbus::UnixFd, std::string>&& result, std::string /*kind*/,
                       std::map<std::string, sdbus::Variant> /*options*/) override
    {
        const std::lock_guard lock{m_mutex};
        m_pending.emplace(std::move(result));
        m_standing.store(true, std::memory_order_release);
    }

    void RequestSecrets(sdbus::Result<std::string, sdbus::UnixFd, sdbus::UnixFd, std::string>&& result,
                        std::string /*kind*/, std::map<std::string, sdbus::Variant> /*options*/) override
    {
        result.returnResults(std::string{LibreLinux::PrompterWire::replyStatusToken(
                                 LibreLinux::PrompterWire::PromptReplyStatus::Cancelled)},
                             sdbus::UnixFd{makeSealedMemfd(""), sdbus::adopt_fd},
                             sdbus::UnixFd{makeSealedMemfd(""), sdbus::adopt_fd}, std::string{});
    }

    // This double shows no notice: "error", as a prompter that cannot.
    void ShowNotice(sdbus::Result<std::string>&& result, std::string, std::map<std::string, sdbus::Variant>) override
    {
        result.returnResults(std::string{
            LibreLinux::PrompterWire::replyStatusToken(LibreLinux::PrompterWire::PromptReplyStatus::Error)});
    }
    void Reset() override {}

    uint32_t ProtocolVersion() override
    {
        return LibreLinux::PrompterWire::kProtocolVersion;
    }

    void Cancel(const std::string& /*promptId*/) override {}

    mutable std::mutex m_mutex;
    std::optional<sdbus::Result<std::string, sdbus::UnixFd, std::string>> m_pending;
    std::atomic<bool> m_standing{false};
};

// Reader double that asks for a CAN through the real PrompterClient, on the
// per-reader worker thread, the way a pre-read authentication does.
class PromptingReader final : public CardReader
{
public:
    explicit PromptingReader(PrompterClientBase& prompter) : m_prompter(prompter) {}

    ReadOutcome read(LibreSCRS::SmartCard::CardSession&, const CandidateList&, LibreSCRS::CancelToken,
                     GroupReadCallback = {}) override
    {
        static_cast<void>(m_prompter.requestCan(PromptOptions{}));
        return ReadOutcome{ReadOutcome::Status::Cancelled, std::nullopt, "cancelled"};
    }
    GroupSnapshot readTokenInfo(LibreSCRS::SmartCard::CardSession&, const CandidateList&,
                                LibreSCRS::CancelToken) override
    {
        return {};
    }

private:
    PrompterClientBase& m_prompter;
};

} // namespace

TEST(CardOperationsIntegration, CredentialPromptDoesNotStallDispatchThread)
{
    std::shared_ptr<sdbus::IConnection> agentBus = sdbus::createSessionBusConnection();
    ASSERT_NE(agentBus, nullptr) << "run under dbus-run-session";
    agentBus->requestName(sdbus::ServiceName{kAgentServicePrompted});

    auto prompterBus = sdbus::createSessionBusConnection();
    ASSERT_NE(prompterBus, nullptr);
    prompterBus->requestName(sdbus::ServiceName{kPrompterServicePrompted});
    HoldingPrompterService prompterHost(*prompterBus, sdbus::ObjectPath{kPrompterObject});

    agentBus->enterEventLoopAsync();
    prompterBus->enterEventLoopAsync();

    auto prompterClient = std::make_shared<PrompterClient>(kPrompterServicePrompted, kPrompterObject);
    auto reader = std::make_shared<PromptingReader>(*prompterClient);
    ReadHost host{prompterClient, reader};

    constexpr std::uint32_t kIdentityBit =
        static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::IdentityData);
    CardObject card(*agentBus, sdbus::ObjectPath{kCardPath}, kIdentityBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, cardDeps());

    auto client = sdbus::createSessionBusConnection();
    ASSERT_NE(client, nullptr);
    client->enterEventLoopAsync();
    auto cardProxy =
        sdbus::createProxy(*client, sdbus::ServiceName{kAgentServicePrompted}, sdbus::ObjectPath{kCardPath});

    // Every call in this case carries an explicit budget, this one included: a
    // dispatch thread that raised the window itself would otherwise leave the
    // suite hanging on the D-Bus default instead of saying what went wrong.
    constexpr auto kAnswerBudget = 3s;
    constexpr auto kAnswerBudgetUs = std::chrono::duration_cast<std::chrono::microseconds>(kAnswerBudget);
    sdbus::ObjectPath opPath;
    try {
        cardProxy->callMethod("ReadIdentity")
            .onInterface(sdbus::InterfaceName{kCard1Iface})
            .withTimeout(kAnswerBudgetUs)
            .storeResultsTo(opPath);
    } catch (const sdbus::Error& e) {
        FAIL() << "ReadIdentity did not return the operation path promptly, so the dispatch thread is raising the "
                  "window itself instead of handing it to the per-reader worker: "
               << e.getName() << ": " << e.getMessage();
    }
    EXPECT_FALSE(opPath.empty());

    const auto raised = std::chrono::steady_clock::now() + 5s;
    while (!prompterHost.windowStands() && std::chrono::steady_clock::now() < raised) {
        std::this_thread::sleep_for(10ms);
    }
    ASSERT_TRUE(prompterHost.windowStands()) << "the read never reached the prompter, so nothing is being held";

    // The decisive assertions, taken WHILE the window stands. The budget is far
    // shorter than the interactive one the worker is sitting on: a dispatch
    // thread waiting behind that fails here instead of answering.
    try {
        sdbus::Variant caps;
        cardProxy->callMethod("Get")
            .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.Properties"})
            .withTimeout(kAnswerBudgetUs)
            .withArguments(std::string{kCard1Iface}, std::string{"Capabilities"})
            .storeResultsTo(caps);
        EXPECT_EQ(caps.get<std::uint32_t>(), kIdentityBit);
    } catch (const sdbus::Error& e) {
        ADD_FAILURE() << "Card1 property read did not answer while a credential window stood: " << e.getName() << ": "
                      << e.getMessage();
    }
    try {
        std::map<std::string, sdbus::Variant> all;
        cardProxy->callMethod("GetAll")
            .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.Properties"})
            .withTimeout(kAnswerBudgetUs)
            .withArguments(std::string{kCard1Iface})
            .storeResultsTo(all);
        EXPECT_TRUE(all.contains("Capabilities"));
    } catch (const sdbus::Error& e) {
        ADD_FAILURE() << "the Card1 property snapshot did not answer while a credential window stood: " << e.getName()
                      << ": " << e.getMessage();
    }
    try {
        sdbus::Variant probe;
        cardProxy->callMethod("Get")
            .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.Properties"})
            .withTimeout(kAnswerBudgetUs)
            .withArguments(std::string{kCard1Iface}, std::string{"Reader"})
            .storeResultsTo(probe);
        EXPECT_EQ(probe.get<sdbus::ObjectPath>(), sdbus::ObjectPath{kReaderPath});
    } catch (const sdbus::Error& e) {
        ADD_FAILURE() << "a second read behind the first did not answer while a credential window stood: "
                      << e.getName() << ": " << e.getMessage();
    }

    // Dismiss so the blocked worker returns and teardown is not left joining a
    // thread that is still inside the prompter call.
    prompterHost.release();
    const auto settled = std::chrono::steady_clock::now() + 5s;
    while (prompterHost.windowStands() && std::chrono::steady_clock::now() < settled) {
        std::this_thread::sleep_for(10ms);
    }

    client->leaveEventLoop();
    prompterBus->leaveEventLoop();
    agentBus->leaveEventLoop();
}

// ---------------------------------------------------------------------------
// Card1.PreReadAuthMethod is resolved on the per-reader worker-held session
// (the sole CardSession opener) and published on the EVENT-LOOP thread.
//
// PresenceModel exports a card with the pending "None" token (pre-read auth
// needs a live session, which only the worker may touch). BusExporter::onAdd
// then enqueues a worker hop that computes preReadAuth() on the held session and
// marshals the result back onto the loop thread (EventLoopPoster) to update the
// live CardObject + emit PropertiesChanged. This drives the full path over a real
// bus attached to a user sd-event loop (the production topology) and asserts:
//   * Card1.PreReadAuthMethod becomes "Can" shortly after insert, and
//   * NO transient CardSession::open happened on the monitor thread (the
//     resolver's probe seams were never reached).
// ---------------------------------------------------------------------------
namespace {

constexpr const char* kAgentServicePreRead = "org.librescrs.Agent.Test.E2E.PreReadAuth";

// CardPlugin double: IdentityData-capable, reports Can as its pre-read auth.
class CanStubPlugin final : public LibreSCRS::Plugin::CardPlugin
{
public:
    CanStubPlugin()
    {
        setIdentity("can-stub", 0);
    }
    LibreSCRS::Plugin::CardCapabilities capabilities() const override
    {
        return LibreSCRS::Plugin::CardCapabilities::IdentityData;
    }
    std::span<const LibreSCRS::Plugin::Atr> supportedAtrs() const noexcept override
    {
        return {};
    }
    LibreSCRS::Auth::PreReadAuthMethod preReadAuth(LibreSCRS::SmartCard::CardSession& /*session*/) const override
    {
        return LibreSCRS::Auth::PreReadAuthMethod::Can;
    }

protected:
    LibreSCRS::Plugin::ReadResult doReadCard(LibreSCRS::SmartCard::CardSession& /*session*/,
                                             GroupCallback /*onGroup*/) const override
    {
        return LibreSCRS::Plugin::ReadResult::communicationError(LibreSCRS::Auth::ErrorKeys::genericComm());
    }
};

// Resolver: ATR-only capabilities (no session) + held-session candidates (the
// Can plugin). No transient session-opening seam remains, so the monitor
// thread cannot open a transient CardSession; pre-read auth is resolved on the
// worker via resolveCandidates on the held session.
class CanResolver final : public CapabilityResolver
{
public:
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>
    resolvePlugin(std::span<const std::uint8_t> atr) const noexcept override
    {
        if (atr.empty()) {
            return nullptr;
        }
        return std::make_shared<CanStubPlugin>();
    }
    std::vector<std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>>
    resolveCandidates(std::span<const std::uint8_t>, LibreSCRS::SmartCard::CardSession&) override
    {
        return {std::make_shared<CanStubPlugin>()};
    }
};

class NopPrompter final : public PrompterClientBase
{
public:
    PromptResult requestPin(const PromptOptions&) override
    {
        return {};
    }
    PromptResult requestCan(const PromptOptions&) override
    {
        return {};
    }
    PromptResult requestMrz(const PromptOptions&) override
    {
        return {};
    }
};

} // namespace

TEST(CardOperationsIntegration, PreReadAuthResolvedOnWorkerAndPublishedOnLoop)
{
    std::shared_ptr<sdbus::IConnection> serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr) << "run under dbus-run-session";
    serverConn->requestName(sdbus::ServiceName{kAgentServicePreRead});

    // Drive the server connection via a USER sd-event loop (attachSdEventLoop +
    // sd_event_loop) — the production topology — so the worker->loop marshal posts
    // the Card1 update onto the same loop that dispatches the property getters.
    sd_event* ev = nullptr;
    ASSERT_GE(sd_event_new(&ev), 0);
    serverConn->attachSdEventLoop(ev);

    {
        // Declared FIRST so its shared_ptr is dropped LAST (after the OperationManager
        // joins its workers and after the exporter), matching the production
        // declaration-order discipline. The transport + resolver sinks shared-own the
        // poster, so the underlying object outlives every worker that might post to it.
        auto poster = std::make_shared<EventLoopPoster>(ev);

        CanResolver resolver;
        ObjectRegistry registry;
        PresenceModel model(registry, resolver);
        auto prompter = std::make_shared<NopPrompter>();
        AllowAllAuthorizer authz;
        AgentCore core = Testing::makeTestCore("prereadauth-e2e", resolver, authz, prompter);

        // Production ctor + the resolver so the per-reader holder resolves the
        // Can candidate; the detached fake session stands in for PC/SC.
        core.operationManager().setSessionFactoryForTest(fakeSessionFactory());

        BusExporter exporter(*serverConn, registry);
        exporter.attachLoopPoster(poster);
        // The frontend exports the card resolving + enqueues the worker resolve,
        // then ends the resolution on the loop thread when the resolve lands.
        AgentFrontend frontend(exporter, serverConn, core, "test");

        // onCardInserted fires materialization synchronously: it exports the card
        // resolving AND enqueues the worker pre-read-auth resolve.
        model.onReaderAdded("R0");
        model.onCardInserted("R0", {0x3B, 0x01});

        // Now start pumping the server loop: it dispatches client property reads
        // AND drains the worker's marshaled Card1 update. sd-event objects are
        // single-thread-affine, so the loop is driven (and only ever touched) on
        // THIS thread via a bounded sd_event_run tick; the main thread requests
        // shutdown with an atomic instead of a cross-thread sd_event_exit (which
        // cannot safely wake a loop owned by another thread).
        std::atomic<bool> stopLoop{false};
        std::jthread loopThread([ev, &stopLoop] {
            while (!stopLoop.load(std::memory_order_acquire)) {
                sd_event_run(ev, 50'000); // 50 ms tick
            }
        });

        auto client = sdbus::createSessionBusConnection();
        ASSERT_NE(client, nullptr);
        client->enterEventLoopAsync();
        auto cardProxy =
            sdbus::createProxy(*client, sdbus::ServiceName{kAgentServicePreRead}, sdbus::ObjectPath{kCardPath});

        std::string method = "<unset>";
        const auto deadline = std::chrono::steady_clock::now() + 3s;
        while (std::chrono::steady_clock::now() < deadline) {
            // The card is published at presence with PreReadAuthMethod "" and gets
            // "Can" once the worker resolves it on the held session; retry until
            // then (and tolerate a Get that lands before the export).
            try {
                sdbus::Variant v;
                cardProxy->callMethod("Get")
                    .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.Properties"})
                    .withArguments(std::string{kCard1Iface}, std::string{"PreReadAuthMethod"})
                    .storeResultsTo(v);
                method = v.get<std::string>();
            } catch (const sdbus::Error&) {
                method = "<unexported>";
            }
            if (method == "Can") {
                break;
            }
            std::this_thread::sleep_for(20ms);
        }

        EXPECT_EQ(method, "Can") << "the worker-resolved pre-read auth must be published on Card1.PreReadAuthMethod";

        client->leaveEventLoop();
        stopLoop.store(true, std::memory_order_release);
        loopThread.join();
        serverConn->detachSdEventLoop();
        // Inner-scope locals destruct here (reverse decl order): frontend, then
        // exporter, then core (joins its workers), then ... then poster.
    }
    sd_event_unref(ev);
}

// ---------------------------------------------------------------------------
// A card whose plugin family ships an EMPTY ATR table (eMRTD / health / pkcs15 /
// opensc / eu-vrc) is identified ONLY by the AID probe on an OPEN session:
// resolvePlugin(atr) returns nullptr, so an ATR-only capability resolution
// publishes Capabilities=0 and the fail-closed CardObject gate then refuses
// EVERY operation (ReadIdentity / GetPhoto / ReadCertificates / Sign). The agent
// must instead resolve capabilities from the per-reader worker-HELD session
// (CapabilityResolver::resolveCandidates, via CardSessionHolder::fullResolution),
// so the snapshot that says the card is resolved carries the correct, NON-ZERO
// Capabilities AND the correct PreReadAuthMethod together.
//
// Asserts on the GetManagedObjects snapshot (exactly what the first-party PKCS#11
// client reads): the first snapshot in which the card is resolved already
// carries caps != 0 AND PreReadAuthMethod == "Can". An ATR-only resolution
// would end it with caps=0, so this fails.
// ---------------------------------------------------------------------------
namespace {

constexpr const char* kAgentServiceAidProbe = "org.librescrs.Agent.Test.E2E.AidProbe";
constexpr const char* kRootPath = "/org/librescrs/Agent";

using ManagedObjects = std::map<sdbus::ObjectPath, std::map<std::string, std::map<std::string, sdbus::Variant>>>;

// IdentityData|PKI-capable, Can pre-read auth, EMPTY ATR table — the
// AID-probe-only family shape (eMRTD / health / pkcs15 / opensc).
class AidProbeCapablePlugin final : public LibreSCRS::Plugin::CardPlugin
{
public:
    AidProbeCapablePlugin()
    {
        setIdentity("aid-probe-stub", 0);
    }
    LibreSCRS::Plugin::CardCapabilities capabilities() const override
    {
        return static_cast<LibreSCRS::Plugin::CardCapabilities>(
            static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::IdentityData) |
            static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::PKI));
    }
    std::span<const LibreSCRS::Plugin::Atr> supportedAtrs() const noexcept override
    {
        return {}; // empty ATR table: identified only via the AID probe
    }
    LibreSCRS::Auth::PreReadAuthMethod preReadAuth(LibreSCRS::SmartCard::CardSession& /*session*/) const override
    {
        return LibreSCRS::Auth::PreReadAuthMethod::Can;
    }

protected:
    LibreSCRS::Plugin::ReadResult doReadCard(LibreSCRS::SmartCard::CardSession& /*session*/,
                                             GroupCallback /*onGroup*/) const override
    {
        return LibreSCRS::Plugin::ReadResult::communicationError(LibreSCRS::Auth::ErrorKeys::genericComm());
    }
};

// AID-probe-only resolver: NO ATR fast-path match (resolvePlugin -> nullptr); the
// capable plugin is found ONLY on the open held session (resolveCandidates).
class AidProbeOnlyResolver final : public CapabilityResolver
{
public:
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>
    resolvePlugin(std::span<const std::uint8_t>) const noexcept override
    {
        return nullptr;
    }
    std::vector<std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>>
    resolveCandidates(std::span<const std::uint8_t>, LibreSCRS::SmartCard::CardSession&) override
    {
        return {std::make_shared<AidProbeCapablePlugin>()};
    }
};

} // namespace

TEST(CardOperationsIntegration, CapabilitiesResolvedFromHeldSessionForAidProbeOnlyCard)
{
    std::shared_ptr<sdbus::IConnection> serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr) << "run under dbus-run-session";
    serverConn->requestName(sdbus::ServiceName{kAgentServiceAidProbe});

    sd_event* ev = nullptr;
    ASSERT_GE(sd_event_new(&ev), 0);
    serverConn->attachSdEventLoop(ev);

    {
        auto poster = std::make_shared<EventLoopPoster>(ev);

        AidProbeOnlyResolver resolver;
        ObjectRegistry registry;
        PresenceModel model(registry, resolver);
        auto prompter = std::make_shared<NopPrompter>();
        AllowAllAuthorizer authz;
        AgentCore core = Testing::makeTestCore("aidprobe-e2e", resolver, authz, prompter);

        core.operationManager().setSessionFactoryForTest(fakeSessionFactory());

        BusExporter exporter(*serverConn, registry);
        exporter.attachLoopPoster(poster);

        // The frontend owns the exported objects + the root ManagerObject (which
        // hosts the ObjectManager so the client can call GetManagedObjects — the
        // snapshot the first-party PKCS#11 client reads).
        AgentFrontend frontend(exporter, serverConn, core, "test");

        // onCardInserted fires materialization synchronously: the card is exported
        // resolving and a worker hop resolves caps + pre-read auth on the held
        // session.
        model.onReaderAdded("R0");
        model.onCardInserted("R0", {0x3B, 0x77}); // non-empty ATR, still no ATR-table match

        std::atomic<bool> stopLoop{false};
        std::jthread loopThread([ev, &stopLoop] {
            while (!stopLoop.load(std::memory_order_acquire)) {
                sd_event_run(ev, 50'000); // 50 ms tick
            }
        });

        auto client = sdbus::createSessionBusConnection();
        ASSERT_NE(client, nullptr);
        client->enterEventLoopAsync();
        auto rootProxy =
            sdbus::createProxy(*client, sdbus::ServiceName{kAgentServiceAidProbe}, sdbus::ObjectPath{kRootPath});

        // Poll GetManagedObjects until the card is resolved. The card is published
        // while it resolves (Capabilities 0, meaning nothing yet); the snapshot
        // that says it is resolved carries the held-session-resolved values,
        // co-published.
        std::uint32_t caps = 0;
        std::string preRead = "<unset>";
        bool sawCard = false;
        const auto deadline = std::chrono::steady_clock::now() + 3s;
        while (std::chrono::steady_clock::now() < deadline) {
            ManagedObjects managed;
            rootProxy->callMethod("GetManagedObjects")
                .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.ObjectManager"})
                .storeResultsTo(managed);
            auto it = managed.find(sdbus::ObjectPath{kCardPath});
            if (it != managed.end() && it->second.contains(kCard1Iface) &&
                it->second.at(kCard1Iface).at("Resolution").get<std::string>() == "resolved") {
                const auto& props = it->second.at(kCard1Iface);
                caps = props.at("Capabilities").get<std::uint32_t>();
                preRead = props.at("PreReadAuthMethod").get<std::string>();
                sawCard = true;
                break;
            }
            std::this_thread::sleep_for(20ms);
        }

        EXPECT_TRUE(sawCard) << "the card must eventually be resolved";
        constexpr std::uint32_t kExpectedCaps =
            static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::IdentityData) |
            static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::PKI);
        EXPECT_NE(caps, 0u)
            << "Capabilities must be resolved from the held session (AID probe), not ATR-only — an "
               "ATR-only 0 would fail-close every operation on an eMRTD / health / pkcs15 / opensc card";
        EXPECT_EQ(caps, kExpectedCaps);
        EXPECT_EQ(preRead, "Can")
            << "the same published snapshot must carry the correct PreReadAuthMethod (co-published, not async-after)";

        client->leaveEventLoop();
        stopLoop.store(true, std::memory_order_release);
        loopThread.join();
        serverConn->detachSdEventLoop();
    }
    sd_event_unref(ev);
}

// ---------------------------------------------------------------------------
// Card1.CardType + Card1.Atr. Mirrors PreReadAuthResolvedOnWorkerAndPublishedOnLoop's
// harness exactly (the same card-resolution hop resolves cardType alongside
// caps/preReadAuth), then drives a REAL ReadIdentity through the SAME held
// session's ARBITRATED candidate to prove the post-read authoritative update
// reaches an already-published CardObject via PropertiesChanged (not just at
// construction time). Asserts:
//   * Atr is the uppercase-hex ATR, published from the FIRST snapshot;
//   * CardType is the arbitrated candidate's pluginId, carried by the
//     PropertiesChanged that says the card is resolved (the first snapshot
//     still says resolving, with an empty CardType);
//   * a completed ReadIdentity flips CardType to the read's authoritative
//     CardData::cardType (deliberately a DIFFERENT string than the pluginId
//     here, so the flip is unambiguous — not a coincidental re-read of the
//     same value).
// ---------------------------------------------------------------------------
namespace {

constexpr const char* kAgentServiceCardType = "org.librescrs.Agent.Test.E2E.CardType";
constexpr const char* kCardTypeAtInsertion = "srb-eid-stub";
constexpr const char* kCardTypeFromRead = "SRB-eID-authoritative-read";

// CardPlugin double: IdentityData-capable, no pre-read unlock, and a
// successful read whose CardData::cardType is DELIBERATELY DIFFERENT from
// pluginId() — proving the post-read push is a real value change, not a
// re-assertion. Identity is parameterised so the resolver below can present
// a CONTESTED candidate list: the id and priority are the whole point.
class CardTypeStubPlugin final : public LibreSCRS::Plugin::CardPlugin
{
public:
    explicit CardTypeStubPlugin(const char* id = kCardTypeAtInsertion, int priority = 100)
    {
        setIdentity(id, priority);
    }
    LibreSCRS::Plugin::CardCapabilities capabilities() const override
    {
        return LibreSCRS::Plugin::CardCapabilities::IdentityData;
    }
    std::span<const LibreSCRS::Plugin::Atr> supportedAtrs() const noexcept override
    {
        return {};
    }
    LibreSCRS::Auth::PreReadAuthMethod preReadAuth(LibreSCRS::SmartCard::CardSession& /*session*/) const override
    {
        return LibreSCRS::Auth::PreReadAuthMethod::None;
    }

protected:
    LibreSCRS::Plugin::ReadResult doReadCard(LibreSCRS::SmartCard::CardSession& /*session*/,
                                             GroupCallback /*onGroup*/) const override
    {
        return LibreSCRS::Plugin::ReadResult::ok(
            LibreSCRS::Plugin::CardData{.cardType = kCardTypeFromRead, .groups = {}});
    }
};

// Resolver: ATR-only resolvePlugin() never matches (empty table -> the
// PresenceModel-level insertion always publishes an empty cardType, exactly
// like the pinned "empty until known" default); resolveCandidates() (the
// held-session path) presents TWO candidates at different priorities. The
// published property must type as the strictly-lower-priority one — the
// two-generic-plugins tie-break that used to leave the token typed EMPTY.
// This is the wiring pin: an AgentFrontend reverted to the old
// exactly-one-candidate rule resolves nothing here and the property
// assertions below time out RED.
class CardTypeResolver final : public CapabilityResolver
{
public:
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>
    resolvePlugin(std::span<const std::uint8_t> /*atr*/) const noexcept override
    {
        return nullptr;
    }
    std::vector<std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>>
    resolveCandidates(std::span<const std::uint8_t>, LibreSCRS::SmartCard::CardSession&) override
    {
        // The winner (priority 100) is deliberately NOT first. With it at the
        // front, a revert of the arbitration to `candidates.front()` would
        // still produce the right answer and this pin would not notice — and
        // list order is precisely what the rule refuses to trust, because the
        // registry sorts ATR matches and AID probes in two independent runs.
        return {std::make_shared<CardTypeStubPlugin>("contender-generic", 900), std::make_shared<CardTypeStubPlugin>()};
    }
};

} // namespace

TEST(CardOperationsIntegration, CardTypeAndAtrResolvedAtInsertionThenAuthoritativelyUpdatedAfterRead)
{
    std::shared_ptr<sdbus::IConnection> serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr) << "run under dbus-run-session";
    serverConn->requestName(sdbus::ServiceName{kAgentServiceCardType});

    sd_event* ev = nullptr;
    ASSERT_GE(sd_event_new(&ev), 0);
    serverConn->attachSdEventLoop(ev);

    {
        auto poster = std::make_shared<EventLoopPoster>(ev);

        CardTypeResolver resolver;
        ObjectRegistry registry;
        PresenceModel model(registry, resolver);
        auto prompter = std::make_shared<NopPrompter>();
        AllowAllAuthorizer authz;
        AgentCore core = Testing::makeTestCore("cardtype-e2e", resolver, authz, prompter);

        core.operationManager().setSessionFactoryForTest(fakeSessionFactory());

        BusExporter exporter(*serverConn, registry);
        exporter.attachLoopPoster(poster);

        AgentFrontend frontend(exporter, serverConn, core, "test");

        const std::vector<std::uint8_t> atr{0x3B, 0x7F, 0x96, 0x00};
        model.onReaderAdded("R0");
        model.onCardInserted("R0", atr); // -> atrHex "3B7F9600"

        std::atomic<bool> stopLoop{false};
        std::jthread loopThread([ev, &stopLoop] {
            while (!stopLoop.load(std::memory_order_acquire)) {
                sd_event_run(ev, 50'000); // 50 ms tick
            }
        });

        auto client = sdbus::createSessionBusConnection();
        ASSERT_NE(client, nullptr);
        client->enterEventLoopAsync();
        auto cardProxy =
            sdbus::createProxy(*client, sdbus::ServiceName{kAgentServiceCardType}, sdbus::ObjectPath{kCardPath});

        auto getProp = [&](const char* name) -> std::string {
            sdbus::Variant v;
            cardProxy->callMethod("Get")
                .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.Properties"})
                .withArguments(std::string{kCard1Iface}, std::string{name})
                .storeResultsTo(v);
            return v.get<std::string>();
        };

        // Step 1: the snapshot that says the card is resolved (arbitrated
        // cardType + atrHex), before any read.
        std::string cardType = "<unset>";
        std::string atrProp = "<unset>";
        {
            const auto deadline = std::chrono::steady_clock::now() + 3s;
            while (std::chrono::steady_clock::now() < deadline) {
                try {
                    cardType = getProp("CardType");
                    atrProp = getProp("Atr");
                } catch (const sdbus::Error&) {
                    std::this_thread::sleep_for(20ms);
                    continue;
                }
                if (cardType == kCardTypeAtInsertion) {
                    break;
                }
                std::this_thread::sleep_for(20ms);
            }
        }
        EXPECT_EQ(atrProp, "3B7F9600") << "Atr must be the uppercase-hex ATR, published from insertion";
        EXPECT_EQ(cardType, kCardTypeAtInsertion)
            << "CardType must be the strictly-highest-priority held-session candidate's pluginId (100 beats 900 "
               "— arbitrated, not merely the only entry), co-published with caps/preReadAuth";

        // Step 2: a real ReadIdentity flips CardType to the read's
        // authoritative CardData::cardType via the property-update path.
        sdbus::ObjectPath opPath;
        cardProxy->callMethod("ReadIdentity").onInterface(sdbus::InterfaceName{kCard1Iface}).storeResultsTo(opPath);
        ASSERT_FALSE(opPath.empty());

        std::string cardTypeAfterRead = "<unset>";
        {
            const auto deadline = std::chrono::steady_clock::now() + 3s;
            while (std::chrono::steady_clock::now() < deadline) {
                cardTypeAfterRead = getProp("CardType");
                if (cardTypeAfterRead == kCardTypeFromRead) {
                    break;
                }
                std::this_thread::sleep_for(20ms);
            }
        }
        EXPECT_EQ(cardTypeAfterRead, kCardTypeFromRead)
            << "a completed read must authoritatively update CardType via PropertiesChanged, even though the card "
               "was already published before the read started";

        client->leaveEventLoop();
        stopLoop.store(true, std::memory_order_release);
        loopThread.join();
        serverConn->detachSdEventLoop();
    }
    sd_event_unref(ev);
}

// ---------------------------------------------------------------------------
// CRITICAL race regression: a card REMOVED while a read that resolves its
// cardType is STILL IN FLIGHT. withdrawObject's card branch does NOT drain the
// reader's in-flight ops (unlike the reader branch's removeReader), so the
// completing read fires onCardType -> applyCardTypeUpdate on the LOOP thread
// AFTER the CardObject was withdrawn on the MONITOR thread. The pre-fix code
// held a raw CardObject* across the m_cardsMutex unlock and could dereference
// freed memory; the fix co-owns the CardObject (shared_ptr copy taken under the
// lock) for the whole update so a concurrent withdraw only drops the map's owner.
//
// This drives the DETERMINISTIC slice the harness supports without a test-only
// seam: the withdraw fully lands (monitor thread, synchronous) while the read is
// parked mid-flight, THEN the read is released so the update marshals in for an
// already-gone card. It asserts the update is safely DROPPED — the process does
// not crash (a UAF here would trip under ASAN), the card stays unexported, and
// NO CardType PropertiesChanged is emitted for the withdrawn card — while still
// proving the update path was actually reached (the op reaches Finished, which
// only happens once the read completed and fired onCardType). The pure
// use-after-free window (the update dereferencing the object mid-destroy) needs
// a latch BETWEEN applyCardTypeUpdate's lookup and its updateCardType() call,
// which has no non-seam injection point.
// ---------------------------------------------------------------------------
namespace {

constexpr const char* kAgentServiceWithdrawRace = "org.librescrs.Agent.Test.E2E.WithdrawRace";
constexpr const char* kWithdrawRaceInsertionType = "latched-read-stub";
constexpr const char* kWithdrawRaceReadType = "latched-read-authoritative";

// Test-owned gate: doReadCard signals `entered` and then blocks on `release`, so
// the test can land the withdraw WHILE the read is parked mid-flight.
struct ReadGate
{
    std::binary_semaphore entered{0};
    std::binary_semaphore release{0};
};

// Single ATR-table-less candidate (held-session resolve), no pre-read unlock, a
// successful read whose CardData::cardType DIFFERS from pluginId() so a wrongly
// applied post-read update would be observable. doReadCard parks on the gate.
class LatchedReadPlugin final : public LibreSCRS::Plugin::CardPlugin
{
public:
    explicit LatchedReadPlugin(ReadGate* gate) : m_gate(gate)
    {
        setIdentity(kWithdrawRaceInsertionType, 0);
    }
    LibreSCRS::Plugin::CardCapabilities capabilities() const override
    {
        return LibreSCRS::Plugin::CardCapabilities::IdentityData;
    }
    std::span<const LibreSCRS::Plugin::Atr> supportedAtrs() const noexcept override
    {
        return {};
    }
    LibreSCRS::Auth::PreReadAuthMethod preReadAuth(LibreSCRS::SmartCard::CardSession& /*session*/) const override
    {
        return LibreSCRS::Auth::PreReadAuthMethod::None;
    }

protected:
    LibreSCRS::Plugin::ReadResult doReadCard(LibreSCRS::SmartCard::CardSession& /*session*/,
                                             GroupCallback /*onGroup*/) const override
    {
        if (m_gate != nullptr) {
            m_gate->entered.release(); // the read has started ...
            m_gate->release.acquire(); // ... park until the test lets it finish
        }
        return LibreSCRS::Plugin::ReadResult::ok(
            LibreSCRS::Plugin::CardData{.cardType = kWithdrawRaceReadType, .groups = {}});
    }

private:
    ReadGate* m_gate;
};

class LatchedReadResolver final : public CapabilityResolver
{
public:
    explicit LatchedReadResolver(ReadGate* gate) : m_gate(gate) {}
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>
    resolvePlugin(std::span<const std::uint8_t>) const noexcept override
    {
        return nullptr;
    }
    std::vector<std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>>
    resolveCandidates(std::span<const std::uint8_t>, LibreSCRS::SmartCard::CardSession&) override
    {
        return {std::make_shared<LatchedReadPlugin>(m_gate)};
    }

private:
    ReadGate* m_gate;
};

} // namespace

TEST(CardOperationsIntegration, CardTypeUpdateForWithdrawnCardIsDroppedWithoutCrash)
{
    std::shared_ptr<sdbus::IConnection> serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr) << "run under dbus-run-session";
    serverConn->requestName(sdbus::ServiceName{kAgentServiceWithdrawRace});

    sd_event* ev = nullptr;
    ASSERT_GE(sd_event_new(&ev), 0);
    serverConn->attachSdEventLoop(ev);

    {
        auto poster = std::make_shared<EventLoopPoster>(ev);

        ReadGate gate;
        LatchedReadResolver resolver(&gate);
        ObjectRegistry registry;
        PresenceModel model(registry, resolver);
        auto prompter = std::make_shared<NopPrompter>();
        AllowAllAuthorizer authz;
        AgentCore core = Testing::makeTestCore("withdrawrace-e2e", resolver, authz, prompter);

        core.operationManager().setSessionFactoryForTest(fakeSessionFactory());

        BusExporter exporter(*serverConn, registry);
        exporter.attachLoopPoster(poster);

        AgentFrontend frontend(exporter, serverConn, core, "test");

        model.onReaderAdded("R0");
        model.onCardInserted("R0", {0x3B, 0x10});

        std::atomic<bool> stopLoop{false};
        std::jthread loopThread([ev, &stopLoop] {
            while (!stopLoop.load(std::memory_order_acquire)) {
                sd_event_run(ev, 50'000); // 50 ms tick
            }
        });

        auto client = sdbus::createSessionBusConnection();
        ASSERT_NE(client, nullptr);
        client->enterEventLoopAsync();
        auto rootProxy =
            sdbus::createProxy(*client, sdbus::ServiceName{kAgentServiceWithdrawRace}, sdbus::ObjectPath{kRootPath});

        auto cardPresent = [&]() -> bool {
            ManagedObjects managed;
            rootProxy->callMethod("GetManagedObjects")
                .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.ObjectManager"})
                .storeResultsTo(managed);
            auto it = managed.find(sdbus::ObjectPath{kCardPath});
            return it != managed.end() && it->second.contains(kCard1Iface);
        };
        auto cardResolved = [&]() -> bool {
            ManagedObjects managed;
            rootProxy->callMethod("GetManagedObjects")
                .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.ObjectManager"})
                .storeResultsTo(managed);
            auto it = managed.find(sdbus::ObjectPath{kCardPath});
            return it != managed.end() && it->second.contains(kCard1Iface) &&
                   it->second.at(kCard1Iface).at("Resolution").get<std::string>() == "resolved";
        };

        // Watch for a CardType PropertiesChanged carrying the post-read value: the
        // withdrawn card must NEVER emit one (the update is dropped, not applied).
        // Declared before the proxy whose handler captures it, so the proxy is
        // destroyed first and no delivery can land in a dead frame.
        std::atomic<bool> sawReadTypeEmit{false};
        auto cardProxy =
            sdbus::createProxy(*client, sdbus::ServiceName{kAgentServiceWithdrawRace}, sdbus::ObjectPath{kCardPath});

        // Step 1: wait for the card to be resolved (it serves no read before).
        {
            const auto deadline = std::chrono::steady_clock::now() + 3s;
            while (std::chrono::steady_clock::now() < deadline && !cardResolved()) {
                std::this_thread::sleep_for(20ms);
            }
        }
        ASSERT_TRUE(cardResolved()) << "card/2 must be resolved before the race";

        cardProxy->uponSignal(sdbus::SignalName{"PropertiesChanged"})
            .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.Properties"})
            .call([&sawReadTypeEmit](const std::string& iface, const std::map<std::string, sdbus::Variant>& changed,
                                     const std::vector<std::string>&) {
                if (iface != kCard1Iface) {
                    return;
                }
                if (auto it = changed.find("CardType"); it != changed.end()) {
                    try {
                        if (it->second.get<std::string>() == kWithdrawRaceReadType) {
                            sawReadTypeEmit.store(true, std::memory_order_release);
                        }
                    } catch (const sdbus::Error&) {
                    }
                }
            });

        // Step 2: kick a read; it parks in doReadCard on the worker.
        sdbus::ObjectPath opPath;
        cardProxy->callMethod("ReadIdentity").onInterface(sdbus::InterfaceName{kCard1Iface}).storeResultsTo(opPath);
        ASSERT_FALSE(std::string{opPath}.empty());
        std::atomic<int> finishedStatus{-1};
        auto opProxy = sdbus::createProxy(*client, sdbus::ServiceName{kAgentServiceWithdrawRace}, opPath);
        opProxy->uponSignal(sdbus::SignalName{"Finished"})
            .onInterface(sdbus::InterfaceName{kOperation1Iface})
            .call([&finishedStatus](std::uint32_t status, std::uint32_t, const std::string&, const std::string&) {
                finishedStatus.store(static_cast<int>(status), std::memory_order_release);
            });

        // Wait until the read is provably in flight (parked in doReadCard).
        ASSERT_TRUE(gate.entered.try_acquire_for(3s)) << "the read must reach doReadCard";

        // Step 3: remove the card WHILE the read is parked. onCardRemoved runs the
        // registry withdraw -> withdrawObject synchronously on THIS (monitor)
        // thread, destroying the CardObject. The reader stays; the in-flight read
        // is NOT drained by the card withdraw.
        model.onCardRemoved("R0");
        {
            const auto deadline = std::chrono::steady_clock::now() + 3s;
            while (std::chrono::steady_clock::now() < deadline && cardPresent()) {
                std::this_thread::sleep_for(20ms);
            }
        }
        ASSERT_FALSE(cardPresent()) << "the card must be unexported after removal";

        // Step 4: release the read. It completes and fires onCardType -> the
        // update marshals onto the loop thread for the already-withdrawn card.
        gate.release.release();
        {
            const auto deadline = std::chrono::steady_clock::now() + 3s;
            while (finishedStatus.load(std::memory_order_acquire) < 0 && std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(20ms);
            }
        }
        EXPECT_GE(finishedStatus.load(std::memory_order_acquire), 0)
            << "the parked read must complete (proving onCardType fired for the withdrawn card)";

        // Let the marshaled update drain on the loop thread, then assert it was a
        // safe no-op: no crash reaching here, the card stays gone, and no CardType
        // emit ever fired for the withdrawn object.
        std::this_thread::sleep_for(200ms);
        EXPECT_FALSE(cardPresent()) << "a dropped update must not resurrect or re-touch the withdrawn card";
        EXPECT_FALSE(sawReadTypeEmit.load(std::memory_order_acquire))
            << "no CardType PropertiesChanged may be emitted for a withdrawn card";

        client->leaveEventLoop();
        stopLoop.store(true, std::memory_order_release);
        loopThread.join();
        serverConn->detachSdEventLoop();
    }
    sd_event_unref(ev);
}

// ---------------------------------------------------------------------------
// The insertion probe's verdict, as the frontend acts on it. What the verdict
// is (ask again only for a probe that could not open the card; hold only a
// served card on the contact slot of a dual-interface unit) is the agent
// library's resolution policy and is tested there; this proves the host acts
// on it. Same harness as above: the production presence path (PresenceModel ->
// BusExporter -> AgentFrontend -> per-reader worker -> loop), a counting
// session factory in place of PC/SC.
// ---------------------------------------------------------------------------
namespace {

constexpr const char* kAgentServiceInsertion = "org.librescrs.Agent.Test.E2E.Insertion";
// The OMNIKEY 5422's two slots share a serial and differ only in the bracketed
// product string, which is what tells the contact slot from its CL twin.
constexpr const char* kContactSlot =
    "HID Global OMNIKEY 5422 Smartcard Reader [OMNIKEY 5422 Smartcard Reader] (IM0O2C00NF10456904) 01 00";
constexpr const char* kContactlessSlot =
    "HID Global OMNIKEY 5422 Smartcard Reader [OMNIKEY 5422CL Smartcard Reader] (IM0O2C00NF10456904) 00 00";

class ServingPlugin final : public LibreSCRS::Plugin::CardPlugin
{
public:
    explicit ServingPlugin(LibreSCRS::Plugin::CardCapabilities caps = LibreSCRS::Plugin::CardCapabilities::PKI)
        : m_caps(caps)
    {
        setIdentity("serving-stub", 0);
    }
    LibreSCRS::Plugin::CardCapabilities capabilities() const override
    {
        return m_caps;
    }
    std::span<const LibreSCRS::Plugin::Atr> supportedAtrs() const noexcept override
    {
        return {};
    }

protected:
    LibreSCRS::Plugin::ReadResult doReadCard(LibreSCRS::SmartCard::CardSession& /*session*/,
                                             GroupCallback /*onGroup*/) const override
    {
        return LibreSCRS::Plugin::ReadResult::communicationError(LibreSCRS::Auth::ErrorKeys::genericComm());
    }

private:
    LibreSCRS::Plugin::CardCapabilities m_caps;
};

// Serves every card it is asked about; resolvePlugin finds none, so the ATR
// alone never decides.
class InsertionResolver final : public CapabilityResolver
{
public:
    explicit InsertionResolver(LibreSCRS::Plugin::CardCapabilities caps = LibreSCRS::Plugin::CardCapabilities::PKI)
        : m_caps(caps)
    {}
    std::vector<std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>>
    resolveCandidates(std::span<const std::uint8_t>, LibreSCRS::SmartCard::CardSession&) override
    {
        return {std::make_shared<ServingPlugin>(m_caps)};
    }

private:
    LibreSCRS::Plugin::CardCapabilities m_caps;
};

struct InsertionOutcome
{
    bool exported{false}; // published AND resolved
    std::uint32_t caps{0};
    int opens{0};
    bool held{false};
    std::uint32_t backgroundRequests{0}; // background reads parked on the reader
};

// Insert one card into the OMNIKEY's contact slot (its CL twin present, empty)
// and wait for the card to be resolved. @p failFirst opens are refused, the
// way a card another process holds exclusively refuses them.
InsertionOutcome
insertIntoContactSlot(int failFirst,
                      LibreSCRS::Plugin::CardCapabilities caps = LibreSCRS::Plugin::CardCapabilities::PKI)
{
    InsertionOutcome out;
    std::shared_ptr<sdbus::IConnection> serverConn = sdbus::createSessionBusConnection();
    EXPECT_NE(serverConn, nullptr) << "run under dbus-run-session";
    if (serverConn == nullptr) {
        return out;
    }
    serverConn->requestName(sdbus::ServiceName{kAgentServiceInsertion});
    sd_event* ev = nullptr;
    if (sd_event_new(&ev) < 0) {
        ADD_FAILURE() << "sd_event_new";
        return out;
    }
    serverConn->attachSdEventLoop(ev);
    {
        auto poster = std::make_shared<EventLoopPoster>(ev);
        // Shared-owned: a worker that outlives this scope still counts into
        // live memory.
        auto opens = std::make_shared<std::atomic<int>>(0);

        InsertionResolver resolver(caps);
        ObjectRegistry registry;
        PresenceModel model(registry, resolver);
        auto prompter = std::make_shared<NopPrompter>();
        AllowAllAuthorizer authz;
        AgentCore core = Testing::makeTestCore("insertion-e2e", resolver, authz, prompter);

        core.operationManager().setSessionFactoryForTest(
            [opens, failFirst](const std::string& r)
                -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
                if (opens->fetch_add(1) < failFirst) {
                    return std::unexpected{LibreSCRS::SmartCard::OpenError{
                        LibreSCRS::SmartCard::OpenError::Kind::SessionRefused,
                        LibreSCRS::Auth::ErrorKeys::genericComm(), std::string{"SCARD_E_SHARING_VIOLATION"}}};
                }
                return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
            });

        BusExporter exporter(*serverConn, registry);
        exporter.attachLoopPoster(poster);
        AgentFrontend frontend(exporter, serverConn, core, "test");

        model.onReaderAdded(kContactSlot);
        model.onReaderAdded(kContactlessSlot);
        model.onCardInserted(kContactSlot, {0x3B, 0x55});
        ObjectId contactReader{};
        for (const auto& r : registry.readers()) {
            if (r.name == kContactSlot) {
                contactReader = r.id;
            }
        }

        std::atomic<bool> stopLoop{false};
        std::jthread loopThread([ev, &stopLoop] {
            while (!stopLoop.load(std::memory_order_acquire)) {
                sd_event_run(ev, 50'000); // 50 ms tick
            }
        });

        auto client = sdbus::createSessionBusConnection();
        client->enterEventLoopAsync();
        auto rootProxy =
            sdbus::createProxy(*client, sdbus::ServiceName{kAgentServiceInsertion}, sdbus::ObjectPath{kRootPath});
        const auto deadline = std::chrono::steady_clock::now() + 5s;
        while (!out.exported && std::chrono::steady_clock::now() < deadline) {
            ManagedObjects managed;
            rootProxy->callMethod("GetManagedObjects")
                .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.ObjectManager"})
                .storeResultsTo(managed);
            for (const auto& [path, ifaces] : managed) {
                if (const auto card = ifaces.find(kCard1Iface);
                    card != ifaces.end() && card->second.at("Resolution").get<std::string>() == "resolved") {
                    out.caps = card->second.at("Capabilities").get<std::uint32_t>();
                    out.exported = true;
                }
            }
            if (!out.exported) {
                std::this_thread::sleep_for(20ms);
            }
        }
        // The card is resolved last: every probe and retry has run by now, and
        // the hold, if any, was set in the same loop step as the resolution.
        out.opens = opens->load();
        out.held = core.operationManager().isReaderHeldForTest(contactReader);
        out.backgroundRequests = core.operationManager().backgroundRequestsForTest(contactReader);

        client->leaveEventLoop();
        stopLoop.store(true, std::memory_order_release);
        loopThread.join();
        serverConn->detachSdEventLoop();
    }
    sd_event_unref(ev);
    return out;
}

} // namespace

// A probe that could not open the card is asked again on the loop -- two
// refused opens, then the open that served -- and the served card on the
// OMNIKEY contact slot is then published and takes the reader's hold.
TEST(CardOperationsIntegration, AProbeThatCouldNotOpenTheCardIsRetriedThenHeld)
{
    const auto out = insertIntoContactSlot(/*failFirst=*/2);
    ASSERT_TRUE(out.exported) << "the card must be resolved within 5 s";
    EXPECT_EQ(out.caps, static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::PKI));
    EXPECT_EQ(out.opens, 3) << "two refused opens, then the one that served";
    EXPECT_TRUE(out.held) << "a served card on the OMNIKEY contact slot is held";
}

// A published card whose plugin declares identity data asks for one background
// read of it; a card that only holds keys does not.
TEST(CardOperationsIntegration, AnIdentityCardAsksForTheBackgroundIdentityRead)
{
    const auto out = insertIntoContactSlot(/*failFirst=*/0, LibreSCRS::Plugin::CardCapabilities::IdentityData);
    ASSERT_TRUE(out.exported) << "the card must be resolved within 5 s";
    EXPECT_EQ(out.backgroundRequests, 1U);
}

TEST(CardOperationsIntegration, APkiOnlyCardAsksForNoBackgroundRead)
{
    const auto out = insertIntoContactSlot(/*failFirst=*/0);
    ASSERT_TRUE(out.exported) << "the card must be resolved within 5 s";
    EXPECT_EQ(out.backgroundRequests, 0U);
}

// ---------------------------------------------------------------------------
// One card that holds one key, driven through the production composition: the
// frontend publishes the card object, the broker finds a reader's card through
// the exporter's presence snapshot. The card is answered from memory by
// KeyCardPlugin, so nothing here reaches a card.
// ---------------------------------------------------------------------------
namespace {

constexpr const char* kPkcs11Iface = "org.librescrs.Agent.Pkcs11_1";
constexpr const char* kReader1Iface = "org.librescrs.Agent.Reader1";
constexpr const char* kCertificates1Iface = "org.librescrs.Agent.Operation.Certificates1";
constexpr const char* kNotSupported = "org.librescrs.Agent.Error.NotSupported";

using Testing::CountingPrompter;
using Testing::DenyManageAuthorizer;
using Testing::KeyCardPlugin;

// The agent, on a bus of its own name, serving one reader with the key card in
// it. Waits for the card to be published with its PKI capability.
class KeyCardAgent
{
public:
    KeyCardAgent(const char* service, const char* dir, std::shared_ptr<KeyCardPlugin> plugin,
                 std::shared_ptr<PrompterClientBase> prompter, Authorizer& authorizer)
        : m_service(service), m_plugin(std::move(plugin)), m_resolver(m_plugin)
    {
        m_server = sdbus::createSessionBusConnection();
        m_server->requestName(sdbus::ServiceName{m_service});
        if (sd_event_new(&m_ev) < 0) {
            m_ev = nullptr;
            return;
        }
        m_server->attachSdEventLoop(m_ev);
        auto poster = std::make_shared<EventLoopPoster>(m_ev);
        m_exporter = std::make_unique<BusExporter>(*m_server);
        m_exporter->attachLoopPoster(poster);
        const auto root = Testing::testCoreDir(dir);
        m_core = std::make_unique<AgentCore>(m_resolver, authorizer, std::move(prompter), root / "agent.conf",
                                             root / "cache", makeResolveReaderCard(*m_exporter),
                                             makeResolveCardKey(*m_exporter));
        m_core->operationManager().setSessionFactoryForTest(fakeSessionFactory());
        m_exporter->observePresenceFrom(m_core->objectRegistry());
        m_frontend = std::make_unique<AgentFrontend>(*m_exporter, m_server, *m_core, "test");
        m_core->presenceModel().onReaderAdded("R0");
        m_core->presenceModel().onCardInserted("R0", {0x3B, 0x7F, 0x96, 0x00});
        m_loop = std::jthread([ev = m_ev](const std::stop_token& stop) {
            while (!stop.stop_requested()) {
                sd_event_run(ev, 50'000); // 50 ms tick
            }
        });
        m_client = sdbus::createSessionBusConnection();
        m_client->enterEventLoopAsync();
        m_root =
            sdbus::createProxy(*m_client, sdbus::ServiceName{m_service}, sdbus::ObjectPath{"/org/librescrs/Agent"});
        findCard();
    }
    ~KeyCardAgent()
    {
        if (m_client) {
            m_client->leaveEventLoop();
        }
        if (m_loop.joinable()) {
            m_loop.request_stop();
            m_loop.join();
        }
        m_root.reset();
        m_frontend.reset();
        m_core.reset();
        m_exporter.reset();
        if (m_ev != nullptr) {
            m_server->detachSdEventLoop();
            sd_event_unref(m_ev);
        }
    }
    KeyCardAgent(const KeyCardAgent&) = delete;
    KeyCardAgent& operator=(const KeyCardAgent&) = delete;

    [[nodiscard]] const std::string& readerPath() const noexcept
    {
        return m_readerPath;
    }
    [[nodiscard]] const std::string& cardPath() const noexcept
    {
        return m_cardPath;
    }
    [[nodiscard]] sdbus::IProxy& root() noexcept
    {
        return *m_root;
    }
    [[nodiscard]] std::unique_ptr<sdbus::IProxy> proxy(const sdbus::ObjectPath& path)
    {
        return sdbus::createProxy(*m_client, sdbus::ServiceName{m_service}, path);
    }
    // Waits for the operation at @p path to complete; its Status, or nullopt
    // if it did not complete within 5 s.
    [[nodiscard]] std::optional<std::uint32_t> awaitStatus(const sdbus::ObjectPath& path)
    {
        auto op = proxy(path);
        const auto property = [&](const char* name) {
            sdbus::Variant value;
            op->callMethod("Get")
                .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.Properties"})
                .withArguments(std::string{kOperation1Iface}, std::string{name})
                .storeResultsTo(value);
            return value;
        };
        for (const auto deadline = std::chrono::steady_clock::now() + 5s; std::chrono::steady_clock::now() < deadline;
             std::this_thread::sleep_for(20ms)) {
            if (property("Completed").get<bool>()) {
                return property("Status").get<std::uint32_t>();
            }
        }
        return std::nullopt;
    }

private:
    void findCard()
    {
        using ManagedObjects =
            std::map<sdbus::ObjectPath, std::map<std::string, std::map<std::string, sdbus::Variant>>>;
        constexpr std::uint32_t kPki = static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::PKI);
        for (const auto deadline = std::chrono::steady_clock::now() + 5s;
             m_cardPath.empty() && std::chrono::steady_clock::now() < deadline; std::this_thread::sleep_for(20ms)) {
            ManagedObjects managed;
            m_root->callMethod("GetManagedObjects")
                .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.ObjectManager"})
                .storeResultsTo(managed);
            for (const auto& [path, ifaces] : managed) {
                const auto reader = ifaces.find(kReader1Iface);
                if (reader == ifaces.end() || !reader->second.at("HasCard").get<bool>()) {
                    continue;
                }
                const sdbus::ObjectPath card = reader->second.at("Card").get<sdbus::ObjectPath>();
                const auto published = managed.find(card);
                if (published == managed.end() || !published->second.contains(kCard1Iface) ||
                    (published->second.at(kCard1Iface).at("Capabilities").get<std::uint32_t>() & kPki) == 0) {
                    continue;
                }
                m_readerPath = path;
                m_cardPath = card;
            }
        }
    }

    std::string m_service;
    std::shared_ptr<KeyCardPlugin> m_plugin;
    Testing::OnePluginResolver m_resolver;
    std::shared_ptr<sdbus::IConnection> m_server;
    sd_event* m_ev = nullptr;
    std::unique_ptr<BusExporter> m_exporter;
    std::unique_ptr<AgentCore> m_core;
    std::unique_ptr<AgentFrontend> m_frontend;
    std::jthread m_loop;
    std::unique_ptr<sdbus::IConnection> m_client;
    std::unique_ptr<sdbus::IProxy> m_root;
    std::string m_readerPath;
    std::string m_cardPath;
};

} // namespace

// A certificate read hands the module what it needs to offer RSA-PSS: the key
// record of the certificate's key, found by the identity the certificate
// carries, says the key signs RSA-PSS.
TEST(CardOperationsIntegration, ACertificateReadCarriesTheKeyRecordThatSaysItSignsRsaPss)
{
    const auto der = Testing::mintRsaCertificate();
    ASSERT_FALSE(der.empty());
    auto plugin = std::make_shared<KeyCardPlugin>(der);
    AllowAllAuthorizer authz;
    KeyCardAgent agent("org.librescrs.Agent.Test.E2E.KeyRecord", "key-record-e2e", plugin,
                       std::make_shared<NopPrompter>(), authz);
    ASSERT_FALSE(agent.cardPath().empty()) << "the card must be published with its PKI capability within 5 s";

    auto card = agent.proxy(sdbus::ObjectPath{agent.cardPath()});
    sdbus::ObjectPath opPath;
    card->callMethod("ReadCertificates").onInterface(sdbus::InterfaceName{kCard1Iface}).storeResultsTo(opPath);
    ASSERT_FALSE(opPath.empty());
    ASSERT_EQ(agent.awaitStatus(opPath), std::optional<std::uint32_t>{0U}) << "the read must end Ok within 5 s";

    Certificates1Wire certs;
    Certificates1KeysWire keys;
    agent.proxy(opPath)
        ->callMethod("GetResult")
        .onInterface(sdbus::InterfaceName{kCertificates1Iface})
        .storeResultsTo(certs, keys);

    ASSERT_EQ(certs.size(), 1U);
    EXPECT_EQ(certs[0].get<0>(), Testing::certIdOf(der));
    EXPECT_EQ(certs[0].get<12>(), "proven");
    EXPECT_EQ(certs[0].get<13>(), plugin->keyIdentityBytes()) << "the certificate names its key by identity";
    ASSERT_EQ(keys.size(), 1U);
    EXPECT_EQ(keys[0].at("key_identity").get<std::vector<std::uint8_t>>(), plugin->keyIdentityBytes());
    EXPECT_TRUE(keys[0].at("can_sign_pss").get<bool>());
    EXPECT_TRUE(keys[0].at("can_sign").get<bool>());
}

// A raw signature on a key whose PIN the card wants changed first, by a caller
// the site keeps from changing PINs: the agent shows the holder why it cannot
// sign, raises no dialog that takes a secret, asks the card to change nothing,
// and refuses the signature as NotSupported.
TEST(CardOperationsIntegration, RawSignWithManageDeniedOffersNoPreparation)
{
    const auto der = Testing::mintRsaCertificate();
    ASSERT_FALSE(der.empty());
    auto plugin = std::make_shared<KeyCardPlugin>(
        der, KeyCardPlugin::State{.pinState = LibreSCRS::Plugin::PinState::NeedsChange, .pinCanChange = true});
    auto prompter = std::make_shared<CountingPrompter>();
    DenyManageAuthorizer authz;
    KeyCardAgent agent("org.librescrs.Agent.Test.E2E.RawManageDenied", "raw-manage-denied-e2e", plugin, prompter,
                       authz);
    ASSERT_FALSE(agent.readerPath().empty()) << "the card must be published within 5 s";

    std::uint32_t login = 0; // the lease's lifetime
    agent.root()
        .callMethod("Login")
        .onInterface(sdbus::InterfaceName{kPkcs11Iface})
        .withArguments(sdbus::ObjectPath{agent.readerPath()})
        .storeResultsTo(login);
    ASSERT_GT(login, 0U) << "the login, a lease, is the caller's to have; the PIN is another matter";

    std::string error;
    try {
        std::vector<std::uint8_t> signature;
        agent.root()
            .callMethod("SignRaw")
            .onInterface(sdbus::InterfaceName{kPkcs11Iface})
            .withArguments(sdbus::ObjectPath{agent.readerPath()}, plugin->keyIdentityBytes(), std::string{"rsa-pkcs"},
                           std::vector<std::uint8_t>(32, 0x5A))
            .storeResultsTo(signature);
    } catch (const sdbus::Error& e) {
        error = e.getName();
    }

    EXPECT_EQ(error, kNotSupported);
    EXPECT_EQ(prompter->notices(),
              std::vector<LibreSCRS::PrompterWire::NoticeKind>{LibreSCRS::PrompterWire::NoticeKind::PinNeedsChange});
    EXPECT_EQ(prompter->secretDialogs(), 0);
    EXPECT_EQ(plugin->mutations(), 0);
}

// ---------------------------------------------------------------------------
// A card is published the moment it is present, while the agent is still
// recognising it, and its values arrive in one PropertiesChanged when that
// ends. Same production presence path as above; the insertion probe can be
// held inside the resolver so the test sees the card while it resolves.
// ---------------------------------------------------------------------------
namespace {

constexpr const char* kAgentServiceResolving = "org.librescrs.Agent.Test.E2E.Resolving";
constexpr const char* kResolvingReader = "R0";
constexpr const char* kResolvedCardType = "resolving-stub";
constexpr std::uint32_t kResolvedCaps = static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::PKI);

// Holds every insertion probe inside resolveCandidates until let go. Shared
// so a worker still inside it when the test ends waits on live memory.
class ProbeGate
{
public:
    void enter()
    {
        std::unique_lock lock(m_mutex);
        ++m_entered;
        m_cv.notify_all();
        m_cv.wait(lock, [this] { return m_open; });
    }
    [[nodiscard]] bool waitEntered(std::chrono::milliseconds timeout)
    {
        std::unique_lock lock(m_mutex);
        return m_cv.wait_for(lock, timeout, [this] { return m_entered > 0; });
    }
    void letGo()
    {
        {
            const std::lock_guard lock(m_mutex);
            m_open = true;
        }
        m_cv.notify_all();
    }

private:
    std::mutex m_mutex;
    std::condition_variable m_cv;
    int m_entered{0};
    bool m_open{false};
};

// PKI only (so no background identity read follows), Can before a read.
class ResolvedPlugin final : public LibreSCRS::Plugin::CardPlugin
{
public:
    ResolvedPlugin()
    {
        setIdentity(kResolvedCardType, 0);
    }
    LibreSCRS::Plugin::CardCapabilities capabilities() const override
    {
        return LibreSCRS::Plugin::CardCapabilities::PKI;
    }
    std::span<const LibreSCRS::Plugin::Atr> supportedAtrs() const noexcept override
    {
        return {};
    }
    LibreSCRS::Auth::PreReadAuthMethod preReadAuth(LibreSCRS::SmartCard::CardSession& /*session*/) const override
    {
        return LibreSCRS::Auth::PreReadAuthMethod::Can;
    }

protected:
    LibreSCRS::Plugin::ReadResult doReadCard(LibreSCRS::SmartCard::CardSession& /*session*/,
                                             GroupCallback /*onGroup*/) const override
    {
        return LibreSCRS::Plugin::ReadResult::communicationError(LibreSCRS::Auth::ErrorKeys::genericComm());
    }
};

class GatedResolver final : public CapabilityResolver
{
public:
    explicit GatedResolver(std::shared_ptr<ProbeGate> gate) : m_gate(std::move(gate)) {}
    std::vector<std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>>
    resolveCandidates(std::span<const std::uint8_t>, LibreSCRS::SmartCard::CardSession&) override
    {
        m_gate->enter();
        return {std::make_shared<ResolvedPlugin>()};
    }

private:
    std::shared_ptr<ProbeGate> m_gate;
};

// What the client saw on the bus, in order.
struct BusEvent
{
    enum class Kind { Added, Removed, Changed } kind;
    std::string path;
    std::map<std::string, sdbus::Variant> card1; // Card1 properties carried, if any
};

// The agent with one reader and its loop running, and a client that records
// every ObjectManager and Card1 property signal from the moment it exists.
// insert() puts a card in the reader.
class ResolvingAgent
{
public:
    explicit ResolvingAgent(LibreSCRS::Agent::Operations::SessionFactory sessions = fakeSessionFactory())
        : m_gate(std::make_shared<ProbeGate>()), m_resolver(m_gate)
    {
        m_server = sdbus::createSessionBusConnection();
        m_server->requestName(sdbus::ServiceName{kAgentServiceResolving});
        if (sd_event_new(&m_ev) < 0) {
            m_ev = nullptr;
            return;
        }
        m_server->attachSdEventLoop(m_ev);
        m_poster = std::make_shared<EventLoopPoster>(m_ev);
        m_model = std::make_unique<PresenceModel>(m_registry, m_resolver);
        const auto dir = Testing::testCoreDir(std::string{"resolving-"} +
                                              ::testing::UnitTest::GetInstance()->current_test_info()->name());
        m_core = std::make_unique<AgentCore>(m_resolver, m_authz, std::make_shared<NopPrompter>(), dir / "agent.conf",
                                             dir / "cache", Testing::noReaderCard(), Testing::noCardKey());
        m_core->operationManager().setSessionFactoryForTest(std::move(sessions));
        m_exporter = std::make_unique<BusExporter>(*m_server, m_registry);
        m_exporter->attachLoopPoster(m_poster);
        m_frontend = std::make_unique<AgentFrontend>(*m_exporter, m_server, *m_core, "test");
        m_model->onReaderAdded(kResolvingReader);
        m_loop = std::jthread([ev = m_ev](const std::stop_token& stop) {
            while (!stop.stop_requested()) {
                sd_event_run(ev, 50'000); // 50 ms tick
            }
        });

        m_client = sdbus::createSessionBusConnection();
        const std::string sender = std::string{"type='signal',sender='"} + kAgentServiceResolving + "'";
        m_watch = m_client->addMatch(
            sender + ",interface='org.freedesktop.DBus.ObjectManager'",
            [this](sdbus::Message msg) {
                const std::string member = msg.getMemberName();
                sdbus::ObjectPath path;
                if (member == "InterfacesAdded") {
                    std::map<std::string, std::map<std::string, sdbus::Variant>> ifaces;
                    msg >> path >> ifaces;
                    record(BusEvent{BusEvent::Kind::Added, path, ifaces[kCard1Iface]});
                } else if (member == "InterfacesRemoved") {
                    std::vector<std::string> ifaces;
                    msg >> path >> ifaces;
                    record(BusEvent{BusEvent::Kind::Removed, path, {}});
                }
            },
            sdbus::return_slot);
        m_propsWatch = m_client->addMatch(
            sender + ",interface='org.freedesktop.DBus.Properties',member='PropertiesChanged'",
            [this](sdbus::Message msg) {
                std::string iface;
                std::map<std::string, sdbus::Variant> changed;
                std::vector<std::string> invalidated;
                msg >> iface >> changed >> invalidated;
                if (iface == kCard1Iface) {
                    record(BusEvent{BusEvent::Kind::Changed, msg.getPath(), std::move(changed)});
                }
            },
            sdbus::return_slot);
        m_client->enterEventLoopAsync();
        m_root =
            sdbus::createProxy(*m_client, sdbus::ServiceName{kAgentServiceResolving}, sdbus::ObjectPath{kRootPath});
    }
    ~ResolvingAgent()
    {
        // A probe still held would keep a worker from ever joining.
        m_gate->letGo();
        if (m_client) {
            m_client->leaveEventLoop();
        }
        if (m_loop.joinable()) {
            m_loop.request_stop();
            m_loop.join();
        }
        m_root.reset();
        m_frontend.reset();
        m_exporter.reset();
        m_core.reset();
        m_model.reset();
        if (m_ev != nullptr) {
            m_server->detachSdEventLoop();
            m_poster.reset();
            sd_event_unref(m_ev);
        }
    }
    ResolvingAgent(const ResolvingAgent&) = delete;
    ResolvingAgent& operator=(const ResolvingAgent&) = delete;

    void insert()
    {
        m_model->onCardInserted(kResolvingReader, {0x3B, 0x55});
    }
    void remove()
    {
        m_model->onCardRemoved(kResolvingReader);
    }
    [[nodiscard]] ProbeGate& gate() noexcept
    {
        return *m_gate;
    }

    // The published card's path and Card1 properties, or nothing.
    [[nodiscard]] std::optional<std::pair<std::string, std::map<std::string, sdbus::Variant>>> card()
    {
        ManagedObjects managed;
        m_root->callMethod("GetManagedObjects")
            .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.ObjectManager"})
            .storeResultsTo(managed);
        for (const auto& [path, ifaces] : managed) {
            if (const auto it = ifaces.find(kCard1Iface); it != ifaces.end()) {
                return std::pair{std::string{path}, it->second};
            }
        }
        return std::nullopt;
    }
    // Waits up to @p timeout for @p done to hold of the published card (or
    // of its absence); whether it did.
    [[nodiscard]] bool waitFor(
        const std::function<bool(const std::optional<std::pair<std::string, std::map<std::string, sdbus::Variant>>>&)>&
            done,
        std::chrono::milliseconds timeout = 5s)
    {
        for (const auto deadline = std::chrono::steady_clock::now() + timeout;
             std::chrono::steady_clock::now() < deadline; std::this_thread::sleep_for(20ms)) {
            if (done(card())) {
                return true;
            }
        }
        return false;
    }
    [[nodiscard]] std::string readerPath()
    {
        ManagedObjects managed;
        m_root->callMethod("GetManagedObjects")
            .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.ObjectManager"})
            .storeResultsTo(managed);
        for (const auto& [path, ifaces] : managed) {
            if (ifaces.contains("org.librescrs.Agent.Reader1")) {
                return path;
            }
        }
        return {};
    }
    [[nodiscard]] std::vector<BusEvent> events()
    {
        const std::lock_guard lock(m_eventsMutex);
        return m_events;
    }

private:
    void record(BusEvent event)
    {
        const std::lock_guard lock(m_eventsMutex);
        m_events.push_back(std::move(event));
    }

    std::shared_ptr<ProbeGate> m_gate;
    GatedResolver m_resolver;
    ObjectRegistry m_registry;
    AllowAllAuthorizer m_authz;
    std::shared_ptr<sdbus::IConnection> m_server;
    sd_event* m_ev = nullptr;
    std::shared_ptr<EventLoopPoster> m_poster;
    std::unique_ptr<PresenceModel> m_model;
    std::unique_ptr<AgentCore> m_core;
    std::unique_ptr<BusExporter> m_exporter;
    std::unique_ptr<AgentFrontend> m_frontend;
    std::jthread m_loop;
    std::mutex m_eventsMutex;
    std::vector<BusEvent> m_events;
    std::unique_ptr<sdbus::IConnection> m_client;
    sdbus::Slot m_watch;
    sdbus::Slot m_propsWatch;
    std::unique_ptr<sdbus::IProxy> m_root;
};

std::string stringProp(const std::map<std::string, sdbus::Variant>& props, const char* name)
{
    const auto it = props.find(name);
    return it == props.end() ? std::string{"<absent>"} : it->second.get<std::string>();
}

bool isResolved(const std::optional<std::pair<std::string, std::map<std::string, sdbus::Variant>>>& card)
{
    return card && stringProp(card->second, "Resolution") == "resolved";
}

} // namespace

// The card is on the bus while its probe is still running: resolving, with
// nothing known yet, and the PreReadAuthMethod the wire carries is "".
TEST(CardObject, PublishedAtPresenceAsResolving)
{
    ResolvingAgent agent;
    agent.insert();
    ASSERT_TRUE(agent.gate().waitEntered(3s)) << "the insertion probe must start";

    const auto card = agent.card();
    ASSERT_TRUE(card.has_value()) << "the card must be published while it is being resolved";
    const auto& props = card->second;
    EXPECT_EQ(stringProp(props, "Resolution"), "resolving");
    EXPECT_EQ(props.at("Capabilities").get<std::uint32_t>(), 0U);
    EXPECT_EQ(stringProp(props, "PreReadAuthMethod"), "") << "not known yet, and not passed off as None";
    EXPECT_EQ(stringProp(props, "CardType"), "");
    EXPECT_EQ(stringProp(props, "Atr"), "3B55");
    EXPECT_EQ(std::string{props.at("Reader").get<sdbus::ObjectPath>()}, agent.readerPath());

    const auto events = agent.events();
    const auto added = std::ranges::find_if(
        events, [&](const BusEvent& e) { return e.kind == BusEvent::Kind::Added && e.path == card->first; });
    ASSERT_NE(added, events.end()) << "the card is announced when it is published";
    EXPECT_EQ(stringProp(added->card1, "Resolution"), "resolving");
}

// The end of resolution is one PropertiesChanged that carries every value the
// probe learned together with Resolution = resolved.
TEST(CardObject, OnePropertiesChangedAtResolution)
{
    ResolvingAgent agent;
    agent.insert();
    ASSERT_TRUE(agent.gate().waitEntered(3s)) << "the insertion probe must start";
    agent.gate().letGo();
    ASSERT_TRUE(agent.waitFor(isResolved)) << "the card must be resolved within 5 s";
    std::this_thread::sleep_for(300ms); // any later signal would have arrived by now

    const auto card = agent.card();
    ASSERT_TRUE(card.has_value());
    std::vector<BusEvent> changes;
    for (const auto& e : agent.events()) {
        if (e.kind == BusEvent::Kind::Changed && e.path == card->first) {
            changes.push_back(e);
        }
    }
    ASSERT_EQ(changes.size(), 1U) << "the card's values arrive in exactly one PropertiesChanged";
    const auto& changed = changes.front().card1;
    EXPECT_EQ(stringProp(changed, "Resolution"), "resolved");
    ASSERT_TRUE(changed.contains("Capabilities"));
    EXPECT_EQ(changed.at("Capabilities").get<std::uint32_t>(), kResolvedCaps);
    EXPECT_EQ(stringProp(changed, "PreReadAuthMethod"), "Can");
    EXPECT_EQ(stringProp(changed, "CardType"), kResolvedCardType);
}

// A card pulled while it is being resolved leaves the bus at once, and the
// probe that ends afterwards publishes nothing.
TEST(AgentFrontend, WithdrawWhileResolvingRemovesTheExportedCard)
{
    ResolvingAgent agent;
    agent.insert();
    ASSERT_TRUE(agent.gate().waitEntered(3s)) << "the insertion probe must start";
    const auto card = agent.card();
    ASSERT_TRUE(card.has_value()) << "the card must be published while it is being resolved";

    agent.remove();
    EXPECT_TRUE(agent.waitFor([](const auto& c) { return !c.has_value(); }, 3s))
        << "the card must leave the bus while its probe is still running";
    agent.gate().letGo();
    std::this_thread::sleep_for(300ms); // the probe ends and lands on the loop

    EXPECT_FALSE(agent.card().has_value()) << "a probe that ends after the card is gone publishes nothing";
    int removed = 0;
    for (const auto& e : agent.events()) {
        if (e.path != card->first) {
            continue;
        }
        EXPECT_NE(e.kind, BusEvent::Kind::Changed) << "nothing is changed on a card that is gone";
        removed += e.kind == BusEvent::Kind::Removed ? 1 : 0;
    }
    EXPECT_EQ(removed, 1);
}

// A card the probe cannot open is asked about again and stays resolving
// through every wait; once the budget is spent it is resolved, unserved.
TEST(AgentFrontend, RetryKeepsTheCardResolvingUntilTheBudgetEnds)
{
    auto opens = std::make_shared<std::atomic<int>>(0);
    ResolvingAgent agent(
        [opens](const std::string&)
            -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
            opens->fetch_add(1);
            return std::unexpected{LibreSCRS::SmartCard::OpenError{
                LibreSCRS::SmartCard::OpenError::Kind::SessionRefused, LibreSCRS::Auth::ErrorKeys::genericComm(),
                std::string{"SCARD_E_SHARING_VIOLATION"}}};
        });
    agent.insert();
    ASSERT_TRUE(agent.waitFor(isResolved)) << "the card must be resolved once the budget is spent";
    std::this_thread::sleep_for(300ms);

    EXPECT_EQ(opens->load(), 1 + CardResolutionPolicy{}.budget().maxRetries)
        << "the first probe and every retry the budget allows, then no more";
    const auto card = agent.card();
    ASSERT_TRUE(card.has_value());
    EXPECT_EQ(card->second.at("Capabilities").get<std::uint32_t>(), 0U);

    std::vector<BusEvent> mine;
    for (const auto& e : agent.events()) {
        if (e.path == card->first) {
            mine.push_back(e);
        }
    }
    ASSERT_FALSE(mine.empty());
    EXPECT_EQ(mine.front().kind, BusEvent::Kind::Added);
    EXPECT_EQ(stringProp(mine.front().card1, "Resolution"), "resolving")
        << "the card is published before its first probe and keeps resolving through the retries";
    ASSERT_EQ(mine.size(), 2U) << "announced once, resolved once";
    EXPECT_EQ(mine.back().kind, BusEvent::Kind::Changed);
    EXPECT_EQ(stringProp(mine.back().card1, "Resolution"), "resolved");
    ASSERT_TRUE(mine.back().card1.contains("Capabilities"));
    EXPECT_EQ(mine.back().card1.at("Capabilities").get<std::uint32_t>(), 0U);
}
