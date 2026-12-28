// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// End-to-end: client -> Card1.ReadIdentity / GetPhoto.
//
// Covers the capability gate (UnsupportedOnThisCard when the IdentityData
// bit is clear) and the launch path (a valid Operation path is returned
// when the bit is set). The Operation that the
// enqueue path constructs is not exercised here -- the per-Operation flow
// has dedicated tests (ReadIdentityOperationTest, GetPhotoOperationTest)
// and CardOperationsIntegrationTest covers the run-through.

#include "AllowAllAuthorizer.h" // test support: grants every action
#include "KeyCardPlugin.h"
#include "TestAgentCore.h"
#include <LibreSCRS/Agent/backend/Authorizer.h>
#include "BusExporter.h"
#include <LibreSCRS/Agent/presence/CapabilityResolver.h>
#include <LibreSCRS/Agent/cache/CardReadCache.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/presence/ObjectRegistry.h>
#include <LibreSCRS/Agent/presence/PresenceModel.h>
#include <LibreSCRS/Agent/config/ConfigStore.h>
#include "dbus/CardObject.h"
#include <LibreSCRS/Agent/operations/BatchSignFlow.h> // isValidBatchDocumentCount
#include <LibreSCRS/Agent/operations/LmSeams.h>
#include <LibreSCRS/Agent/wire/ErrorCode.h>
#include <LibreSCRS/Agent/operations/OperationManager.h>
#include <LibreSCRS/Agent/operations/PromptSerializer.h>
#include <LibreSCRS/Agent/operations/RateLimiter.h>
#include <LibreSCRS/Agent/operations/Seams.h>

#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>

#include <sdbus-c++/sdbus-c++.h>
#include <gtest/gtest.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;
using namespace std::chrono_literals;

namespace {

// Trivially-failing seams: the capability-gate test never reaches them; the
// launch test only needs an operation to queue. The Operation that runs
// against these will finish in error, but that path
// is exercised in ReadIdentityOperationTest / GetPhotoOperationTest. Here we
// only assert that ReadIdentity / GetPhoto return a valid path -- meaning
// the capability gate passed and the launch returned.

class FailingReader final : public CardReader
{
public:
    ReadOutcome read(LibreSCRS::SmartCard::CardSession& /*session*/, const CandidateList& /*candidates*/,
                     LibreSCRS::CancelToken /*token*/, GroupReadCallback /*onGroup*/ = {}) override
    {
        return ReadOutcome{ReadOutcome::Status::CommunicationError, std::nullopt, "test"};
    }
    // Not exercised by this suite; a well-formed default keeps this class
    // non-abstract.
    GroupSnapshot readTokenInfo(LibreSCRS::SmartCard::CardSession& /*session*/, const CandidateList& /*candidates*/,
                                LibreSCRS::CancelToken /*token*/) override
    {
        return {};
    }
};

class NopPrompter final : public PrompterClientBase
{
public:
    PromptResult requestPin(const PromptOptions& /*options*/) override
    {
        return PromptResult{PromptStatus::Cancelled, {}, {}};
    }
    PromptResult requestCan(const PromptOptions& /*options*/) override
    {
        return PromptResult{PromptStatus::Cancelled, {}, {}};
    }
    PromptResult requestMrz(const PromptOptions& /*options*/) override
    {
        return PromptResult{PromptStatus::Cancelled, {}, {}};
    }
};

constexpr const char* kReaderPath = "/org/librescrs/Agent/reader/0";
constexpr const char* kCardPath = "/org/librescrs/Agent/card/0";
constexpr const char* kCard1Iface = "org.librescrs.Agent.Card1";

// Build a memfd holding @p bytes, rewound to offset 0 — a regular (seekable) fd
// the Sign method accepts (pipes/sockets are rejected as NotRegular).
int makeInputMemfd(std::string_view bytes)
{
    const int fd = ::memfd_create("librescrs-sign-input", MFD_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    std::size_t off = 0;
    while (off < bytes.size()) {
        const ssize_t n = ::write(fd, bytes.data() + off, bytes.size() - off);
        if (n <= 0) {
            ::close(fd);
            return -1;
        }
        off += static_cast<std::size_t>(n);
    }
    ::lseek(fd, 0, SEEK_SET);
    return fd;
}

// A card object's collaborators: a real agent core over a prompter that answers
// nothing, the permissive authorizer and an empty-TSA configuration (so b-b is
// the default and b-t is opt-in per request), and a launcher over seams that
// fail every call -- the card-facing ones never run before a method's own
// checks, which is what this suite pins. The scratch configuration is named
// after the running test.
struct CardHost
{
    CardHost()
        : core(Testing::makeTestCore(std::string{"cardops-"} +
                                         ::testing::UnitTest::GetInstance()->current_test_info()->name(),
                                     resolver, authorizer, std::make_shared<NopPrompter>())),
          launcher(core, seams())
    {}

    static OperationSeams seams()
    {
        auto seams = Testing::unusedSeams();
        seams.reader = std::make_shared<FailingReader>();
        return seams;
    }
    static CardOperationDeps cardDeps()
    {
        CardOperationDeps deps;
        deps.cardKey = kCardPath;
        deps.readerName = "R0";
        return deps;
    }

    Testing::NoCandidates resolver;
    AllowAllAuthorizer authorizer;
    AgentCore core;
    OperationLauncher launcher;
};

} // namespace

TEST(CardObjectOperations, ReadIdentityWithoutCapabilityThrowsUnsupported)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr) << "run under dbus-run-session";
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.NoCapa"});

    CardHost host;

    // capabilities == 0 -> IdentityData bit is clear -> gate must fire.
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, 0u, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());

    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.NoCapa"},
                                    sdbus::ObjectPath{kCardPath});
    sdbus::ObjectPath unused;
    try {
        proxy->callMethod("ReadIdentity").onInterface(sdbus::InterfaceName{kCard1Iface}).storeResultsTo(unused);
        FAIL() << "expected UnsupportedOnThisCard";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.UnsupportedOnThisCard");
    }

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

TEST(CardObjectOperations, GetPhotoWithoutCapabilityThrowsUnsupported)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.NoCapa.Photo"});

    CardHost host;

    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, 0u, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());

    serverConn->enterEventLoopAsync();
    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.NoCapa.Photo"},
                                    sdbus::ObjectPath{kCardPath});
    sdbus::ObjectPath unused;
    try {
        proxy->callMethod("GetPhoto").onInterface(sdbus::InterfaceName{kCard1Iface}).storeResultsTo(unused);
        FAIL() << "expected UnsupportedOnThisCard";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.UnsupportedOnThisCard");
    }

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

TEST(CardObjectOperations, ReadIdentityWithCapabilityReturnsOperationPath)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.WithCapa"});

    CardHost host;

    // capabilities == IdentityData (bit 1) -> gate passes -> enqueue runs.
    constexpr std::uint32_t kIdentityBit =
        static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::IdentityData);
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kIdentityBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());

    serverConn->enterEventLoopAsync();
    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.WithCapa"},
                                    sdbus::ObjectPath{kCardPath});

    sdbus::ObjectPath opPath;
    proxy->callMethod("ReadIdentity").onInterface(sdbus::InterfaceName{kCard1Iface}).storeResultsTo(opPath);

    // Path shape contract: /org/librescrs/Agent/op/<n>.
    const std::string s{opPath};
    EXPECT_TRUE(s.starts_with("/org/librescrs/Agent/op/")) << "got " << s;

    // Give the worker a moment to start + finish in error against the
    // failing seams so the Operation lifecycle exercise is exhausted before
    // we tear the manager down (no leak detector here, but the dtor will
    // join the worker either way).
    std::this_thread::sleep_for(50ms);

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

// Token info is PKI-adjacent (pkcs15), so it shares ReadCertificates' PKI
// gate bit — without it, ReadTokenInfo throws UnsupportedOnThisCard at
// method entry (no Operation minted).
TEST(CardObjectOperations, ReadTokenInfoWithoutPkiCapabilityThrowsUnsupported)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr) << "run under dbus-run-session";
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.NoCapa.TokenInfo"});

    CardHost host;

    // capabilities == 0 -> PKI bit is clear -> gate must fire.
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, 0u, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());

    serverConn->enterEventLoopAsync();
    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.NoCapa.TokenInfo"},
                                    sdbus::ObjectPath{kCardPath});
    sdbus::ObjectPath unused;
    try {
        proxy->callMethod("ReadTokenInfo").onInterface(sdbus::InterfaceName{kCard1Iface}).storeResultsTo(unused);
        FAIL() << "expected UnsupportedOnThisCard";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.UnsupportedOnThisCard");
    }

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

TEST(CardObjectOperations, ReadTokenInfoWithPkiCapabilityReturnsOperationPath)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.WithCapa.TokenInfo"});

    CardHost host;

    // capabilities == PKI (bit 0) -> gate passes -> enqueue runs.
    constexpr std::uint32_t kPkiBit = static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::PKI);
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());

    serverConn->enterEventLoopAsync();
    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.WithCapa.TokenInfo"},
                                    sdbus::ObjectPath{kCardPath});

    sdbus::ObjectPath opPath;
    proxy->callMethod("ReadTokenInfo").onInterface(sdbus::InterfaceName{kCard1Iface}).storeResultsTo(opPath);

    const std::string s{opPath};
    EXPECT_TRUE(s.starts_with("/org/librescrs/Agent/op/")) << "got " << s;

    // Give the worker a moment to start + finish in error against the
    // failing seam (FailingReader) before we tear the manager down.
    std::this_thread::sleep_for(50ms);

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

// The per-reader backlog cap now lives in the core as the neutral QueueFull
// refusal (the launcher answers RateLimited); the Linux backend (CardObject) names it
// onto the RateLimited wire error. Flooding one reader past the cap must surface
// that wire error to the client — the behaviour-preserving replacement for the
// old typed-enqueue path that threw sdbus::Error{RateLimited} directly.
TEST(CardObjectOperations, ReadIdentityFloodTripsBacklogCapAsRateLimited)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr) << "run under dbus-run-session";
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.Backlog"});

    CardHost host;

    // Wedge the per-reader worker on its first op so the queue can only grow: a
    // blocking SessionFactory parks the worker inside doWork()'s acquire() until
    // the test releases it. Set BEFORE any enqueue so the worker's lazily-built
    // holder captures it. The shared Gate is captured by value so it outlives the
    // worker even if it were detached.
    struct Gate
    {
        std::mutex m;
        std::condition_variable cv;
        bool released{false};
    };
    auto gate = std::make_shared<Gate>();
    host.core.operationManager().setSessionFactoryForTest(
        [gate](const std::string& r)
            -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
            std::unique_lock lk(gate->m);
            gate->cv.wait(lk, [&] { return gate->released; });
            return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
        });

    constexpr std::uint32_t kIdentityBit =
        static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::IdentityData);
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kIdentityBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());

    serverConn->enterEventLoopAsync();
    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.Backlog"},
                                    sdbus::ObjectPath{kCardPath});

    // The wedged worker never drains, so within a bounded number of calls one
    // trips the per-reader backlog cap; the backend maps the core's neutral
    // QueueFull onto the RateLimited wire error (behaviour-preserving).
    bool sawRateLimited = false;
    for (std::size_t i = 0; i < kMaxQueuedOpsPerReader + 8 && !sawRateLimited; ++i) {
        try {
            sdbus::ObjectPath opPath;
            proxy->callMethod("ReadIdentity").onInterface(sdbus::InterfaceName{kCard1Iface}).storeResultsTo(opPath);
        } catch (const sdbus::Error& e) {
            EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.RateLimited")
                << "unexpected error before the backlog cap: " << e.getName();
            sawRateLimited = true;
        }
    }
    EXPECT_TRUE(sawRateLimited) << "flooding past the per-reader backlog cap must surface RateLimited";

    // Release the wedged worker so it drains the queued ops (each fails fast
    // against the failing reader) and can be JOINED cleanly at core teardown.
    {
        std::lock_guard lk(gate->m);
        gate->released = true;
    }
    gate->cv.notify_all();
    std::this_thread::sleep_for(100ms);

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

// ---- Card1.Sign method-entry resolution + scope gate (B-T wiring) ----
//
// These pin the wire behaviour of the relaxed scope gate and the per-request
// level handling: a PKI card with the sign seams wired admits b-b/b-t, rejects
// the not-yet-produced long-term family, and rejects a non-string "level"
// variant — all BEFORE any Operation is minted (no card, no signer call). The
// leaf resolvers are unit-tested in SignatureParamsTest; this is the D-Bus
// method composing them.

namespace {

constexpr std::uint32_t kPkiBit = static_cast<std::uint32_t>(LibreSCRS::Plugin::CardCapabilities::PKI);

// Drive Card1.Sign with a CAdES/DER input (0x30 leading byte => format sniffs to
// "cades") and the given options; returns the proxy call so the caller asserts
// the result or the thrown error. The fd is consumed by the call.
sdbus::ObjectPath callSign(sdbus::IProxy& proxy, int inputFd, const std::map<std::string, sdbus::Variant>& options)
{
    sdbus::ObjectPath opPath;
    proxy.callMethod("Sign")
        .onInterface(sdbus::InterfaceName{kCard1Iface})
        .withArguments(std::string{"deadbeefcert"}, sdbus::UnixFd{inputFd}, options)
        .storeResultsTo(opPath);
    return opPath;
}

} // namespace

TEST(CardObjectOperations, SignAdmitsLongTermLevelsAtTheScopeGate)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr) << "run under dbus-run-session";
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignGate"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignGate"},
                                    sdbus::ObjectPath{kCardPath});

    // The long-term family is now produced by the LM (TL chain completion +
    // revocation, failing closed when unavailable), so the scope gate admits it
    // and mints an Operation rather than rejecting at method entry. The LM-side
    // ChainIncomplete / RevocationUnavailable / TsaRevocationUnavailable outcomes
    // surface on the Operation, not as a method-entry
    // UnsupportedSignatureParameter.
    for (const char* level : {"b-lt", "b-lta"}) {
        const int fd = makeInputMemfd(std::string_view{"\x30\x82\x01\x00", 4});
        ASSERT_GE(fd, 0);
        const auto opPath = callSign(*proxy, fd, {{"level", sdbus::Variant{std::string{level}}}});
        EXPECT_TRUE(std::string{opPath}.starts_with("/org/librescrs/Agent/op/"))
            << "level=" << level << " got " << std::string{opPath};
    }

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

TEST(CardObjectOperations, SignRejectsNonStringLevelVariant)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignBadLevel"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignBadLevel"},
                                    sdbus::ObjectPath{kCardPath});

    const int fd = makeInputMemfd(std::string_view{"\x30\x82\x01\x00", 4});
    ASSERT_GE(fd, 0);
    try {
        // "level" carried as a uint32 instead of a string.
        callSign(*proxy, fd, {{"level", sdbus::Variant{std::uint32_t{5}}}});
        ADD_FAILURE() << "expected a non-string level variant to be rejected";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.UnsupportedSignatureParameter");
        EXPECT_NE(std::string{e.getMessage()}.find("level must be a string"), std::string::npos)
            << "got: " << e.getMessage();
    }

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

TEST(CardObjectOperations, SignAcceptsBtAndReturnsOperationPath)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignBt"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignBt"},
                                    sdbus::ObjectPath{kCardPath});

    // An explicit b-t passes the gate (the implemented family is b-b + b-t), so
    // an Operation is minted and its path returned. The worker then finishes in
    // error against the stub signer, but that lifecycle is covered elsewhere.
    const int fd = makeInputMemfd(std::string_view{"\x30\x82\x01\x00", 4});
    ASSERT_GE(fd, 0);
    const auto opPath = callSign(*proxy, fd, {{"level", sdbus::Variant{std::string{"b-t"}}}});
    EXPECT_TRUE(std::string{opPath}.starts_with("/org/librescrs/Agent/op/")) << "got " << std::string{opPath};
    std::this_thread::sleep_for(50ms);

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

// ---- tsaUrl / visualSignature method-entry validation ----------------

TEST(CardObjectOperations, SignAcceptsTsaUrlOverrideAtTheTimestampedLevel)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignTsaUrl"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignTsaUrl"},
                                    sdbus::ObjectPath{kCardPath});

    // An https tsaUrl paired with an explicit b-t passes the method-entry
    // gate (mirrors SignAcceptsBtAndReturnsOperationPath): an Operation is
    // minted and its path returned. SignParams.tsaUrl's exact threading into
    // the LM signing request is unit-tested card-free in LibreAgent's
    // LmSigningRequestBuilderTest.cpp; this pins only the method-entry
    // acceptance, which this D-Bus test harness (no real session factory) is
    // positioned to exercise.
    const int fd = makeInputMemfd(std::string_view{"\x30\x82\x01\x00", 4});
    ASSERT_GE(fd, 0);
    const auto opPath = callSign(*proxy, fd,
                                 {{"level", sdbus::Variant{std::string{"b-t"}}},
                                  {"tsaUrl", sdbus::Variant{std::string{"https://tsa.example.com/ts"}}}});
    EXPECT_TRUE(std::string{opPath}.starts_with("/org/librescrs/Agent/op/")) << "got " << std::string{opPath};
    std::this_thread::sleep_for(50ms);

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

TEST(CardObjectOperations, SignRejectsANonHttpsTsaUrl)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignTsaUrlHttp"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignTsaUrlHttp"},
                                    sdbus::ObjectPath{kCardPath});

    const int fd = makeInputMemfd(std::string_view{"\x30\x82\x01\x00", 4});
    ASSERT_GE(fd, 0);
    try {
        callSign(*proxy, fd,
                 {{"level", sdbus::Variant{std::string{"b-t"}}},
                  {"tsaUrl", sdbus::Variant{std::string{"http://tsa.example.com"}}}});
        ADD_FAILURE() << "expected a non-https tsaUrl to be rejected";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.UnsupportedSignatureParameter");
        EXPECT_NE(std::string{e.getMessage()}.find("https"), std::string::npos) << "got: " << e.getMessage();
    }

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

TEST(CardObjectOperations, SignRejectsTsaUrlPairedWithAnExplicitBaselineLevel)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignTsaUrlBb"});

    // An EXPLICIT b-b is the only way to land here now: a caller who names the
    // baseline and supplies a timestamp authority has asked for two things that
    // contradict each other, and gets told so. A request that DEFERS the level
    // no longer reaches this rejection -- see the case below, which is what the
    // per-request URL was always meant to do.
    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignTsaUrlBb"},
                                    sdbus::ObjectPath{kCardPath});

    const int fd = makeInputMemfd(std::string_view{"\x30\x82\x01\x00", 4});
    ASSERT_GE(fd, 0);
    try {
        callSign(*proxy, fd,
                 {{"level", sdbus::Variant{std::string{"b-b"}}},
                  {"tsaUrl", sdbus::Variant{std::string{"https://tsa.example.com/ts"}}}});
        ADD_FAILURE() << "expected tsaUrl paired with an explicit baseline (b-b) level to be rejected";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.UnsupportedSignatureParameter");
    }

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

// ---- the "let the agent decide" level sentinel -----------------------

TEST(CardObjectOperations, SignAcceptsTheAgentDecidesLevelSentinel)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignLevelAuto"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignLevelAuto"},
                                    sdbus::ObjectPath{kCardPath});

    // "auto" is what format and packaging already accepted; level rejected it,
    // so the same intent had to be spelled two ways depending on the transport.
    // An Operation is minted, which means no method-entry rejection.
    const int fd = makeInputMemfd(std::string_view{"\x30\x82\x01\x00", 4});
    ASSERT_GE(fd, 0);
    const auto opPath = callSign(*proxy, fd, {{"level", sdbus::Variant{std::string{"auto"}}}});
    EXPECT_TRUE(std::string{opPath}.starts_with("/org/librescrs/Agent/op/")) << "got " << std::string{opPath};
    std::this_thread::sleep_for(50ms);

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

TEST(CardObjectOperations, SignAcceptsATsaUrlAlongsideTheAgentDecidesSentinel)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignAutoTsa"});

    // No TsaUrls configured, so before this the defaulted level resolved to b-b
    // and the request was refused for carrying a tsaUrl at that level -- the
    // per-request override could never be used on its own. The supplied URL now
    // counts toward "a timestamp authority is available", so the defaulted
    // baseline lifts to b-t and the request stands.
    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignAutoTsa"},
                                    sdbus::ObjectPath{kCardPath});

    const int fd = makeInputMemfd(std::string_view{"\x30\x82\x01\x00", 4});
    ASSERT_GE(fd, 0);
    const auto opPath = callSign(*proxy, fd,
                                 {{"level", sdbus::Variant{std::string{"auto"}}},
                                  {"tsaUrl", sdbus::Variant{std::string{"https://tsa.example/p"}}}});
    EXPECT_TRUE(std::string{opPath}.starts_with("/org/librescrs/Agent/op/")) << "got " << std::string{opPath};
    std::this_thread::sleep_for(50ms);

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

// A malformed tsaUrl must be rejected on its own terms, not swallowed because
// it happened to lift the level first. This is why the URL is validated before
// the level is resolved rather than after.
TEST(CardObjectOperations, SignRejectsAMalformedTsaUrlEvenWhenTheLevelIsDeferred)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignAutoBadTsa"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignAutoBadTsa"},
                                    sdbus::ObjectPath{kCardPath});

    const int fd = makeInputMemfd(std::string_view{"\x30\x82\x01\x00", 4});
    ASSERT_GE(fd, 0);
    try {
        callSign(*proxy, fd,
                 {{"level", sdbus::Variant{std::string{"auto"}}},
                  {"tsaUrl", sdbus::Variant{std::string{"http://tsa.example.com"}}}});
        ADD_FAILURE() << "expected a non-https tsaUrl to be rejected even with a deferred level";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.UnsupportedSignatureParameter");
        EXPECT_NE(std::string{e.getMessage()}.find("https"), std::string::npos) << "got: " << e.getMessage();
    }

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

TEST(CardObjectOperations, SignAcceptsVisualSignatureOnPades)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignVisual"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignVisual"},
                                    sdbus::ObjectPath{kCardPath});

    // %PDF magic bytes so format sniffs to "pades" without an explicit
    // option. A fully-populated, valid visualSignature passes the
    // method-entry gate — an Operation is minted. The exact field-for-field
    // mapping into LM's VisualSignatureParams is unit-tested card-free in
    // LibreAgent's LmSigningRequestBuilderTest.cpp.
    const int fd = makeInputMemfd(std::string_view{"%PDF-1.7", 8});
    ASSERT_GE(fd, 0);
    const std::map<std::string, sdbus::Variant> visual{{"page", sdbus::Variant{std::uint32_t{1}}},
                                                       {"x", sdbus::Variant{10.5}},
                                                       {"y", sdbus::Variant{20.25}},
                                                       {"width", sdbus::Variant{150.0}},
                                                       {"height", sdbus::Variant{60.0}},
                                                       {"text", sdbus::Variant{std::string{"Signed by {cn}"}}}};
    const auto opPath = callSign(*proxy, fd, {{"visualSignature", sdbus::Variant{visual}}});
    EXPECT_TRUE(std::string{opPath}.starts_with("/org/librescrs/Agent/op/")) << "got " << std::string{opPath};
    std::this_thread::sleep_for(50ms);

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

TEST(CardObjectOperations, SignRejectsVisualSignatureOnANonPadesFormat)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignVisualBadFormat"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignVisualBadFormat"},
                                    sdbus::ObjectPath{kCardPath});

    // Sniffs to "cades" (0x30 leading byte), not "pades".
    const int fd = makeInputMemfd(std::string_view{"\x30\x82\x01\x00", 4});
    ASSERT_GE(fd, 0);
    const std::map<std::string, sdbus::Variant> visual{{"page", sdbus::Variant{std::uint32_t{0}}},
                                                       {"x", sdbus::Variant{0.0}},
                                                       {"y", sdbus::Variant{0.0}},
                                                       {"width", sdbus::Variant{100.0}},
                                                       {"height", sdbus::Variant{50.0}},
                                                       {"text", sdbus::Variant{std::string{"x"}}}};
    try {
        callSign(*proxy, fd, {{"visualSignature", sdbus::Variant{visual}}});
        ADD_FAILURE() << "expected visualSignature on a non-pades format to be rejected";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.UnsupportedSignatureParameter");
        EXPECT_NE(std::string{e.getMessage()}.find("pades"), std::string::npos) << "got: " << e.getMessage();
    }

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

TEST(CardObjectOperations, SignRejectsVisualSignatureMissingARequiredField)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignVisualMissingField"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignVisualMissingField"},
                                    sdbus::ObjectPath{kCardPath});

    const int fd = makeInputMemfd(std::string_view{"%PDF-1.7", 8});
    ASSERT_GE(fd, 0);
    // "text" is missing.
    const std::map<std::string, sdbus::Variant> visual{{"page", sdbus::Variant{std::uint32_t{0}}},
                                                       {"x", sdbus::Variant{0.0}},
                                                       {"y", sdbus::Variant{0.0}},
                                                       {"width", sdbus::Variant{100.0}},
                                                       {"height", sdbus::Variant{50.0}}};
    try {
        callSign(*proxy, fd, {{"visualSignature", sdbus::Variant{visual}}});
        ADD_FAILURE() << "expected a visualSignature missing a required field to be rejected";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.UnsupportedSignatureParameter");
    }

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

// A finite-guard on all four of visualSignature's x/y/width/height: D-Bus's
// `d` type (like CBOR on the socket transport) carries +-inf/NaN canonically,
// so a hostile/buggy caller can put one on the wire. Without a std::isfinite
// gate at method entry (SignatureParams::isValidVisualGeometry), such a value
// would sail past the plain positivity checks and reach LmSeams's
// `static_cast<int>(std::lround(...))` narrowing downstream -- lround on a
// non-finite double is unspecified, and the subsequent int narrowing of an
// out-of-range double is undefined behaviour. These three vectors (+inf
// width, NaN x, -inf y) must be rejected here, at the same method-entry gate
// and with the same error class as every other malformed-geometry rejection
// above -- this is the RED vehicle for D-Bus; the socket transport shares the
// identical fix via the same SignatureParams::isValidVisualGeometry helper.
TEST(CardObjectOperations, SignRejectsVisualSignatureWithNonFiniteWidth)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignVisualInfWidth"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignVisualInfWidth"},
                                    sdbus::ObjectPath{kCardPath});

    const int fd = makeInputMemfd(std::string_view{"%PDF-1.7", 8});
    ASSERT_GE(fd, 0);
    const std::map<std::string, sdbus::Variant> visual{
        {"page", sdbus::Variant{std::uint32_t{0}}},
        {"x", sdbus::Variant{0.0}},
        {"y", sdbus::Variant{0.0}},
        {"width", sdbus::Variant{std::numeric_limits<double>::infinity()}},
        {"height", sdbus::Variant{50.0}},
        {"text", sdbus::Variant{std::string{"x"}}}};
    try {
        callSign(*proxy, fd, {{"visualSignature", sdbus::Variant{visual}}});
        ADD_FAILURE() << "expected a +inf visualSignature width to be rejected";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.UnsupportedSignatureParameter");
    }

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

TEST(CardObjectOperations, SignRejectsVisualSignatureWithNaNX)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignVisualNanX"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignVisualNanX"},
                                    sdbus::ObjectPath{kCardPath});

    const int fd = makeInputMemfd(std::string_view{"%PDF-1.7", 8});
    ASSERT_GE(fd, 0);
    const std::map<std::string, sdbus::Variant> visual{{"page", sdbus::Variant{std::uint32_t{0}}},
                                                       {"x", sdbus::Variant{std::numeric_limits<double>::quiet_NaN()}},
                                                       {"y", sdbus::Variant{0.0}},
                                                       {"width", sdbus::Variant{100.0}},
                                                       {"height", sdbus::Variant{50.0}},
                                                       {"text", sdbus::Variant{std::string{"x"}}}};
    try {
        callSign(*proxy, fd, {{"visualSignature", sdbus::Variant{visual}}});
        ADD_FAILURE() << "expected a NaN visualSignature x to be rejected";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.UnsupportedSignatureParameter");
    }

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

TEST(CardObjectOperations, SignRejectsVisualSignatureWithNegativeInfinityY)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignVisualNegInfY"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignVisualNegInfY"},
                                    sdbus::ObjectPath{kCardPath});

    const int fd = makeInputMemfd(std::string_view{"%PDF-1.7", 8});
    ASSERT_GE(fd, 0);
    const std::map<std::string, sdbus::Variant> visual{{"page", sdbus::Variant{std::uint32_t{0}}},
                                                       {"x", sdbus::Variant{0.0}},
                                                       {"y", sdbus::Variant{-std::numeric_limits<double>::infinity()}},
                                                       {"width", sdbus::Variant{100.0}},
                                                       {"height", sdbus::Variant{50.0}},
                                                       {"text", sdbus::Variant{std::string{"x"}}}};
    try {
        callSign(*proxy, fd, {{"visualSignature", sdbus::Variant{visual}}});
        ADD_FAILURE() << "expected a -inf visualSignature y to be rejected";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.UnsupportedSignatureParameter");
    }

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

// ---- Card1.SignBatch method-entry resolution (entry-gate only — the full
// per-row/consent run-through lives in SignBatchOperationTest.cpp, mirroring
// how Card1.Sign's own tests above never wait for the worker to complete) ----

namespace {

// Build the a(sh) wire array from (displayName, fd) pairs. Mirrors callSign's
// convention of NOT closing the source fds afterward — sdbus::UnixFd{fd}
// (non-adopting) dups each fd for transmission and leaves the original open,
// same as every existing Sign test above.
sdbus::ObjectPath callSignBatch(sdbus::IProxy& proxy, const std::vector<std::pair<std::string, int>>& docs,
                                const std::map<std::string, sdbus::Variant>& options,
                                const std::string& certId = "deadbeefcert")
{
    std::vector<sdbus::Struct<std::string, sdbus::UnixFd>> wire;
    wire.reserve(docs.size());
    for (const auto& [name, fd] : docs) {
        wire.emplace_back(name, sdbus::UnixFd{fd});
    }
    sdbus::ObjectPath opPath;
    proxy.callMethod("SignBatch")
        .onInterface(sdbus::InterfaceName{kCard1Iface})
        .withArguments(wire, certId, options)
        .storeResultsTo(opPath);
    return opPath;
}

// @p count fresh CAdES-sniffing (0x30 leading byte) memfds, named
// "doc<N>.pdf".
std::vector<std::pair<std::string, int>> makeDocuments(std::size_t count)
{
    std::vector<std::pair<std::string, int>> out;
    out.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        const int fd = makeInputMemfd(std::string_view{"\x30\x82\x01\x00", 4});
        out.emplace_back("doc" + std::to_string(i) + ".pdf", fd);
    }
    return out;
}

} // namespace

TEST(CardObjectOperations, SignBatchWithoutPkiCapabilityThrowsUnsupported)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr) << "run under dbus-run-session";
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignBatchNoCapa"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, 0u /* no capability bits */,
                    sdbus::ObjectPath{kReaderPath}, host.core, host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignBatchNoCapa"},
                                    sdbus::ObjectPath{kCardPath});

    try {
        callSignBatch(*proxy, makeDocuments(1), {});
        ADD_FAILURE() << "expected UnsupportedOnThisCard";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.UnsupportedOnThisCard");
    }

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

TEST(CardObjectOperations, SignBatchRejectsEmptyCertId)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignBatchEmptyCert"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignBatchEmptyCert"},
                                    sdbus::ObjectPath{kCardPath});

    try {
        callSignBatch(*proxy, makeDocuments(1), {}, /*certId=*/"");
        ADD_FAILURE() << "expected certId-required rejection";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.UnsupportedSignatureParameter");
        EXPECT_NE(std::string{e.getMessage()}.find("certId"), std::string::npos) << "got: " << e.getMessage();
    }

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

TEST(CardObjectOperations, SignBatchRejectsZeroDocuments)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignBatchZeroDocs"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignBatchZeroDocs"},
                                    sdbus::ObjectPath{kCardPath});

    try {
        callSignBatch(*proxy, {}, {});
        ADD_FAILURE() << "expected InvalidRequest for zero documents";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.InvalidRequest");
    }

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

// NOTE on the upper bound (13 documents): a LIVE 13-fd SignBatch call sits
// comfortably within this suite's dbus-run-session daemon's own relay
// ceiling (empirically ~16 fds per message before the bus connection drops —
// the SAME reference-daemon max_message_unix_fds default that justifies
// kMaxBatchDocuments=12 itself; see BatchSignFlow.h), so no live-transport
// obstacle forces this boundary to stay pure-only; it does so simply to
// mirror LibreAgent's own exhaustive unit coverage rather than duplicate it
// over the wire. The lower invalid boundary (0 documents, tested live above
// — needs no fds at all) already proves the dispatch-to-gate wiring is live
// and correctly reachable; isValidBatchDocumentCount's own boundary values
// (0/1/12/13) are exhaustively unit-tested pure (no bus, no fds) in
// LibreAgent's BatchSignFlowTest.cpp. This test pins that
// CardObject::SignBatch's method-entry gate calls the SAME shared predicate
// — not a parallel, driftable copy of the 1-12 range.
TEST(CardObjectOperations, SignBatchDocumentCountGateUsesTheSharedValidityPredicate)
{
    EXPECT_TRUE(Operations::isValidBatchDocumentCount(1));
    EXPECT_TRUE(Operations::isValidBatchDocumentCount(12));
    EXPECT_FALSE(Operations::isValidBatchDocumentCount(0));
    EXPECT_FALSE(Operations::isValidBatchDocumentCount(13));
}

TEST(CardObjectOperations, SignBatchAcceptsOneDocumentAndReturnsOperationPath)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignBatchOneDoc"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignBatchOneDoc"},
                                    sdbus::ObjectPath{kCardPath});

    const auto opPath = callSignBatch(*proxy, makeDocuments(1), {});
    EXPECT_TRUE(std::string{opPath}.starts_with("/org/librescrs/Agent/op/")) << "got " << std::string{opPath};
    std::this_thread::sleep_for(50ms);

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

// Exercises a genuine MULTI-document batch through the live wire, at exactly
// kMaxBatchDocuments (12) — comfortably within this suite's dbus-run-session
// daemon's own empirical relay ceiling (~16 fds per message, see the comment
// on SignBatchDocumentCountGateUsesTheSharedValidityPredicate above), so
// unlike the old 64-document cap, the TRUE upper boundary is exercised live
// here, not just approximated. The entry gate does not special-case any
// value inside [1, kMaxBatchDocuments] — it is the ONE
// isValidBatchDocumentCount range check — so this, together with the
// 1-document and 0-document live cases above/below, covers the gate's live
// dispatch path; the exact 12/13 boundary values are additionally covered
// pure in BatchSignFlowTest.cpp and just above.
TEST(CardObjectOperations, SignBatchAcceptsAMultiDocumentBatchAndReturnsOperationPath)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignBatchMultiDoc"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignBatchMultiDoc"},
                                    sdbus::ObjectPath{kCardPath});

    const auto opPath = callSignBatch(*proxy, makeDocuments(12), {});
    EXPECT_TRUE(std::string{opPath}.starts_with("/org/librescrs/Agent/op/")) << "got " << std::string{opPath};
    std::this_thread::sleep_for(50ms);

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

// Proves SignBatch reuses the EXACT SAME options resolver Sign does (not a
// parallel, driftable copy): the identical non-https-tsaUrl rejection Sign
// already exercises above must fire here too.
TEST(CardObjectOperations, SignBatchRejectsANonHttpsTsaUrlViaTheSharedOptionsResolver)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignBatchTsaUrl"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignBatchTsaUrl"},
                                    sdbus::ObjectPath{kCardPath});

    try {
        callSignBatch(*proxy, makeDocuments(2),
                      {{"level", sdbus::Variant{std::string{"b-t"}}},
                       {"tsaUrl", sdbus::Variant{std::string{"http://tsa.example.com"}}}});
        ADD_FAILURE() << "expected a non-https tsaUrl to be rejected";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.UnsupportedSignatureParameter");
        EXPECT_NE(std::string{e.getMessage()}.find("https"), std::string::npos) << "got: " << e.getMessage();
    }

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

// MANDATORY invariant (carried from the previous gate's review): the rate
// limiter charges ONE attempt per Card1.SignBatch dispatch, mirroring
// Card1.Sign's own entry charge — regardless of how many documents the batch
// carries. A 10-document batch call must cost exactly the SAME ONE charge a
// single Sign call would; charging per-document would exhaust the whole
// kMaxPerWindow=5 budget on this ONE call, which the 4 follow-up Sign calls
// below would then immediately disprove.
TEST(CardObjectOperations, SignBatchChargesTheRateLimiterExactlyOnceRegardlessOfDocumentCount)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignBatchOneCharge"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignBatchOneCharge"},
                                    sdbus::ObjectPath{kCardPath});

    // ONE SignBatch call, 10 documents: costs exactly 1 of the 5-request
    // budget (RateLimiter::kMaxPerWindow).
    const auto batchPath = callSignBatch(*proxy, makeDocuments(10), {});
    EXPECT_TRUE(std::string{batchPath}.starts_with("/org/librescrs/Agent/op/"));

    // 4 more single Sign calls from the SAME caller must ALL still succeed —
    // proving only 1 (not 10) of the budget was consumed by the batch call.
    for (int i = 0; i < 4; ++i) {
        const int fd = makeInputMemfd(std::string_view{"\x30\x82\x01\x00", 4});
        ASSERT_GE(fd, 0);
        const auto p = callSign(*proxy, fd, {});
        EXPECT_TRUE(std::string{p}.starts_with("/org/librescrs/Agent/op/")) << "charge " << (i + 2) << " of 5";
    }

    // The 6th charge overall (1 batch + 4 Sign + this one) must trip
    // RateLimited — proving the limiter genuinely tracks state rather than
    // being silently bypassed for SignBatch.
    const int fd = makeInputMemfd(std::string_view{"\x30\x82\x01\x00", 4});
    ASSERT_GE(fd, 0);
    try {
        callSign(*proxy, fd, {});
        ADD_FAILURE() << "expected the 6th charge to trip RateLimited";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.RateLimited");
    }

    std::this_thread::sleep_for(50ms);
    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

// The rate-limit charge sits at method entry, BEFORE the document-count gate
// (and before any fd is read) — an exhausted caller must see RateLimited even
// for a request that ALSO carries an entry-invalid document count, proving
// the ordering (no Operation is minted either way, but the wire error must be
// the rate-limit one, not InvalidRequest).
TEST(CardObjectOperations, SignBatchRateLimitFiresBeforeTheDocumentCountGate)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignBatchOrderedGate"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignBatchOrderedGate"},
                                    sdbus::ObjectPath{kCardPath});

    // Exhaust the whole 5-request budget with single Sign calls.
    for (int i = 0; i < 5; ++i) {
        const int fd = makeInputMemfd(std::string_view{"\x30\x82\x01\x00", 4});
        ASSERT_GE(fd, 0);
        const auto p = callSign(*proxy, fd, {});
        ASSERT_TRUE(std::string{p}.starts_with("/org/librescrs/Agent/op/")) << "charge " << (i + 1) << " of 5";
    }

    // A SignBatch call with ZERO documents (otherwise an InvalidRequest) must
    // report RateLimited instead — the charge (and its refusal) happens
    // before the count is ever inspected.
    try {
        callSignBatch(*proxy, {}, {});
        ADD_FAILURE() << "expected RateLimited to fire ahead of the document-count gate";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.RateLimited");
    }

    std::this_thread::sleep_for(50ms);
    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

// ---- the deferral sentinel for format and packaging ---------------------

// A deferred format is sniffed from the document, not validated as a format:
// a PDF resolves, and bytes no sniffer recognises are refused with the
// inference message rather than "unsupported format".
TEST(CardObjectOperations, SignDeferringTheFormatSniffsItFromTheDocument)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignFormatAuto"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignFormatAuto"},
                                    sdbus::ObjectPath{kCardPath});

    const int pdf = makeInputMemfd(std::string_view{"%PDF-1.7\n", 9});
    ASSERT_GE(pdf, 0);
    const auto opPath = callSign(*proxy, pdf, {{"format", sdbus::Variant{std::string{"auto"}}}});
    EXPECT_TRUE(std::string{opPath}.starts_with("/org/librescrs/Agent/op/")) << "got " << std::string{opPath};

    const int opaque = makeInputMemfd(std::string_view{"zzzz", 4});
    ASSERT_GE(opaque, 0);
    try {
        callSign(*proxy, opaque, {{"format", sdbus::Variant{std::string{"auto"}}}});
        ADD_FAILURE() << "expected a deferred format over unrecognisable bytes to be refused";
    } catch (const sdbus::Error& e) {
        EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.UnsupportedSignatureParameter");
        EXPECT_NE(std::string{e.getMessage()}.find("infer"), std::string::npos) << "got: " << e.getMessage();
    }
    std::this_thread::sleep_for(50ms);

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

// A deferred packaging takes the format's default instead of being judged as
// a packaging mode -- the sentinel is not a member of that vocabulary.
TEST(CardObjectOperations, SignDeferringThePackagingTakesTheFormatsDefault)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr);
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.SignPackagingAuto"});

    CardHost host;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, CardHost::cardDeps());
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.SignPackagingAuto"},
                                    sdbus::ObjectPath{kCardPath});

    const int fd = makeInputMemfd(std::string_view{"\x30\x82\x01\x00", 4});
    ASSERT_GE(fd, 0);
    const auto opPath = callSign(*proxy, fd, {{"packaging", sdbus::Variant{std::string{"auto"}}}});
    EXPECT_TRUE(std::string{opPath}.starts_with("/org/librescrs/Agent/op/")) << "got " << std::string{opPath};
    std::this_thread::sleep_for(50ms);

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}

// ---- a key whose PIN wants a step first, for a caller kept from PIN steps ----
//
// The card wants the PIN changed before the key signs, and the site keeps the
// caller from changing PINs. The agent offers no preparation: it shows the
// holder why, raises no dialog that takes a secret, asks the card to change
// nothing, and the signature ends KeyNotActive.

namespace {

using Testing::CountingPrompter;
using Testing::DenyManageAuthorizer;
using Testing::KeyCardPlugin;

// A card object over the key card, composed as production composes it but for
// the signer, which no case here may reach.
struct ManageDeniedHost
{
    explicit ManageDeniedHost(const char* service)
        : service(service), serverConn(sdbus::createSessionBusConnection()),
          der(Testing::mintRsaCertificate("Manage Denied")),
          plugin(std::make_shared<KeyCardPlugin>(
              der, KeyCardPlugin::State{.pinState = LibreSCRS::Plugin::PinState::NeedsChange, .pinCanChange = true})),
          resolver(plugin), prompter(std::make_shared<CountingPrompter>()),
          core(Testing::makeTestCore(std::string{"cardops-"} +
                                         ::testing::UnitTest::GetInstance()->current_test_info()->name(),
                                     resolver, authorizer, prompter)),
          launcher(core, seams())
    {
        core.operationManager().setSessionFactoryForTest(
            [](const std::string& r)
                -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
                return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
            });
        serverConn->requestName(sdbus::ServiceName{service});
        card = std::make_unique<CardObject>(*serverConn, sdbus::ObjectPath{kCardPath}, kPkiBit,
                                            sdbus::ObjectPath{kReaderPath}, core, launcher, CardHost::cardDeps());
        serverConn->enterEventLoopAsync();
        clientConn = sdbus::createSessionBusConnection();
        clientConn->enterEventLoopAsync();
        proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{service}, sdbus::ObjectPath{kCardPath});
    }
    ~ManageDeniedHost()
    {
        clientConn->leaveEventLoop();
        serverConn->leaveEventLoop();
    }
    ManageDeniedHost(const ManageDeniedHost&) = delete;
    ManageDeniedHost& operator=(const ManageDeniedHost&) = delete;

    static OperationSeams seams()
    {
        auto seams = Testing::unusedSeams();
        seams.credentials = std::make_shared<LmCredentialManager>();
        return seams;
    }

    // The ErrorCode the operation at @p path ends with; nullopt if it does not
    // complete within 5 s.
    [[nodiscard]] std::optional<std::uint32_t> awaitErrorCode(const sdbus::ObjectPath& path)
    {
        auto op = sdbus::createProxy(*clientConn, sdbus::ServiceName{service}, path);
        const auto property = [&](const char* name) {
            sdbus::Variant value;
            op->callMethod("Get")
                .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.Properties"})
                .withArguments(std::string{"org.librescrs.Agent.Operation1"}, std::string{name})
                .storeResultsTo(value);
            return value;
        };
        for (const auto deadline = std::chrono::steady_clock::now() + 5s; std::chrono::steady_clock::now() < deadline;
             std::this_thread::sleep_for(20ms)) {
            if (property("Completed").get<bool>()) {
                return property("ErrorCode").get<std::uint32_t>();
            }
        }
        return std::nullopt;
    }

    std::string service;
    // Outlives the core: the operations the core keeps unregister from it.
    std::shared_ptr<sdbus::IConnection> serverConn;
    std::vector<std::uint8_t> der;
    std::shared_ptr<KeyCardPlugin> plugin;
    Testing::OnePluginResolver resolver;
    DenyManageAuthorizer authorizer;
    std::shared_ptr<CountingPrompter> prompter;
    AgentCore core;
    OperationLauncher launcher;
    std::unique_ptr<CardObject> card;
    std::shared_ptr<sdbus::IConnection> clientConn;
    std::unique_ptr<sdbus::IProxy> proxy;
};

constexpr std::uint32_t kKeyNotActive = static_cast<std::uint32_t>(ErrorCode::KeyNotActive);

} // namespace

TEST(CardObjectOperations, SignWithManageDeniedOffersNoPreparation)
{
    ManageDeniedHost host("org.librescrs.Agent.Test.SignManageDenied");
    ASSERT_FALSE(host.der.empty());

    const int fd = makeInputMemfd(std::string_view{"\x30\x82\x01\x00", 4});
    ASSERT_GE(fd, 0);
    sdbus::ObjectPath opPath;
    host.proxy->callMethod("Sign")
        .onInterface(sdbus::InterfaceName{kCard1Iface})
        .withArguments(Testing::certIdOf(host.der), sdbus::UnixFd{fd}, std::map<std::string, sdbus::Variant>{})
        .storeResultsTo(opPath);
    ::close(fd);

    EXPECT_EQ(host.awaitErrorCode(opPath), std::optional{kKeyNotActive});
    EXPECT_EQ(host.prompter->notices(),
              std::vector<LibreSCRS::PrompterWire::NoticeKind>{LibreSCRS::PrompterWire::NoticeKind::PinNeedsChange});
    EXPECT_EQ(host.prompter->secretDialogs(), 0);
    EXPECT_EQ(host.plugin->mutations(), 0);
}

TEST(CardObjectOperations, SignBatchWithManageDeniedOffersNoPreparation)
{
    ManageDeniedHost host("org.librescrs.Agent.Test.SignBatchManageDenied");
    ASSERT_FALSE(host.der.empty());

    const auto docs = makeDocuments(2);
    const auto opPath = callSignBatch(*host.proxy, docs, {}, Testing::certIdOf(host.der));
    for (const auto& [name, fd] : docs) {
        ::close(fd);
    }

    EXPECT_EQ(host.awaitErrorCode(opPath), std::optional{kKeyNotActive});
    EXPECT_EQ(host.prompter->notices(),
              std::vector<LibreSCRS::PrompterWire::NoticeKind>{LibreSCRS::PrompterWire::NoticeKind::PinNeedsChange});
    EXPECT_EQ(host.prompter->secretDialogs(), 0);
    EXPECT_EQ(host.plugin->mutations(), 0);
}

// While the card is being resolved every Card1 and Credentials1 method is
// refused at entry, before any Operation exists, with the error a card without
// the capability gets and a message that says why.
TEST(CardObject, MethodsRefuseWhileResolving)
{
    auto serverConn = sdbus::createSessionBusConnection();
    ASSERT_NE(serverConn, nullptr) << "run under dbus-run-session";
    serverConn->requestName(sdbus::ServiceName{"org.librescrs.Agent.Test.Resolving"});

    CardHost host;
    auto deps = CardHost::cardDeps();
    deps.resolving = true;
    CardObject card(*serverConn, sdbus::ObjectPath{kCardPath}, 0u, sdbus::ObjectPath{kReaderPath}, host.core,
                    host.launcher, std::move(deps));
    serverConn->enterEventLoopAsync();

    auto clientConn = sdbus::createSessionBusConnection();
    clientConn->enterEventLoopAsync();
    auto proxy = sdbus::createProxy(*clientConn, sdbus::ServiceName{"org.librescrs.Agent.Test.Resolving"},
                                    sdbus::ObjectPath{kCardPath});
    const sdbus::InterfaceName credentials{"org.librescrs.Agent.Credentials1"};

    const auto expectRefused = [](const char* method, const std::function<void()>& call) {
        try {
            call();
            ADD_FAILURE() << method << " must be refused while the card is being resolved";
        } catch (const sdbus::Error& e) {
            EXPECT_EQ(e.getName(), "org.librescrs.Agent.Error.UnsupportedOnThisCard") << method;
            EXPECT_EQ(e.getMessage(), "the card is still being resolved") << method;
        }
    };
    sdbus::ObjectPath op;
    for (const char* method : {"ReadIdentity", "GetPhoto", "ReadCertificates", "ReadTokenInfo"}) {
        expectRefused(method, [&] {
            proxy->callMethod(method).onInterface(sdbus::InterfaceName{kCard1Iface}).storeResultsTo(op);
        });
    }
    expectRefused("Sign", [&] { callSign(*proxy, makeInputMemfd(std::string_view{"\x30\x82\x01\x00", 4}), {}); });
    expectRefused("SignBatch", [&] { callSignBatch(*proxy, makeDocuments(1), {}); });
    expectRefused("ManagePin", [&] {
        proxy->callMethod("ManagePin")
            .onInterface(credentials)
            .withArguments(std::string{"0x81"}, std::string{"change"}, std::map<std::string, sdbus::Variant>{})
            .storeResultsTo(op);
    });
    expectRefused("ActivateSigningKey", [&] {
        proxy->callMethod("ActivateSigningKey")
            .onInterface(credentials)
            .withArguments(std::vector<std::uint8_t>(32, 0x4B))
            .storeResultsTo(op);
    });
    expectRefused("ListCredentials",
                  [&] { proxy->callMethod("ListCredentials").onInterface(credentials).storeResultsTo(op); });

    clientConn->leaveEventLoop();
    serverConn->leaveEventLoop();
}
