# SPDX-License-Identifier: LGPL-2.1-or-later
find_package(GTest REQUIRED)

# D-Bus tests run on a private session bus; resolve dbus-run-session up front so
# any test below can wrap its command in ${DBUS_RUN_SESSION}.
find_program(DBUS_RUN_SESSION dbus-run-session REQUIRED)

# The platform-neutral unit tests (flows, scheduler, presence model, caches,
# lease/broker policy, value types, the backend fakes) moved with the core to
# the librescrs-agent repo and run there. What remains here exercises the Linux
# backend: the sdbus frontend, the interface implementations, the memfd
# transport, and the D-Bus integration surface. Each still links
# LibreLinuxAgentCore, which transitively pulls the imported LibreAgent::Core.

add_executable(ConfigPathsTest ConfigPathsTest.cpp)
target_link_libraries(ConfigPathsTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(ConfigPathsTest)

# The plugin-directory cascade and the report it produces. Bus-free: the
# resolution is injected (no mutated environment) and the end-to-end cases drive
# a real CardPluginService over a temp directory with an injected log sink.
add_executable(PluginDirectoryTest PluginDirectoryTest.cpp)
target_link_libraries(PluginDirectoryTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(PluginDirectoryTest)

add_executable(CallerIdentityTest CallerIdentityTest.cpp)
target_link_libraries(CallerIdentityTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(CallerIdentityTest)

# The version guard in front of every prompt: pure policy over a single read.
add_executable(PrompterCapabilityTest PrompterCapabilityTest.cpp)
target_link_libraries(PrompterCapabilityTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(PrompterCapabilityTest)

# Pure helpers of the polkit authorizer (no live polkit daemon required).
add_executable(PolkitAuthorizerTest PolkitAuthorizerTest.cpp)
target_link_libraries(PolkitAuthorizerTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(PolkitAuthorizerTest)

# The gate a grant runs under after an asynchronous authorization: the
# object's destructor waits for a running grant, and a late one runs nothing.
add_executable(GrantGateTest GrantGateTest.cpp)
target_link_libraries(GrantGateTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(GrantGateTest)

# The BusExporter driven directly: loop marshaling, the presence object tree,
# the reader label and client-disconnect handlers (needs a private session bus).
add_executable(BusExporterTest BusExporterTest.cpp)
target_link_libraries(BusExporterTest PRIVATE
    LibreLinuxAgentCore
    LibreAgent::TestSupport # AllowAllAuthorizer
    PkgConfig::Systemd # the post/postAfter marshal test drives an sd-event loop directly
    GTest::gtest
    GTest::gtest_main)
libreagent_private_session_bus(BusExporterTest)
# A wedged test under dbus-run-session must fail in minutes, not consume the
# runner's whole wall: every bus-backed test below carries an explicit timeout.
libreagent_gtest_discover_tests(BusExporterTest
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

# Static/source guard: the deferred-publish worker hop must marshal back through the
# transport-handed-out post sink, never a concrete transport poster member. Reads the
# shipped source, so it needs no bus and no link against the agent core.
add_executable(TransportCaptureGuardTest TransportCaptureGuardTest.cpp)
target_compile_definitions(TransportCaptureGuardTest PRIVATE
    LIBRELINUX_AGENTFRONTEND_CPP="${CMAKE_CURRENT_SOURCE_DIR}/../src/AgentFrontend.cpp"
    LIBRELINUX_BUSEXPORTER_CPP="${CMAKE_CURRENT_SOURCE_DIR}/../src/BusExporter.cpp"
    LIBRELINUX_BUSEXPORTER_H="${CMAKE_CURRENT_SOURCE_DIR}/../src/BusExporter.h"
    LIBRELINUX_AGENTSERVICE_CPP="${CMAKE_CURRENT_SOURCE_DIR}/../src/AgentService.cpp"
    LIBRELINUX_CARDOBJECT_CPP="${CMAKE_CURRENT_SOURCE_DIR}/../src/dbus/CardObject.cpp")
target_link_libraries(TransportCaptureGuardTest PRIVATE
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(TransportCaptureGuardTest)

# Ownership guard: the card operations belong to the agent core, not to this
# backend. Shape rules read off the shipped source (TransportCaptureGuardTest
# pattern) — no agent library, no bus, no middleware.
add_executable(HostOperationOwnershipTest HostOperationOwnershipTest.cpp)
target_compile_definitions(HostOperationOwnershipTest PRIVATE
    LIBRESCRS_HOST_SRC_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../src")
target_link_libraries(HostOperationOwnershipTest PRIVATE
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(HostOperationOwnershipTest)

# Ordered-teardown regression for AgentService::quiesce(): the inbound presence
# source stops before the core observers are severed, and crypto workers wedged in
# a blocking prompt drain on the quiesce cancel so teardown stays bounded (no bus —
# it drives the core registry + OperationManager collaborators directly).
add_executable(AgentShutdownUnderLoadTest AgentShutdownUnderLoadTest.cpp)
target_link_libraries(AgentShutdownUnderLoadTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(AgentShutdownUnderLoadTest)

# Teeth test for the qualified-sign path's LM-seam keep-alive (the last
# abandoned-worker gap): an abandoned sign op must co-own its signing seam share so
# the seam's post-unblock vtable dispatch + engine/config deref touch live memory.
# Bus-less worker path with a fake channel; meaningful under a thread-sanitizer build.
add_executable(SignSeamWedgeDrainTest SignSeamWedgeDrainTest.cpp)
target_link_libraries(SignSeamWedgeDrainTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(SignSeamWedgeDrainTest)

# Teeth test for the typed zombie op's OWN sdbus channel/adaptor resource class:
# an abandoned typed op must co-own the agent bus connection so its REAL adaptor
# unregister + emit at zombie drain touch live memory. Uses a private session bus
# (the adaptor binds a real connection); meaningful under a thread-sanitizer build.
add_executable(TypedChannelWedgeDrainTest TypedChannelWedgeDrainTest.cpp)
target_link_libraries(TypedChannelWedgeDrainTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
libreagent_private_session_bus(TypedChannelWedgeDrainTest)
libreagent_gtest_discover_tests(TypedChannelWedgeDrainTest
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

# The bus error-NAME table against the agent wire's own SyncError vocabulary.
# The agent spells a refusal from the wire (syncErrorBusName); the Qt-free
# PKCS#11 module maps the name back without LibreAgent::Wire, and qcbor with
# it, so it reads the table in common/AgentErrorNames.h. This pins the table to
# the vocabulary the agent raises, so a name the module would stop recognising
# fails here instead of degrading to the generic error at run time.
add_executable(AgentErrorNameParityTest AgentErrorNameParityTest.cpp)
target_link_libraries(AgentErrorNameParityTest PRIVATE
    librelinux-common
    LibreAgent::Wire
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(AgentErrorNameParityTest)

# Machine gate for the errorCode taxonomy: pins the agent ErrorCode enum,
# value-for-value and count, against the enumeration documented in
# the agent library's org.librescrs.Agent.Operation1.xml (the canonical wire contract — new
# codes land there first). -Werror=switch turns an upstream enum append into a
# compile failure here; the runtime half then forces the XML edit clients key
# off. Reads the XML from LIBREAGENT_DBUS_XML_DIR (TransportCaptureGuardTest pattern).
add_executable(Operation1ErrorCodeXmlGuardTest Operation1ErrorCodeXmlGuardTest.cpp)
target_compile_definitions(Operation1ErrorCodeXmlGuardTest PRIVATE
    LIBRELINUX_OPERATION1_XML="${LIBREAGENT_DBUS_XML_DIR}/org.librescrs.Agent.Operation1.xml")
target_compile_options(Operation1ErrorCodeXmlGuardTest PRIVATE -Werror=switch)
target_link_libraries(Operation1ErrorCodeXmlGuardTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(Operation1ErrorCodeXmlGuardTest)

# Machine gate for the Config1 property surface: the <property> elements of
# the agent library's org.librescrs.Agent.Config1.xml against ConfigStore's key set, BOTH
# ways. Nothing else compares the two -- a key added to the store without a
# property, or a property naming no key, passes every other test here. The
# file-only keys are exempted by asking ConfigStore::mutability(), never by a
# list of spellings kept in the test. Bus-free: it reads the XML from the
# agent library's XML (same pattern as the guard above) and queries the store's static
# key metadata.
add_executable(Config1PropertyKeyMirrorTest Config1PropertyKeyMirrorTest.cpp)
target_compile_definitions(Config1PropertyKeyMirrorTest PRIVATE
    LIBRELINUX_CONFIG1_XML="${LIBREAGENT_DBUS_XML_DIR}/org.librescrs.Agent.Config1.xml")
target_link_libraries(Config1PropertyKeyMirrorTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(Config1PropertyKeyMirrorTest)

# Machine gate for the sandbox's writable directories: while the unit confines
# the home directory read-only, it must declare a directory for each of the
# agent's write roots, or the writes fail with EROFS at runtime and nothing the
# user configures survives a restart. Reads the unit template from the source
# tree (same pattern as the guard above). Needs no agent library — it reads a
# file — so it links only gtest.
add_executable(SandboxWritableDirsGuardTest SandboxWritableDirsGuardTest.cpp)
target_compile_definitions(SandboxWritableDirsGuardTest PRIVATE
    LIBRELINUX_AGENT_UNIT_IN="${CMAKE_CURRENT_SOURCE_DIR}/../data/librescrs-agent.service.in")
target_link_libraries(SandboxWritableDirsGuardTest PRIVATE
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(SandboxWritableDirsGuardTest)

add_executable(Operation1XmlCodegenTest Operation1XmlCodegenTest.cpp)
target_link_libraries(Operation1XmlCodegenTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(Operation1XmlCodegenTest)

# ObjectId <-> object-path bijection (AgentObjectPath.h): round-trip + fail-closed
# parse of malformed / overflowing numeric tails. Pure header-only (no session bus).
add_executable(AgentObjectPathTest AgentObjectPathTest.cpp)
target_link_libraries(AgentObjectPathTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(AgentObjectPathTest)

add_executable(Card1MethodsXmlCodegenTest Card1MethodsXmlCodegenTest.cpp)
target_link_libraries(Card1MethodsXmlCodegenTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(Card1MethodsXmlCodegenTest)

# Manager1.Version + Manager1.Features (the agent feature-discovery property).
add_executable(Manager1XmlCodegenTest Manager1XmlCodegenTest.cpp)
target_link_libraries(Manager1XmlCodegenTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(Manager1XmlCodegenTest)

add_executable(Prompter1CancelXmlCodegenTest Prompter1CancelXmlCodegenTest.cpp)
target_link_libraries(Prompter1CancelXmlCodegenTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(Prompter1CancelXmlCodegenTest)

add_executable(Operation1AdaptorTest Operation1AdaptorTest.cpp)
target_link_libraries(Operation1AdaptorTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
target_compile_definitions(Operation1AdaptorTest PRIVATE LIBRELINUX_TESTING)
libreagent_private_session_bus(Operation1AdaptorTest)
libreagent_gtest_discover_tests(Operation1AdaptorTest
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

# Certificates1.Result wire-shape conformance (compile-only static_assert).
add_executable(Certificates1XmlCodegenTest Certificates1XmlCodegenTest.cpp)
target_link_libraries(Certificates1XmlCodegenTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(Certificates1XmlCodegenTest)

# Identity1 / Photo1 Result + GetResult wire-shape conformance (compile-only).
add_executable(Identity1XmlCodegenTest Identity1XmlCodegenTest.cpp)
target_link_libraries(Identity1XmlCodegenTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(Identity1XmlCodegenTest)

add_executable(Photo1XmlCodegenTest Photo1XmlCodegenTest.cpp)
target_link_libraries(Photo1XmlCodegenTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(Photo1XmlCodegenTest)

add_executable(OperationManagerNameOwnerChangedTest OperationManagerNameOwnerChangedTest.cpp)
target_link_libraries(OperationManagerNameOwnerChangedTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
libreagent_private_session_bus(OperationManagerNameOwnerChangedTest)
libreagent_gtest_discover_tests(OperationManagerNameOwnerChangedTest
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

# D-Bus integration test — needs a private session bus + dbus-run-session.
add_executable(ReaderRemoveDrainTest ReaderRemoveDrainTest.cpp)
target_link_libraries(ReaderRemoveDrainTest PRIVATE
    LibreLinuxAgentCore
    LibreAgent::TestSupport # AllowAllAuthorizer
    GTest::gtest
    GTest::gtest_main)
libreagent_private_session_bus(ReaderRemoveDrainTest)
libreagent_gtest_discover_tests(ReaderRemoveDrainTest
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

# Reader map + ReaderObject-field concurrency guard: resolveReaderCard (loop
# thread) hammered against reader/card churn (monitor thread). Needs a private
# session bus; meaningful under a thread-sanitizer build.
add_executable(BusExporterReaderRaceTest BusExporterReaderRaceTest.cpp)
target_link_libraries(BusExporterReaderRaceTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
libreagent_private_session_bus(BusExporterReaderRaceTest)
libreagent_gtest_discover_tests(BusExporterReaderRaceTest
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

add_executable(DBusServiceTest DBusServiceTest.cpp)
target_link_libraries(DBusServiceTest PRIVATE
    LibreLinuxAgentCore
    LibreAgent::TestSupport # AllowAllAuthorizer
    GTest::gtest
    GTest::gtest_main)
libreagent_private_session_bus(DBusServiceTest)
libreagent_gtest_discover_tests(DBusServiceTest
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

# Config1 end-to-end (Get/SetValue/Reset/Changed + mutability + polkit gate).
add_executable(Config1Test Config1Test.cpp)
target_link_libraries(Config1Test PRIVATE
    LibreLinuxAgentCore
    LibreAgent::TestSupport # AllowAllAuthorizer
    GTest::gtest
    GTest::gtest_main)
libreagent_private_session_bus(Config1Test)
libreagent_gtest_discover_tests(Config1Test
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

# Real PolkitAuthorizer against a fake polkit authority: asserts the D-Bus
# error name a client receives distinguishes a refusal from a silence.
add_executable(PolkitAuthorizerOutcomeTest PolkitAuthorizerOutcomeTest.cpp)
target_link_libraries(PolkitAuthorizerOutcomeTest PRIVATE
    LibreLinuxAgentCore
    PkgConfig::Systemd # the answers-through-the-loop case runs an sd-event loop
    GTest::gtest
    GTest::gtest_main)
libreagent_private_session_bus(PolkitAuthorizerOutcomeTest)
libreagent_gtest_discover_tests(PolkitAuthorizerOutcomeTest
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

# Sleep, screen lock and session switch from a fake logind on the agent's
# system bus: which event means which reason, and what the agent forgets.
add_executable(SessionLifecycleWatchTest SessionLifecycleWatchTest.cpp)
target_link_libraries(SessionLifecycleWatchTest PRIVATE
    LibreLinuxAgentCore
    LibreAgent::TestSupport # AllowAllAuthorizer
    GTest::gtest
    GTest::gtest_main)
libreagent_private_session_bus(SessionLifecycleWatchTest)
libreagent_gtest_discover_tests(SessionLifecycleWatchTest
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

# Card1.ReadIdentity / GetPhoto end-to-end — capability gate + enqueue path.
add_executable(CardObjectOperationsTest CardObjectOperationsTest.cpp)
target_link_libraries(CardObjectOperationsTest PRIVATE
    LibreLinuxAgentCore
    LibreAgent::TestSupport # AllowAllAuthorizer
    GTest::gtest
    GTest::gtest_main)
libreagent_private_session_bus(CardObjectOperationsTest)
libreagent_gtest_discover_tests(CardObjectOperationsTest
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

# PrompterClient end-to-end: drive the client against an in-process mock
# Prompter1 adaptor (hosted on a separate connection to avoid sd-bus self-call
# rejection). The mock side needs the generated _adaptor.h, which the parent
# agent target does not generate (it only consumes the proxy); we generate
# it locally here so the test is self-contained. add_custom_command OUTPUT
# must live in the same CMake scope as the target that consumes it, hence
# this duplication rather than re-using a parent-scope list.
set(_test_prompter_adaptor ${LL_DBUS_GEN_DIR}/org.librescrs.Prompter1_adaptor.h)
add_custom_command(
    OUTPUT ${_test_prompter_adaptor}
    COMMAND ${SDBUS_CPP_XML2CPP} ${LL_DBUS_XML_DIR}/org.librescrs.Prompter1.xml
            --adaptor=${_test_prompter_adaptor}
    DEPENDS ${LL_DBUS_XML_DIR}/org.librescrs.Prompter1.xml
    VERBATIM)

add_executable(PrompterIntegrationTest
    PrompterIntegrationTest.cpp
    ${_test_prompter_adaptor})
target_include_directories(PrompterIntegrationTest PRIVATE ${LL_DBUS_GEN_DIR})
target_link_libraries(PrompterIntegrationTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
libreagent_private_session_bus(PrompterIntegrationTest)
libreagent_gtest_discover_tests(PrompterIntegrationTest
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

# SecretMemfdReader trust-root input-shape check: a correctly-sealed memfd is
# accepted, an unsealed memfd (or a non-memfd fd) is rejected. Bus-free — it
# constructs the fds directly and calls the reader.
add_executable(SecretMemfdReaderTest SecretMemfdReaderTest.cpp)
target_link_libraries(SecretMemfdReaderTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(SecretMemfdReaderTest)

# Full-stack: agent (Card1 + Operation paths) + FakePrompterService on a
# private bus. Exercises the happy path (Identity1.Result before
# Operation1.Finished(Ok)) and the auto-cancel-on-disconnect path (client
# connection closes mid-read -> NameOwnerChanged -> cancel -> Phase
# becomes Done). Reuses the prompter adaptor codegen artefact so the fake
# host stays in lock-step with the production wire contract.
add_executable(CardOperationsIntegrationTest
    CardOperationsIntegrationTest.cpp
    ${_test_prompter_adaptor})
target_include_directories(CardOperationsIntegrationTest PRIVATE ${LL_DBUS_GEN_DIR})
target_link_libraries(CardOperationsIntegrationTest PRIVATE
    LibreLinuxAgentCore
    LibreAgent::TestSupport # AllowAllAuthorizer
    PkgConfig::Systemd # the pre-read-auth marshal test drives an sd-event loop directly
    GTest::gtest
    GTest::gtest_main)
libreagent_private_session_bus(CardOperationsIntegrationTest)
libreagent_gtest_discover_tests(CardOperationsIntegrationTest
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

# Late-subscriber recovery store for the inline typed results, and — since the
# sign flow moved into the agent core — the sealing suite that could not go with
# it: it drives this store and a sealed descriptor, neither of which exists
# outside this backend.
add_executable(TypedResultStoreTest TypedResultStoreTest.cpp)

# The sealed-descriptor round trip, the other passenger of that same move.
add_executable(SealedMemfdTest SealedMemfdTest.cpp)
target_link_libraries(SealedMemfdTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(SealedMemfdTest)

target_link_libraries(TypedResultStoreTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(TypedResultStoreTest)

add_executable(Sign1XmlCodegenTest Sign1XmlCodegenTest.cpp)
target_include_directories(Sign1XmlCodegenTest PRIVATE ${LL_DBUS_GEN_DIR})
target_link_libraries(Sign1XmlCodegenTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(Sign1XmlCodegenTest)

# SignBatch1.Result/GetResult wire-shape conformance (compile-only).
add_executable(SignBatch1XmlCodegenTest SignBatch1XmlCodegenTest.cpp)
target_include_directories(SignBatch1XmlCodegenTest PRIVATE ${LL_DBUS_GEN_DIR})
target_link_libraries(SignBatch1XmlCodegenTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(SignBatch1XmlCodegenTest)

add_executable(Pkcs11XmlCodegenTest Pkcs11XmlCodegenTest.cpp)
target_include_directories(Pkcs11XmlCodegenTest PRIVATE ${LL_DBUS_GEN_DIR})
target_link_libraries(Pkcs11XmlCodegenTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(Pkcs11XmlCodegenTest)

add_executable(SyncErrorBusNameTest SyncErrorBusNameTest.cpp)
target_link_libraries(SyncErrorBusNameTest PRIVATE
    LibreLinuxAgentCore
    LibreAgent::Wire
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(SyncErrorBusNameTest)

# Hardware smoke (env-gated; skipped without LIBRESCRS_HW). Not committed yet —
# the start of the HW-validation increment.
add_executable(SignHwSmokeTest SignHwSmokeTest.cpp)
# The system libcrypto is this test's own: it checks the card's RSA-PSS
# signature with something other than the code that produced it.
find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
target_link_libraries(SignHwSmokeTest PRIVATE
    LibreLinuxAgentCore
    OpenSSL::Crypto
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(SignHwSmokeTest)

# RequestSecrets (multi-secret) wire-shape conformance: compile-only
# static_assert on the generated Prompter1 proxy + the shared PrompterWire
# change_pin vocabulary (sibling of Prompter1CancelXmlCodegenTest).
add_executable(RequestSecretsXmlCodegenTest RequestSecretsXmlCodegenTest.cpp)
target_link_libraries(RequestSecretsXmlCodegenTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(RequestSecretsXmlCodegenTest)

# The ONE place the RequestSecret alternative-kind option key and its distinct
# success status are spelled absolutely (everything else goes through the
# PrompterWire constants). Keeps the cross-platform wire strings pinned; see the
# file header. Header-only vocabulary, so no bus and no link beyond gtest.
add_executable(PrompterVocabularyPinTest PrompterVocabularyPinTest.cpp)
target_link_libraries(PrompterVocabularyPinTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
gtest_discover_tests(PrompterVocabularyPinTest)

# PrompterClient multi-secret (change_pin) end-to-end: drive requestPinChange
# against an in-process mock Prompter1 adaptor scripting RequestSecrets (two
# sealed fds; primary = current PIN, secondary = new PIN). Reuses the locally
# generated adaptor artefact + a private session bus, mirroring
# PrompterIntegrationTest. Asserts the read-both-then-validate discipline: a
# seal failure on either fd leaks no partial secret.
add_executable(PrompterClientPinChangeTest
    PrompterClientPinChangeTest.cpp
    ${_test_prompter_adaptor})
target_include_directories(PrompterClientPinChangeTest PRIVATE ${LL_DBUS_GEN_DIR})
target_link_libraries(PrompterClientPinChangeTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
libreagent_private_session_bus(PrompterClientPinChangeTest)
libreagent_gtest_discover_tests(PrompterClientPinChangeTest
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

# PrompterClient notices end-to-end: showNotice against an in-process mock
# Prompter1 adaptor on a private session bus. Pins the notice's kind and keys
# and that every reply word maps onto a status and nothing more.
add_executable(PrompterClientNoticeTest
    PrompterClientNoticeTest.cpp
    ${_test_prompter_adaptor})
target_include_directories(PrompterClientNoticeTest PRIVATE ${LL_DBUS_GEN_DIR})
target_link_libraries(PrompterClientNoticeTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
libreagent_private_session_bus(PrompterClientNoticeTest)
libreagent_gtest_discover_tests(PrompterClientNoticeTest
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

# Human-paced prompt budget: the mock prompter replies only AFTER the D-Bus
# default method timeout has elapsed; the client must still receive the
# answer (interactive requests carry an explicit generous budget). A slow
# test by design (~half a minute) — the only honest end-to-end proof of the
# regression it pins (real MRZ entry aborted mid-typing at ~25 s).
add_executable(PrompterClientInteractiveBudgetTest
    PrompterClientInteractiveBudgetTest.cpp
    ${_test_prompter_adaptor})
target_include_directories(PrompterClientInteractiveBudgetTest PRIVATE ${LL_DBUS_GEN_DIR})
target_link_libraries(PrompterClientInteractiveBudgetTest PRIVATE
    LibreLinuxAgentCore
    GTest::gtest
    GTest::gtest_main)
libreagent_private_session_bus(PrompterClientInteractiveBudgetTest)
# Higher ceiling than the 120 s default used elsewhere in this file: the
# measured floor is ~32 s because the test deliberately rides past sd-bus's
# ~25 s default reply window (same class as the pkcs11 ModuleAbiTest sibling).
# The previous 90 s left under 3x headroom, which a loaded runner can eat
# without anything actually being wrong.
libreagent_gtest_discover_tests(PrompterClientInteractiveBudgetTest
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 180)

# Credentials1 D-Bus surface end-to-end: CardObject (Card1 + Credentials1) + a fake
# CredentialManager seam + FakePrompterService on a private session bus. Reuses the
# locally-generated Prompter1 adaptor artefact; the fake CardSession is a
# detached one (see the SmartCardTesting list below).
add_executable(CredentialsDbusTest
    CredentialsDbusTest.cpp
    ${_test_prompter_adaptor})
target_include_directories(CredentialsDbusTest PRIVATE ${LL_DBUS_GEN_DIR})
target_link_libraries(CredentialsDbusTest PRIVATE
    LibreLinuxAgentCore
    LibreAgent::TestSupport # AllowAllAuthorizer
    GTest::gtest
    GTest::gtest_main)
libreagent_private_session_bus(CredentialsDbusTest)
libreagent_gtest_discover_tests(CredentialsDbusTest
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

# --- country-signing anchor import ------------------------------------------
#
# The synthetic master-list fixture comes from the agent as a component of its
# package. It used to be compiled here from a byte-identical copy of the
# agent's source, with the header differing by one dash inside a comment: two
# trees that had to agree, with nothing that made them agree. The fixture's own
# OpenSSL dependency rides with the imported target.

# Config1.ImportCscaMasterList over a private session bus: the authorise ->
# rate-limit -> read ORDER (proved by the descriptor's own file offset, not by
# the error name, which an implementation with the checks reversed also
# returns), the descriptor discipline, and the accepted path.
add_executable(CscaImportDbusTest CscaImportDbusTest.cpp)
# The composition-root guard at the foot of the file reads the shipped
# AgentService source: registerOnBus needs a session bus and a PC/SC monitor,
# so the one line that hands the plugins this directory cannot be driven here.
target_compile_definitions(CscaImportDbusTest PRIVATE
    LIBRELINUX_AGENTSERVICE_CPP="${CMAKE_CURRENT_SOURCE_DIR}/../src/AgentService.cpp")
target_link_libraries(CscaImportDbusTest PRIVATE
    LibreLinuxAgentCore
    LibreAgent::TestSupport
    GTest::gtest
    GTest::gtest_main)
libreagent_private_session_bus(CscaImportDbusTest)
libreagent_gtest_discover_tests(CscaImportDbusTest
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

# These suites hold a card session with no reader or card behind it, from
# LibreMiddleware's declared test support (LibreSCRS::SmartCardTesting): a
# stable per-session key for routing, caching and holding, with no card I/O.
# The archive is linked into test executables only; nothing shipped links it.
# Kept at the foot of the file: every suite named here must already exist.
foreach(_detached IN ITEMS
        CardObjectOperationsTest
        CardOperationsIntegrationTest
        CredentialsDbusTest
        PrompterIntegrationTest)
    target_link_libraries(${_detached} PRIVATE LibreSCRS::SmartCardTesting)
endforeach()
