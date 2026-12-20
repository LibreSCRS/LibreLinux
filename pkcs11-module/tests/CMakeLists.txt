# SPDX-License-Identifier: LGPL-2.1-or-later
find_package(GTest REQUIRED)

# DBusAgentClientTest compiles ../src/DBusAgentClient.cpp, which includes the
# shared wire-name header; give every target here its (header-only) include dir.
link_libraries(librelinux-common)

# Every target here reaches the Cryptoki surface, and after the move it reaches
# it through the shared component's INTERFACE include property rather than
# through a relative path into a directory that no longer exists.
link_libraries(LibreAgent::Pkcs11Facade)

# Wire-shape pin: the shared CertResultEntry and KeyRecordWire marshal to the
# frozen a(sba{sa{s(ssv)}}uasasubaysubsay) and aa{sv} (no .so, no D-Bus, no card).
add_executable(CertResultWireSignatureTest CertResultWireSignatureTest.cpp)
target_include_directories(CertResultWireSignatureTest PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../src)
target_compile_features(CertResultWireSignatureTest PRIVATE cxx_std_23)
target_link_libraries(CertResultWireSignatureTest PRIVATE SDBusCpp::sdbus-c++ GTest::gtest GTest::gtest_main)
gtest_discover_tests(CertResultWireSignatureTest)

# The D-Bus AgentClient implementation against a fake agent on a private session
# bus. It stayed here because the implementation stayed here: 501 lines of
# sdbus-c++ that no other repository builds, and code that keeps its
# implementation must keep its tests.
find_program(DBUS_RUN_SESSION dbus-run-session REQUIRED)
# The script tests below start their own bus, and on it nothing may be
# activatable: where the agent is installed, a stock session bus would start
# the REAL agent -- against the real card -- on the first call made after the
# agent double has gone. The configuration is the one CI runs the client suites
# on: no service directory, so an unowned name answers ServiceUnknown.
set(LIBRELINUX_ISOLATED_BUS
    ${DBUS_RUN_SESSION} --config-file=${CMAKE_CURRENT_SOURCE_DIR}/../../ci/dbus-session-isolated.conf)
add_executable(DBusAgentClientTest DBusAgentClientTest.cpp ../src/DBusAgentClient.cpp)
target_include_directories(DBusAgentClientTest PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../src)
target_compile_features(DBusAgentClientTest PRIVATE cxx_std_23)
target_link_libraries(DBusAgentClientTest PRIVATE SDBusCpp::sdbus-c++ GTest::gtest GTest::gtest_main)
libreagent_private_session_bus(DBusAgentClientTest)
# A wedged test under dbus-run-session must fail in minutes, not consume the
# runner's whole wall: every dbus-run-session test here carries an explicit
# timeout.
libreagent_gtest_discover_tests(DBusAgentClientTest
    ENVIRONMENT "${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

# The same contract suite the agent's own tree instantiates over the socket
# transport, instantiated here over the bus one. The claims are NOT copied: the
# header arrives through LibreAgent::TestSupport, on both the FetchContent and
# the find_package path.
add_executable(DBusAgentClientContractTest DBusAgentClientContractTest.cpp ../src/DBusAgentClient.cpp)
target_include_directories(DBusAgentClientContractTest PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../src)
target_compile_features(DBusAgentClientContractTest PRIVATE cxx_std_23)
target_link_libraries(DBusAgentClientContractTest PRIVATE SDBusCpp::sdbus-c++ LibreAgent::TestSupport GTest::gtest
    GTest::gtest_main)
libreagent_private_session_bus(DBusAgentClientContractTest)
# One claim in that suite is what the client answers when the agent is ABSENT,
# and on this transport "nobody owns the name" is not the same thing: the bus
# will try to START the agent from a service file, and a developer machine that
# has one installed gets a spawn failure -- a different error name, a different
# Status -- where a clean container gets ServiceUnknown. That is a real
# difference between two machines, not between two transports, so the search
# path is emptied rather than inherited and absent means absent everywhere.
file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/no-bus-services)
libreagent_gtest_discover_tests(DBusAgentClientContractTest
    ENVIRONMENT "XDG_DATA_HOME=${CMAKE_CURRENT_BINARY_DIR}/no-bus-services;XDG_DATA_DIRS=${CMAKE_CURRENT_BINARY_DIR}/no-bus-services;${LIBREAGENT_PRIVATE_BUS_ENV}"
    PROPERTIES TIMEOUT 120)

# Pure-text assertions on the configured .module
# (no p11-kit, no D-Bus). The configured files are produced by the parent
# CMakeLists into ${CMAKE_CURRENT_BINARY_DIR}/.. (the pkcs11-module build dir).
add_executable(ModuleConfigTest ModuleConfigTest.cpp)
target_compile_features(ModuleConfigTest PRIVATE cxx_std_23)
target_link_libraries(ModuleConfigTest PRIVATE GTest::gtest GTest::gtest_main)
target_compile_definitions(ModuleConfigTest PRIVATE
    LIBRESCRS_MODULE_CONFIG_PATH="${CMAKE_CURRENT_BINARY_DIR}/../librescrs-agent.module"
    # Where this build puts the .so, and where p11-kit looks for a bare name.
    # The declaration may use the bare form only when the two are equal.
    LIBRESCRS_MODULE_DIR_ABS="${LIBRESCRS_P11_MODULE_DIR_ABS}"
    LIBRESCRS_P11_KIT_MODULE_PATH="${_ll_p11_module_path}")
gtest_discover_tests(ModuleConfigTest)

# RPC integration: drive the EXTERNAL consumer pkcs11-tool against the real .so
# with the FakeAgent as the card backend (in-process path). Needs a standalone
# fake-agent process + pkcs11-tool; SKIPs (ctest 77) if pkcs11-tool is absent.
# A full p11-kit-routed run is the documented manual smoke.
add_executable(FakeAgentMain FakeAgentMain.cpp)
target_include_directories(FakeAgentMain PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../src)
target_compile_features(FakeAgentMain PRIVATE cxx_std_23)
target_link_libraries(FakeAgentMain PRIVATE SDBusCpp::sdbus-c++)
add_dependencies(FakeAgentMain librescrs-pkcs11-agent)

add_test(NAME Pkcs11ToolRpcTest
    COMMAND ${LIBRELINUX_ISOLATED_BUS} -- bash ${CMAKE_CURRENT_SOURCE_DIR}/pkcs11_tool_rpc.sh
            $<TARGET_FILE:FakeAgentMain> $<TARGET_FILE:librescrs-pkcs11-agent>)
set_tests_properties(Pkcs11ToolRpcTest PROPERTIES
    SKIP_RETURN_CODE 77
    TIMEOUT 120)

# The module at the moments it does not choose -- called from a loader's exit
# handler, the process exiting mid-call, the process forking -- and what it and
# the bus library leave registered to run at exit, over the transport whose
# client owns an event-loop thread. The probe is the agent library's, the same
# source its own tree runs over the socket transport.
find_package(Threads REQUIRED)
add_executable(ModuleLifetimeProbe ModuleLifetimeProbeMain.cpp)
target_include_directories(ModuleLifetimeProbe PRIVATE
    $<TARGET_PROPERTY:LibreAgent::TestSupport,INTERFACE_INCLUDE_DIRECTORIES>
    $<TARGET_PROPERTY:LibreAgent::Pkcs11Facade,INTERFACE_INCLUDE_DIRECTORIES>)
target_compile_features(ModuleLifetimeProbe PRIVATE cxx_std_23)
target_link_libraries(ModuleLifetimeProbe PRIVATE Threads::Threads ${CMAKE_DL_LIBS})
set_target_properties(ModuleLifetimeProbe PROPERTIES ENABLE_EXPORTS ON)
add_dependencies(ModuleLifetimeProbe librescrs-pkcs11-agent FakeAgentMain)

function(librelinux_module_lifetime_test name)
    add_test(NAME ModuleLifetimeDBusTest.${name}
        COMMAND ${LIBRELINUX_ISOLATED_BUS} -- bash ${CMAKE_CURRENT_SOURCE_DIR}/module_lifetime_dbus.sh
                $<TARGET_FILE:FakeAgentMain> $<TARGET_FILE:librescrs-pkcs11-agent>
                $<TARGET_FILE:ModuleLifetimeProbe> ${ARGN})
    set_tests_properties(ModuleLifetimeDBusTest.${name} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)
endfunction()
librelinux_module_lifetime_test(exit-sessions exit-sessions)
librelinux_module_lifetime_test(exit-rpc exit-rpc)
librelinux_module_lifetime_test(exit-fork exit-fork)
librelinux_module_lifetime_test(fork fork)
librelinux_module_lifetime_test(fork-finalize fork-finalize)
# Not here: the probe's exit-abandon. A call that outlasts the module's wait at
# exit leaves this client's event-loop thread running over a bus library that
# is shutting down; nothing is claimed about that case on this transport.
# Nor exit-held: this client has no single connection for a second call to
# queue behind with the module's lock held.
# One at load: this module's own copy of the bus library's error name, an
# inline constant the library's headers define in every image that uses them.
librelinux_module_lifetime_test(registrations registrations 1)

# The module under p11-kit: the shipped declaration and the proxy module.
pkg_get_variable(_ll_p11_proxy_module p11-kit-1 proxy_module)
add_test(NAME ModuleUnderP11KitTest
    COMMAND ${LIBRELINUX_ISOLATED_BUS} -- bash ${CMAKE_CURRENT_SOURCE_DIR}/module_under_p11kit.sh
            $<TARGET_FILE:FakeAgentMain> $<TARGET_FILE:librescrs-pkcs11-agent>
            ${CMAKE_CURRENT_BINARY_DIR}/../librescrs-agent.module "${_ll_p11_proxy_module}")
set_tests_properties(ModuleUnderP11KitTest PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 120)
