# SPDX-License-Identifier: LGPL-2.1-or-later
find_package(GTest REQUIRED)

# The decisions the e2e tools make before a card's counter is spent (which
# certificate to sign with, whether to answer a secret request). The logic lives
# in a header next to the tools; the tools themselves are not CMake targets.
# Bus-free and card-free.
add_executable(E2eToolsLogicTest E2eToolsLogicTest.cpp)
target_include_directories(E2eToolsLogicTest PRIVATE ${CMAKE_SOURCE_DIR}/e2e)
target_link_libraries(E2eToolsLogicTest PRIVATE
    librelinux-common
    GTest::gtest
    GTest::gtest_main)
librelinux_strict_warnings(E2eToolsLogicTest)
gtest_discover_tests(E2eToolsLogicTest)
