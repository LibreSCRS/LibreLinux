// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Standalone process that stands up the test FakeAgent on the (private) session
// bus and idles until killed, so that something outside this tree's own test
// binaries can drive the real module's C_* ABI against a fake card backend the
// way a deployed application drives it against the real agent: pkcs11-tool,
// p11-kit and its proxy module, and the lifetime probe.
//
// Argv: [hasCard(0|1)] [preReadAuthMethod] [signDelayMs]
// Stdout: READY once it serves, then a line `CONNECTIONS opened=<n> closed=<m>`
// each time another connection joins or leaves the bus: on the private bus a
// test runs this on, those are the module's.

#include "FakeAgent.h"

#include <atomic>
#include <charconv>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <system_error>

using namespace librescrs_pkcs11_testfake;

namespace {
volatile std::sig_atomic_t g_stop = 0;
void onSignal(int)
{
    g_stop = 1;
}
} // namespace

int main(int argc, char** argv)
{
    const bool hasCard = argc < 2 || std::strcmp(argv[1], "0") != 0;
    const std::string preRead = argc >= 3 ? argv[2] : "None";

    // A signature that answers late lets a consumer be caught mid-call.
    int signDelayMs = 0;
    if (argc >= 4) {
        const std::string_view text = argv[3];
        const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), signDelayMs);
        if (ec != std::errc{} || end != text.data() + text.size() || signDelayMs < 0) {
            std::fputs("usage: FakeAgentMain [hasCard(0|1)] [preReadAuthMethod] [signDelayMs]: signDelayMs must be a "
                       "non-negative integer of milliseconds\n",
                       stderr);
            return 2;
        }
    }

    std::signal(SIGTERM, onSignal);
    std::signal(SIGINT, onSignal);

    auto conn = sdbus::createSessionBusConnection();
    FakeAgent fake(*conn, hasCard, preRead);
    fake.setSignDelayMs(signDelayMs);

    // A connection is a unique name the bus hands out and takes back, and
    // the bus says when.
    const std::string self = conn->getUniqueName();
    std::atomic<int> opened{0};
    std::atomic<int> closed{0};
    auto bus = sdbus::createProxy(*conn, sdbus::ServiceName{"org.freedesktop.DBus"},
                                  sdbus::ObjectPath{"/org/freedesktop/DBus"});
    bus->uponSignal(sdbus::SignalName{"NameOwnerChanged"})
        .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus"})
        .call([&](const std::string& name, const std::string& oldOwner, const std::string& newOwner) {
            if (name.empty() || name.front() != ':' || name == self)
                return;
            if (oldOwner.empty())
                ++opened;
            if (newOwner.empty())
                ++closed;
            std::printf("CONNECTIONS opened=%d closed=%d\n", opened.load(), closed.load());
            std::fflush(stdout);
        });

    conn->requestName(sdbus::ServiceName{kServiceName});
    conn->enterEventLoopAsync();

    // Signal readiness on stdout so the test harness can wait deterministically.
    std::fputs("READY\n", stdout);
    std::fflush(stdout);

    while (g_stop == 0) {
        // The bus runs on its own thread; idle cheaply until terminated.
        struct timespec ts{0, 50 * 1000 * 1000};
        nanosleep(&ts, nullptr);
    }
    conn->leaveEventLoop();
    return 0;
}
