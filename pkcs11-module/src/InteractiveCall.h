// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// callInteractive — a call to the agent that waits on a human (the PIN prompt
// behind Login, SignRaw, Decrypt, Derive) without holding the bus connection.
//
// A synchronous sdbus-c++ call keeps its connection blocked until the reply
// arrives, so every other thread of the application using the module stalls
// for as long as the user sits at the prompt. Here the call is sent
// asynchronously on the SAME connection — the agent keys a PKCS#11 login to the
// caller's unique bus name, so a second connection would lose it — and only
// the calling thread waits for the reply.
//
// The deadline is measured here, not by sd-bus: an asynchronous call that
// times out in sd-bus fails as org.freedesktop.DBus.Error.NoReply, the name a
// vanished agent also gets, while the synchronous call this replaces failed as
// org.freedesktop.DBus.Error.Timeout. sd-bus is given a longer deadline, so a
// timeout keeps the name (and the status a caller maps it to) it always had.
#pragma once

#include <sdbus-c++/sdbus-c++.h>

#include <chrono>
#include <future>
#include <utility>

namespace LibreSCRS::Pkcs11Agent {

/// How much longer than the caller's deadline sd-bus waits, so it never decides first.
inline constexpr std::chrono::seconds kInteractiveBusSlack{30};

/// Calls @p method on @p proxy and waits at most @p deadline for its single result.
/// Throws sdbus::Error: the agent's own error, or org.freedesktop.DBus.Error.Timeout
/// when no answer came in time.
///
/// The reply is unpacked straight into the returned value, as the synchronous
/// call did: a plaintext or a derived secret leaves no extra copy behind.
template <typename Result, typename... Args>
Result callInteractive(sdbus::IProxy& proxy, const sdbus::InterfaceName& interfaceName, const char* method,
                       std::chrono::milliseconds deadline, Args&&... args)
{
    auto call = proxy.createMethodCall(interfaceName, sdbus::MethodName{method});
    (call << ... << std::forward<Args>(args));
    auto pending = proxy.callMethodAsync(call, deadline + kInteractiveBusSlack, sdbus::with_future);
    if (pending.wait_for(deadline) != std::future_status::ready) {
        throw sdbus::Error{sdbus::Error::Name{"org.freedesktop.DBus.Error.Timeout"}, "Connection timed out"};
    }
    auto reply = pending.get();
    Result result{};
    reply >> result;
    return result;
}

} // namespace LibreSCRS::Pkcs11Agent
