// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// The single definition of the agent's Certificates1.Result entry tuple as the
// module sees it on the wire. Previously hand-declared identically in both
// AgentClient.cpp (the production consumer) and tests/FakeAgent.h (the test
// double) — so the two drifted together and a shape change would have passed
// the module's own tests while diverging from the agent's XML. Sharing one
// definition (and pinning its D-Bus signature in CertResultWireSignatureTest)
// closes that gap. The frozen wire signatures are a(sba{sa{s(ssv)}}uasasubaysubsay)
// for the certificates and aa{sv} for the key records; they must equal
// org.librescrs.Agent.Operation.Certificates1.xml.

#pragma once

#include <sdbus-c++/Types.h>

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace LibreSCRS::Pkcs11Agent {

// a{sa{s(ssv)}}: groupKey -> fieldKey -> (labelKey, labelFallback, value).
using CertFieldGroups =
    std::map<std::string, std::map<std::string, sdbus::Struct<std::string, std::string, sdbus::Variant>>>;

// (s b a{sa{s(ssv)}} u as as u b ay s u b s ay): certId, signingCapable, fields,
// keyUsageBits, ekuOids, chainSubjectCns, trustStatus, alwaysAuthenticate,
// keyId, keyType, keyBits, canDerive, pairing, keyIdentity (empty: names no
// key). The first argument of Certificates1.Result is a vector of these
// → a(sba{sa{s(ssv)}}uasasubaysubsay).
using CertResultEntry = sdbus::Struct<std::string,                // certId
                                      bool,                       // signingCapable
                                      CertFieldGroups,            // fields
                                      std::uint32_t,              // keyUsageBits
                                      std::vector<std::string>,   // ekuOids
                                      std::vector<std::string>,   // chainSubjectCns
                                      std::uint32_t,              // trustStatus
                                      bool,                       // alwaysAuthenticate
                                      std::vector<std::uint8_t>,  // keyId
                                      std::string,                // keyType
                                      std::uint32_t,              // keyBits
                                      bool,                       // canDerive
                                      std::string,                // pairing
                                      std::vector<std::uint8_t>>; // keyIdentity

// One key record of the second argument, snake_case keys → a{sv}; the
// argument is a vector of these → aa{sv}.
using KeyRecordWire = std::map<std::string, sdbus::Variant>;

} // namespace LibreSCRS::Pkcs11Agent
