// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Compile-only contract test: the generated Certificates1 adaptor's Result emit
// must accept exactly the wire shape a(sba{sa{s(ssv)}}uasasubaysubsay) followed
// by the key records aa{sv}. A member reorder/retype would compile the
// marshaller clean but break every client; this static_assert is the lock.
#include "org.librescrs.Agent.Operation.Certificates1_adaptor.h"
#include <sdbus-c++/Types.h>
#include <gtest/gtest.h>
#include <cstdint>
#include <map>
#include <string>
#include <tuple>
#include <type_traits>
#include <vector>

namespace {
// (ssv): labelKey, labelFallback, value — NOT Identity1's (sssv).
using FieldTuple = sdbus::Struct<std::string, std::string, sdbus::Variant>;
using FieldMap = std::map<std::string, std::map<std::string, FieldTuple>>;
// (s b a{sa{s(ssv)}} u as as u b ay s u b s ay): certId, signingCapable,
// fields, keyUsageBits, ekuOids, chainSubjectCns, trustStatus,
// alwaysAuthenticate, keyId, keyType, keyBits, canDerive, pairing, keyIdentity.
using CertTuple = sdbus::Struct<std::string, bool, FieldMap, std::uint32_t, std::vector<std::string>,
                                std::vector<std::string>, std::uint32_t, bool, std::vector<std::uint8_t>, std::string,
                                std::uint32_t, bool, std::string, std::vector<std::uint8_t>>;
// aa{sv}: one record per key the card describes.
using KeyRecords = std::vector<std::map<std::string, sdbus::Variant>>;
using Adaptor = org::librescrs::Agent::Operation::Certificates1_adaptor;

static_assert(
    std::is_invocable_v<decltype(&Adaptor::emitResult), Adaptor&, const std::vector<CertTuple>&, const KeyRecords&>,
    "Certificates1.Result wire shape is a(sba{sa{s(ssv)}}uasasubaysubsay) + aa{sv}; if this fails the "
    "generated emitResult signature drifted from the struct order/types declared in "
    "org.librescrs.Agent.Operation.Certificates1.xml");
// The old twelve-member tuple, alone, is no longer the signal.
using OldCertTuple =
    sdbus::Struct<std::string, bool, FieldMap, std::uint32_t, std::vector<std::string>, std::vector<std::string>,
                  std::uint32_t, bool, std::vector<std::uint8_t>, std::string, std::uint32_t, bool>;
static_assert(!std::is_invocable_v<decltype(&Adaptor::emitResult), Adaptor&, const std::vector<OldCertTuple>&>,
              "Certificates1.Result must no longer take a(sba{sa{s(ssv)}}uasasubaysub) alone");

// GetResult() -> (certificates, keys) is a private pure-virtual per sdbus-c++
// convention (the late-subscriber recovery pull, same shape as the Result
// signal); verify it exists with the documented return shape by overriding it.
class Certificates1Probe : public Adaptor
{
private:
    std::tuple<std::vector<CertTuple>, KeyRecords> GetResult() override
    {
        return {};
    }
};
static_assert(!std::is_abstract_v<Certificates1Probe>,
              "Certificates1 adaptor must expose GetResult() -> (a(sba{sa{s(ssv)}}uasasubaysubsay), aa{sv}) as "
              "declared in org.librescrs.Agent.Operation.Certificates1.xml");
} // namespace

TEST(Certificates1Xml, ResultAndGetResultWireShapesFrozen)
{
    SUCCEED();
}
