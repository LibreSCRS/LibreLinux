// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
// Compile-conformance: the Pkcs11_1 interface XML generates a usable adaptor.
#include "org.librescrs.Agent.Pkcs11_1_adaptor.h"
#include <sdbus-c++/Types.h>
#include <gtest/gtest.h>
#include <cstdint>
#include <string>
#include <type_traits>
#include <vector>

TEST(Pkcs11XmlCodegen, InterfaceNameMatches)
{
    EXPECT_STREQ(org::librescrs::Agent::Pkcs11_1_adaptor::INTERFACE_NAME, "org.librescrs.Agent.Pkcs11_1");
}

namespace {
using Bytes = std::vector<std::uint8_t>;
// The generated members are private-virtual, so the shape is checked by
// overriding: `override` compiles only against exactly this virtual, and the
// probe is concrete only when it overrides every method the interface has. The
// key methods name the key by identity (ay); CertDer keeps the certId.
struct KeyIdentityProbe : org::librescrs::Agent::Pkcs11_1_adaptor
{
    void CertDer(sdbus::Result<Bytes>&&, sdbus::ObjectPath, std::string) override {}
    void PublicKey(sdbus::Result<Bytes, Bytes>&&, sdbus::ObjectPath, Bytes) override {}
    void EcPublicKey(sdbus::Result<std::string, Bytes, Bytes>&&, sdbus::ObjectPath, Bytes) override {}
    void Login(sdbus::Result<std::uint32_t>&&, sdbus::ObjectPath) override {}
    void Logout(const sdbus::ObjectPath&) override {}
    bool LoginState(const sdbus::ObjectPath&) override
    {
        return false;
    }
    void SignRaw(sdbus::Result<Bytes>&&, sdbus::ObjectPath, Bytes, std::string, Bytes) override {}
    void Decrypt(sdbus::Result<Bytes>&&, sdbus::ObjectPath, Bytes, std::string, Bytes) override {}
    void Derive(sdbus::Result<Bytes>&&, sdbus::ObjectPath, Bytes, Bytes) override {}
};
} // namespace

// Every key method takes the key identity, and there is no method beyond
// these nine: no side channel for which keys sign RSA-PSS.
TEST(Pkcs11XmlCodegen, KeyMethodsTakeAKeyIdentityAndNothingElseIsServed)
{
    EXPECT_FALSE(std::is_abstract_v<KeyIdentityProbe>) << "the probe overrides every method of the interface";
}
