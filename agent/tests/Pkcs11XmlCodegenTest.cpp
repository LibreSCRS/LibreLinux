// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
// Compile-conformance: the Pkcs11_1 interface XML generates a usable adaptor.
#include "org.librescrs.Agent.Pkcs11_1_adaptor.h"
#include <sdbus-c++/Types.h>
#include <gtest/gtest.h>
#include <string>
#include <type_traits>
#include <vector>

TEST(Pkcs11XmlCodegen, InterfaceNameMatches)
{
    EXPECT_STREQ(org::librescrs::Agent::Pkcs11_1_adaptor::INTERFACE_NAME, "org.librescrs.Agent.Pkcs11_1");
}

namespace {
// The generated members are private-virtual, so the shape is checked by
// overriding: `override` compiles only against exactly this virtual. An Async
// annotation on the method would make the answer a deferred sdbus::Result.
struct PssCertificatesProbe : org::librescrs::Agent::Pkcs11_1_adaptor
{
    std::vector<std::string> PssCertificates(const sdbus::ObjectPath& reader) override;
};
} // namespace

// PssCertificates is a synchronous method: a reader's path in, certIds out.
TEST(Pkcs11XmlCodegen, PssCertificatesIsASynchronousMethod)
{
    EXPECT_TRUE(std::is_abstract_v<PssCertificatesProbe>) << "the probe overrides one method of the interface";
}
