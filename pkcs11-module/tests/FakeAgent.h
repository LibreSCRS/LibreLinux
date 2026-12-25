// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Test-only fake librescrs-agent on a private session bus. Hosts:
//   - built-in ObjectManager on /org/librescrs/Agent
//   - org.librescrs.Agent.Pkcs11_1 (CertDer/PublicKey/EcPublicKey/Login/Logout/
//     LoginState/SignRaw/Decrypt/Derive), the key methods answering only for
//     the key the served certificate offers
//   - a Reader1 child + (when hasCard) a Card1 child with ReadCertificates that
//     emits Certificates1.Result (certificates + key records) then
//     Operation1.Finished(Ok) BEFORE it replies
//     -- what the agent does for a read it answers from its cache -- and keeps
//     the outcome on the op's Completed/Status/ErrorCode and GetResult
// Used by DBusAgentClientContractTest (the shared AgentClient contract over the
// bus transport) and FakeAgentMain (Pkcs11ToolRpcTest: pkcs11-tool against the
// built module).

#pragma once

#include "AgentInterfaceNames.h" // shared service/path/interface names
#include "CertResultWire.h"      // shared CertResultEntry — no drift from the consumer

#include <LibreSCRS/Agent/KeyIdentity.h>

#include <sdbus-c++/sdbus-c++.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace librescrs_pkcs11_testfake {

// Service / path / interface names come from common/AgentInterfaceNames.h
// (LibreLinux::AgentWire), shared with the production proxy so the fake cannot
// disagree with what the module addresses.
using LibreLinux::AgentWire::kCardIface;
using LibreLinux::AgentWire::kCertificatesIface;
using LibreLinux::AgentWire::kOperation1Iface;
using LibreLinux::AgentWire::kPkcs11Iface;
using LibreLinux::AgentWire::kReaderIface;
using LibreLinux::AgentWire::kRootPath;
using LibreLinux::AgentWire::kServiceName;

// Object paths specific to this fake's tree (not part of the shared contract).
inline constexpr const char* kReader0 = "/org/librescrs/Agent/reader/0";
inline constexpr const char* kCard0 = "/org/librescrs/Agent/card/0";
inline constexpr const char* kOp0 = "/org/librescrs/Agent/op/0";

// One definition, shared with the production consumer (src/AgentClient.cpp), so
// the fake's Result shape can never drift from what the module demarshals.
using LibreSCRS::Pkcs11Agent::CertFieldGroups;
using LibreSCRS::Pkcs11Agent::CertResultEntry;
using LibreSCRS::Pkcs11Agent::KeyRecordWire;

inline const std::vector<std::uint8_t> kCannedSig = {0xAA, 0xBB, 0xCC, 0xDD};
inline const std::vector<std::uint8_t> kCannedPlain = {0x11, 0x22, 0x33};
inline const std::vector<std::uint8_t> kCannedDer = {0x30, 0x82, 0x01};
inline constexpr const char* kCertId = "cert-abc";
// The identity of the key the served certificate offers (32 bytes, as the
// agent names a key); a key method naming any other answers KeyNotFound.
inline const std::vector<std::uint8_t> kKeyIdentity(32, 0x4B);
// The subject CN of every certificate addCertificate() adds.
inline constexpr const char* kOtherHolder = "Another Holder";

// A known RSA public key the fake serves over Pkcs11_1.PublicKey: a 256-byte
// (2048-bit) big-endian modulus whose top byte is non-zero (the CKA_* unpadded
// convention) + the canonical F4 exponent 0x010001.
inline const std::vector<std::uint8_t> kCannedExponent = {0x01, 0x00, 0x01};
inline std::vector<std::uint8_t> cannedModulus()
{
    std::vector<std::uint8_t> n(256, 0x00);
    n[0] = 0xC4; // non-zero MSB => 2048-bit unpadded modulus
    for (std::size_t i = 1; i < n.size(); ++i)
        n[i] = static_cast<std::uint8_t>(i & 0xFF);
    return n;
}

// MIRROR-OF: LibreAgent/client/qt/tests/fakes/FakeAgent.h - the same agent,
// faked twice on purpose: that one is a Qt client's peer, this one speaks
// sdbus-c++ because this module may not link Qt at all.
class FakeAgent
{
public:
    FakeAgent(sdbus::IConnection& conn, bool hasCard, const std::string& preRead)
        : m_hasCard(hasCard), m_preRead(preRead)
    {
        m_root = sdbus::createObject(conn, sdbus::ObjectPath{kRootPath});
        m_root->addObjectManager();
        m_root
            ->addVTable(
                sdbus::registerMethod("CertDer")
                    .implementedAs([this](sdbus::ObjectPath, std::string certId) -> std::vector<std::uint8_t> {
                        if (!m_certDerError.empty())
                            throw sdbus::Error{sdbus::Error::Name{m_certDerError}, "certder err"};
                        for (const auto& extra : m_extraCerts) {
                            if (extra.certId == certId)
                                return extra.der;
                        }
                        return kCannedDer;
                    })
                    .withInputParamNames("reader", "certId")
                    .withOutputParamNames("der"),
                sdbus::registerMethod("PublicKey")
                    .implementedAs([this](sdbus::ObjectPath, std::vector<std::uint8_t> key)
                                       -> std::tuple<std::vector<std::uint8_t>, std::vector<std::uint8_t>> {
                        servedKey(key);
                        ++m_publicKeyCalls;
                        if (!m_publicKeyError.empty())
                            throw sdbus::Error{sdbus::Error::Name{m_publicKeyError}, "pubkey err"};
                        return {cannedModulus(), kCannedExponent};
                    })
                    .withInputParamNames("reader", "keyIdentity")
                    .withOutputParamNames("modulus", "exponent"),
                sdbus::registerMethod("Login")
                    .implementedAs([this](sdbus::ObjectPath) -> std::uint32_t {
                        if (!m_loginError.empty())
                            throw sdbus::Error{sdbus::Error::Name{m_loginError}, "login err"};
                        m_loggedIn = true;
                        return 600;
                    })
                    .withInputParamNames("reader")
                    .withOutputParamNames("idleTimeoutSecs"),
                sdbus::registerMethod("Logout")
                    .implementedAs([this](sdbus::ObjectPath) { m_loggedIn = false; })
                    .withInputParamNames("reader"),
                sdbus::registerMethod("LoginState")
                    .implementedAs([this](sdbus::ObjectPath) -> bool {
                        // What the bus answers for a method an older agent does not have.
                        if (m_withoutLoginState)
                            throw sdbus::Error{sdbus::Error::Name{"org.freedesktop.DBus.Error.UnknownMethod"},
                                               "no such method"};
                        return m_loggedIn;
                    })
                    .withInputParamNames("reader")
                    .withOutputParamNames("active"),
                sdbus::registerMethod("EcPublicKey")
                    .implementedAs(
                        [this](sdbus::ObjectPath, std::vector<std::uint8_t> key)
                            -> std::tuple<std::string, std::vector<std::uint8_t>, std::vector<std::uint8_t>> {
                            servedKey(key);
                            return {"P-384", std::vector<std::uint8_t>(48, 0x11), std::vector<std::uint8_t>(48, 0x22)};
                        })
                    .withInputParamNames("reader", "keyIdentity")
                    .withOutputParamNames("crv", "x", "y"),
                sdbus::registerMethod("SignRaw")
                    .implementedAs([this](sdbus::ObjectPath, std::vector<std::uint8_t> key, std::string mech,
                                          std::vector<std::uint8_t> input) -> std::vector<std::uint8_t> {
                        servedKey(key);
                        if (!m_signError.empty())
                            throw sdbus::Error{sdbus::Error::Name{m_signError}, "sign err"};
                        // Simulate a slow, human-paced on-card sign (PIN
                        // prompt). The agent stays blocked here; the
                        // module must NOT hold its global lock meanwhile.
                        if (const auto d = m_signDelayMs.load(); d > 0)
                            std::this_thread::sleep_for(std::chrono::milliseconds(d));
                        m_lastSignMechanism = std::move(mech);
                        m_lastSignInput = input;
                        return kCannedSig;
                    })
                    .withInputParamNames("reader", "keyIdentity", "mech", "input")
                    .withOutputParamNames("signature"),
                sdbus::registerMethod("Decrypt")
                    .implementedAs([this](sdbus::ObjectPath, std::vector<std::uint8_t> key, std::string,
                                          std::vector<std::uint8_t>) -> std::vector<std::uint8_t> {
                        servedKey(key);
                        if (!m_decryptError.empty())
                            throw sdbus::Error{sdbus::Error::Name{m_decryptError}, "dec err"};
                        return kCannedPlain;
                    })
                    .withInputParamNames("reader", "keyIdentity", "mech", "ciphertext")
                    .withOutputParamNames("plaintext"),
                sdbus::registerMethod("Derive")
                    .implementedAs([this](sdbus::ObjectPath, std::vector<std::uint8_t> key, std::vector<std::uint8_t>) {
                        servedKey(key);
                        if (!m_deriveError.empty())
                            throw sdbus::Error{sdbus::Error::Name{m_deriveError}, "derive err"};
                        return std::vector<std::uint8_t>(48, 0x5A);
                    })
                    .withInputParamNames("reader", "keyIdentity", "point")
                    .withOutputParamNames("z"))
            .forInterface(sdbus::InterfaceName{kPkcs11Iface});

        m_reader = sdbus::createObject(conn, sdbus::ObjectPath{kReader0});
        m_reader
            ->addVTable(sdbus::registerProperty("Name").withGetter([] { return std::string{"FakeReader"}; }),
                        sdbus::registerProperty("HasCard").withGetter([this] { return m_hasCard.load(); }),
                        sdbus::registerProperty("Card").withGetter(
                            [this] { return m_hasCard ? sdbus::ObjectPath{kCard0} : sdbus::ObjectPath{"/"}; }))
            .forInterface(sdbus::InterfaceName{kReaderIface});

        if (m_hasCard) {
            m_card = sdbus::createObject(conn, sdbus::ObjectPath{kCard0});
            m_card
                ->addVTable(sdbus::registerProperty("Capabilities").withGetter([] { return std::uint32_t{0x3}; }),
                            sdbus::registerProperty("Reader").withGetter([] { return sdbus::ObjectPath{kReader0}; }),
                            sdbus::registerProperty("PreReadAuthMethod").withGetter([this] { return m_preRead; }),
                            sdbus::registerProperty("Resolution").withGetter([] { return std::string{"resolved"}; }),
                            sdbus::registerMethod("ReadCertificates")
                                .implementedAs([this] { return readCertificates(); })
                                .withOutputParamNames("operation"))
                .forInterface(sdbus::InterfaceName{kCardIface});
        }

        m_op = sdbus::createObject(conn, sdbus::ObjectPath{kOp0});
        m_op->addVTable(
                sdbus::registerSignal("Result")
                    .withParameters<std::vector<CertResultEntry>, std::vector<KeyRecordWire>>("certificates", "keys"),
                sdbus::registerMethod("GetResult")
                    .implementedAs([this]() -> std::tuple<std::vector<CertResultEntry>, std::vector<KeyRecordWire>> {
                        const std::lock_guard lk(m_resultMtx);
                        if (!m_completed)
                            throw sdbus::Error{sdbus::Error::Name{"org.librescrs.Agent.Error.NoResult"}, "no result"};
                        return {m_lastResult, m_lastKeys};
                    })
                    .withOutputParamNames("certificates", "keys"))
            .forInterface(sdbus::InterfaceName{kCertificatesIface});
        m_op->addVTable(sdbus::registerSignal("Finished")
                            .withParameters<std::uint32_t, std::uint32_t, std::string, std::string>(
                                "status", "errorCode", "msgKey", "msgFallback"),
                        sdbus::registerProperty("Completed").withGetter([this] {
                            const std::lock_guard lk(m_resultMtx);
                            return m_completed;
                        }),
                        sdbus::registerProperty("Status").withGetter([] { return std::uint32_t{0}; }),
                        sdbus::registerProperty("ErrorCode").withGetter([] { return std::uint32_t{0}; }))
            .forInterface(sdbus::InterfaceName{kOperation1Iface});
    }

    // Live-update support: insert/remove the card at runtime and emit the
    // matching ObjectManager signal so a subscribed client invalidates its cache.
    // Requires the connection so a Card1 object can be (re)created.
    void insertCard(sdbus::IConnection& conn)
    {
        if (m_card)
            return;
        m_hasCard = true;
        m_card = sdbus::createObject(conn, sdbus::ObjectPath{kCard0});
        m_card
            ->addVTable(sdbus::registerProperty("Capabilities").withGetter([] { return std::uint32_t{0x3}; }),
                        sdbus::registerProperty("Reader").withGetter([] { return sdbus::ObjectPath{kReader0}; }),
                        sdbus::registerProperty("PreReadAuthMethod").withGetter([this] { return m_preRead; }),
                        sdbus::registerProperty("Resolution").withGetter([] { return std::string{"resolved"}; }),
                        sdbus::registerMethod("ReadCertificates")
                            .implementedAs([this] { return readCertificates(); })
                            .withOutputParamNames("operation"))
            .forInterface(sdbus::InterfaceName{kCardIface});
        m_root->emitSignal(sdbus::SignalName{"InterfacesAdded"})
            .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.ObjectManager"})
            .withArguments(sdbus::ObjectPath{kCard0},
                           std::map<std::string, std::map<std::string, sdbus::Variant>>{{std::string{kCardIface}, {}}});
    }
    void removeCard()
    {
        if (!m_card)
            return;
        m_hasCard = false;
        m_card.reset();
        m_root->emitSignal(sdbus::SignalName{"InterfacesRemoved"})
            .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus.ObjectManager"})
            .withArguments(sdbus::ObjectPath{kCard0}, std::vector<std::string>{std::string{kCardIface}});
    }

    // The served certificate's subject CN, in the agent's own marshal shape;
    // empty (the default) serves no subject fields. Set before the event loop
    // starts (BusFixture's cfg hook), like the error knobs below.
    void setSubjectCn(const std::string& cn)
    {
        m_subjectCn = cn;
    }
    // Serve the card with no certificate at all.
    void serveNoCertificate()
    {
        m_noCertificate = true;
    }
    // The key record says the card does not decipher with the served key.
    void serveKeyThatDoesNotDecipher()
    {
        m_deciphers = false;
    }
    void setAlwaysAuthenticate(bool on)
    {
        m_alwaysAuthenticate = on;
    }
    // The served key's record says the agent signs RSA-PSS with it.
    void serveRsaPssKey()
    {
        m_signsRsaPss = true;
    }
    // The served certificate's key facts, in the agent's own wire words: the
    // card's key ID, the family token ("RSA", "EC", "OTHER"), the size and
    // whether the agent derives with it.
    void setKeyFacts(std::vector<std::uint8_t> keyId, std::string keyType, std::uint32_t bits, bool canDerive)
    {
        m_keyId = std::move(keyId);
        m_keyType = std::move(keyType);
        m_keyBits = bits;
        m_canDerive = canDerive;
    }
    // What the served certificate's cert-info alone says of its key, whatever
    // the key's record says: the family token, whether the agent derives with
    // it and the card's per-operation PIN rule.
    void setCertKeyFacts(std::string keyType, bool canDerive, bool alwaysAuthenticate)
    {
        m_certInfoKeyType = std::move(keyType);
        m_certInfoCanDerive = canDerive;
        m_certInfoAlwaysAuthenticate = alwaysAuthenticate;
    }
    // Serve the certificate as not signing-capable, with a key-agreement usage.
    void serveKeyAgreementOnly()
    {
        m_signingCapable = false;
        m_keyUsageBits = 1U << 4; // keyAgreement
    }
    // The served certificate's RFC 5280 KeyUsage, bit n = ordinal n.
    void setKeyUsageBits(std::uint32_t bits)
    {
        m_keyUsageBits = bits;
    }
    void setSignError(const std::string& name)
    {
        m_signError = name;
    }
    void setDecryptError(const std::string& name)
    {
        m_decryptError = name;
    }
    // An agent from before Pkcs11_1.LoginState.
    void serveWithoutLoginState()
    {
        m_withoutLoginState = true;
    }
    // End the login the way the agent does on its own (idle, lifetime).
    void expireLogin()
    {
        m_loggedIn = false;
    }

    void setLoginError(const std::string& name)
    {
        m_loginError = name;
    }
    void setPublicKeyError(const std::string& name)
    {
        m_publicKeyError = name;
    }
    void setCertDerError(const std::string& name)
    {
        m_certDerError = name;
    }
    void setDeriveError(std::string name)
    {
        m_deriveError = std::move(name);
    }
    // Make SignRaw block for @p ms before replying (simulate a human-paced PIN
    // prompt / slow on-card op). Thread-safe to set from the test thread.
    void setSignDelayMs(int ms)
    {
        m_signDelayMs.store(ms);
    }
    [[nodiscard]] std::vector<std::uint8_t> lastSignInput() const
    {
        return m_lastSignInput;
    }
    [[nodiscard]] std::string lastSignMechanism() const
    {
        return m_lastSignMechanism;
    }
    // How many times Pkcs11_1.PublicKey has been asked.
    [[nodiscard]] int publicKeyCalls() const
    {
        return m_publicKeyCalls.load();
    }

    // One more certificate on the card, listed ahead of the served one. It has
    // the served certificate's key facts and the subject CN kOtherHolder.
    // @p der: its DER; CertDer answers it, and its certId is "cert-" + hex.
    // @p pairing: how it pairs with a key.
    // @p keyIdentity: the key it names; none names no key. kKeyIdentity makes
    // two certificates of one key, described once; any other identity gets a
    // record of its own.
    // @p keyId: its cert-info keyId.
    // Set before the event loop starts.
    void addCertificate(std::vector<std::uint8_t> der, LibreSCRS::Agent::CertPairing pairing,
                        std::optional<std::vector<std::uint8_t>> keyIdentity, std::vector<std::uint8_t> keyId)
    {
        static constexpr char kHex[] = "0123456789abcdef";
        std::string certId = "cert-";
        for (const std::uint8_t b : der) {
            certId += kHex[b >> 4];
            certId += kHex[b & 0x0F];
        }
        m_extraCerts.push_back(ExtraCert{std::move(certId), std::move(der), pairing,
                                         keyIdentity.value_or(std::vector<std::uint8_t>{}), std::move(keyId)});
    }

private:
    // The agent's order: the result is kept and the op marked complete, then
    // Result and Finished go out -- here before the reply, as for a read the
    // agent answers from its cache, so a client learns of the op only after
    // both signals have passed.
    sdbus::ObjectPath readCertificates()
    {
        CertFieldGroups fields;
        if (!m_subjectCn.empty()) {
            // fields["subject"]["cn"] = (labelKey, fallback, Variant{cn})
            fields["subject"]["cn"] =
                sdbus::Struct{std::string{"label.subject.cn"}, std::string{"CN"}, sdbus::Variant{m_subjectCn}};
        }
        CertResultEntry e{std::string{kCertId},
                          m_signingCapable,
                          fields,
                          m_keyUsageBits,
                          std::vector<std::string>{},
                          std::vector<std::string>{},
                          std::uint32_t{255},
                          m_certInfoAlwaysAuthenticate.value_or(m_alwaysAuthenticate),
                          m_keyId,
                          m_certInfoKeyType.value_or(m_keyType),
                          m_keyBits,
                          m_certInfoCanDerive.value_or(m_canDerive),
                          std::string{"proven"},
                          kKeyIdentity};
        std::vector<CertResultEntry> certs;
        std::vector<KeyRecordWire> keys;
        std::vector<std::vector<std::uint8_t>> described; // the agent describes each key once
        CertFieldGroups otherFields;
        otherFields["subject"]["cn"] = sdbus::Struct{std::string{"label.subject.cn"}, std::string{"CN"},
                                                     sdbus::Variant{std::string{kOtherHolder}}};
        for (const auto& extra : m_extraCerts) {
            const bool offers = LibreSCRS::Agent::offersKey(extra.pairing);
            certs.push_back(CertResultEntry{extra.certId, m_signingCapable, otherFields, m_keyUsageBits,
                                            std::vector<std::string>{}, std::vector<std::string>{}, std::uint32_t{255},
                                            m_alwaysAuthenticate, extra.keyId, m_keyType, m_keyBits, m_canDerive,
                                            std::string{LibreSCRS::Agent::certPairingToken(extra.pairing)},
                                            offers ? extra.keyIdentity : std::vector<std::uint8_t>{}});
            if (extra.keyIdentity.empty() || extra.keyIdentity == kKeyIdentity ||
                std::ranges::find(described, extra.keyIdentity) != described.end())
                continue;
            described.push_back(extra.keyIdentity);
            // An added certificate's own key always has a record, whatever is
            // served for the served certificate.
            KeyRecordWire record = keyRecord();
            record["key_identity"] = sdbus::Variant{extra.keyIdentity};
            record["card_id"] = sdbus::Variant{extra.keyId};
            keys.push_back(std::move(record));
        }
        if (!m_noCertificate) {
            certs.push_back(e);
            keys.push_back(keyRecord());
        }
        {
            const std::lock_guard lk(m_resultMtx);
            m_lastResult = certs;
            m_lastKeys = keys;
            m_completed = true;
        }
        m_op->emitSignal(sdbus::SignalName{"Result"})
            .onInterface(sdbus::InterfaceName{kCertificatesIface})
            .withArguments(certs, keys);
        m_op->emitSignal(sdbus::SignalName{"Finished"})
            .onInterface(sdbus::InterfaceName{kOperation1Iface})
            .withArguments(std::uint32_t{0}, std::uint32_t{0}, std::string{}, std::string{});
        return sdbus::ObjectPath{kOp0};
    }

    // The record of the served key, in the agent's own words.
    [[nodiscard]] KeyRecordWire keyRecord() const
    {
        const bool ec = m_keyType == "EC";
        return {{"key_identity", sdbus::Variant{kKeyIdentity}},
                {"label", sdbus::Variant{std::string{"Fake Key"}}},
                {"key_type", sdbus::Variant{m_keyType}},
                {"key_bits", sdbus::Variant{m_keyBits}},
                {"can_sign", sdbus::Variant{m_signingCapable}},
                {"can_decipher", sdbus::Variant{m_deciphers && !ec}},
                {"can_derive", sdbus::Variant{m_canDerive}},
                {"can_sign_pss", sdbus::Variant{m_signsRsaPss}},
                {"always_authenticate", sdbus::Variant{m_alwaysAuthenticate}},
                {"protection", sdbus::Variant{std::string{"pin"}}},
                {"pin_id", sdbus::Variant{std::string{"0x81"}}},
                {"activation_pending", sdbus::Variant{false}},
                {"activatable", sdbus::Variant{false}},
                {"card_id", sdbus::Variant{std::vector<std::uint8_t>{0x0C}}}};
    }

    // A key method names a key a served certificate offers, or none the agent knows.
    void servedKey(const std::vector<std::uint8_t>& key) const
    {
        if (key == kKeyIdentity)
            return;
        for (const auto& extra : m_extraCerts) {
            if (LibreSCRS::Agent::offersKey(extra.pairing) && extra.keyIdentity == key)
                return;
        }
        throw sdbus::Error{sdbus::Error::Name{"org.librescrs.Agent.Error.KeyNotFound"}, "no such key"};
    }

    struct ExtraCert
    {
        std::string certId;
        std::vector<std::uint8_t> der;
        LibreSCRS::Agent::CertPairing pairing;
        std::vector<std::uint8_t> keyIdentity; // empty: names no key
        std::vector<std::uint8_t> keyId;
    };

    std::unique_ptr<sdbus::IObject> m_root;
    std::unique_ptr<sdbus::IObject> m_reader;
    std::unique_ptr<sdbus::IObject> m_card;
    std::unique_ptr<sdbus::IObject> m_op;
    std::atomic<bool> m_hasCard;
    std::string m_preRead;
    std::string m_subjectCn;
    bool m_noCertificate = false;
    bool m_alwaysAuthenticate = false;
    bool m_signsRsaPss = false;
    bool m_deciphers = true;
    bool m_signingCapable = true;
    std::uint32_t m_keyUsageBits = 0x0C; // keyEncipherment | dataEncipherment
    std::vector<std::uint8_t> m_keyId{0x01};
    std::string m_keyType{"RSA"};
    std::uint32_t m_keyBits{2048};
    bool m_canDerive{false};
    // cert-info's own word, when it differs from the key's record.
    std::optional<std::string> m_certInfoKeyType;
    std::optional<bool> m_certInfoCanDerive;
    std::optional<bool> m_certInfoAlwaysAuthenticate;
    std::atomic<int> m_publicKeyCalls{0};
    std::string m_deriveError;
    std::string m_signError;
    std::string m_decryptError;
    std::string m_loginError;
    std::string m_publicKeyError;
    std::string m_certDerError;
    std::atomic<int> m_signDelayMs{0};
    std::atomic<bool> m_loggedIn{false};
    std::atomic<bool> m_withoutLoginState{false};
    std::vector<std::uint8_t> m_lastSignInput;
    std::string m_lastSignMechanism;
    std::mutex m_resultMtx;
    bool m_completed = false;
    std::vector<CertResultEntry> m_lastResult;
    std::vector<KeyRecordWire> m_lastKeys;
    std::vector<ExtraCert> m_extraCerts;
};

// Stand up the fake on a private session bus and claim the agent's well-known
// name. Construct inside a dbus-run-session test.
struct BusFixture
{
    std::unique_ptr<sdbus::IConnection> serverConn;
    std::unique_ptr<FakeAgent> fake;

    explicit BusFixture(bool hasCard = true, const std::string& preRead = "None",
                        const std::function<void(FakeAgent&)>& cfg = {})
    {
        serverConn = sdbus::createSessionBusConnection();
        fake = std::make_unique<FakeAgent>(*serverConn, hasCard, preRead);
        if (cfg)
            cfg(*fake);
        serverConn->requestName(sdbus::ServiceName{kServiceName});
        serverConn->enterEventLoopAsync();
    }
    ~BusFixture()
    {
        if (serverConn)
            serverConn->leaveEventLoop();
    }
};

} // namespace librescrs_pkcs11_testfake
