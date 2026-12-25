// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// DBusAgentClient against a fake agent on a private session bus (dbus-run-session).
// The fake hosts:
//   - org.freedesktop.DBus.ObjectManager on /org/librescrs/Agent (reader+card)
//   - org.librescrs.Agent.Pkcs11_1 on the same path (CertDer/PublicKey/Login/
//     Logout/SignRaw/Decrypt/Derive) returning canned bytes or a chosen Error
//     name, the key methods by key identity; Login/SignRaw/Decrypt/Derive can
//     answer late, as a PIN prompt does
//   - org.librescrs.Agent.Card1.ReadCertificates -> an Operation1 that emits
//     Certificates1.Result (certificates + key records) then
//     Operation1.Finished(Ok)
// so DBusAgentClient::snapshot() can enumerate a card's signing certs end to end.

#include "DBusAgentClient.h"
#include "InteractiveCall.h"
#include "AgentErrorNames.h"     // shared wire error names
#include "AgentInterfaceNames.h" // shared service/path/interface names
#include "CertResultWire.h"      // shared CertResultEntry — no drift from the consumer
#include "CertificateRead.h"

#include <sdbus-c++/sdbus-c++.h>
#include <gtest/gtest.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <variant>
#include <vector>

using namespace LibreSCRS::Pkcs11Agent;
using namespace LibreLinux::AgentWire;
using LibreSCRS::Agent::ErrorCode;
using LibreSCRS::Agent::Operations::OperationStatus;

namespace {

// Service / path / interface names come from common/AgentInterfaceNames.h
// (LibreLinux::AgentWire, visible via the using-namespace above) — shared with
// the production proxy. Only this fake's specific object paths are local.
constexpr const char* kReader0 = "/org/librescrs/Agent/reader/0";
constexpr const char* kCard0 = "/org/librescrs/Agent/card/0";
constexpr const char* kOp0 = "/org/librescrs/Agent/op/0";
constexpr const char* kOpHeld = "/org/librescrs/Agent/op/held";
constexpr const char* kReader1 = "/org/librescrs/Agent/reader/1";
constexpr const char* kCard1 = "/org/librescrs/Agent/card/1";

using ManagedObjects = std::map<sdbus::ObjectPath, std::map<std::string, std::map<std::string, sdbus::Variant>>>;
// CertFieldGroups + CertResultEntry come from CertResultWire.h (shared), via the
// using-namespace above.

const std::vector<std::uint8_t> kCannedSig = {0xAA, 0xBB, 0xCC, 0xDD};
const std::vector<std::uint8_t> kCannedPlain = {0x11, 0x22, 0x33};
const std::vector<std::uint8_t> kCannedZ(48, 0x5A);
const std::vector<std::uint8_t> kCannedDer = {0x30, 0x82, 0x01};
const std::vector<std::uint8_t> kCannedModulus = {0xC4, 0x07, 0x19, 0x2A, 0x3B, 0x4C}; // non-zero MSB
const std::vector<std::uint8_t> kCannedExponent = {0x01, 0x00, 0x01};

// The key the served certificate offers, in the agent's wire spelling and as
// the client names it.
const std::vector<std::uint8_t> kKeyBytes(32, 0x4B);
const LibreSCRS::Agent::KeyIdentityBytes kKey = LibreSCRS::Agent::keyIdentityFrom(kKeyBytes).value();

// The RSA key of a successful publicKey(); a test that reached here asserted has_value().
const LibreSCRS::Agent::Operations::RsaPublicKey& rsaOf(const PublicKeyResult& r)
{
    return std::get<LibreSCRS::Agent::Operations::RsaPublicKey>(*r);
}

// A key's record in the agent's own words: a PIN-protected RSA key, active,
// that the agent does not sign RSA-PSS with.
KeyRecordWire wellFormedKeyRecord(const std::vector<std::uint8_t>& identity)
{
    return {{"key_identity", sdbus::Variant{identity}},
            {"label", sdbus::Variant{std::string{"Signing key"}}},
            {"key_type", sdbus::Variant{std::string{"RSA"}}},
            {"key_bits", sdbus::Variant{std::uint32_t{2048}}},
            {"can_sign", sdbus::Variant{true}},
            {"can_decipher", sdbus::Variant{true}},
            {"can_derive", sdbus::Variant{false}},
            {"can_sign_pss", sdbus::Variant{false}},
            {"always_authenticate", sdbus::Variant{false}},
            {"protection", sdbus::Variant{std::string{"pin"}}},
            {"pin_id", sdbus::Variant{std::string{"0x81"}}},
            {"activation_pending", sdbus::Variant{false}},
            {"activatable", sdbus::Variant{false}},
            {"card_id", sdbus::Variant{std::vector<std::uint8_t>{0x0C}}}};
}

// Configurable fake agent. Each Pkcs11_1 method returns its canned bytes or, if
// a non-empty error name is set, answers with that error.
// MIRROR-OF: LibreAgent/client/qt/tests/fakes/FakeAgent.h - a third fake of
// the same agent, kept because this one is scripted per test case with canned
// bytes and chosen error names rather than driven as a shared fixture.
class FakeAgent
{
public:
    // @p resolution: the card's Card1.Resolution, or nothing for an agent
    // that predates the property.
    explicit FakeAgent(sdbus::IConnection& conn, bool hasCard, const std::string& preRead,
                       std::optional<std::string> resolution = std::nullopt)
        : m_hasCard(hasCard), m_preRead(preRead), m_resolution(resolution.value_or(std::string{}))
    {
        m_root = sdbus::createObject(conn, sdbus::ObjectPath{kRootPath});
        // Built-in ObjectManager auto-enumerates the reader/card child objects
        // exported below (matches the real agent's GetManagedObjects shape).
        m_root->addObjectManager();

        // Every call on Pkcs11_1 is counted, a method this fake does not serve
        // included: the match sees the call before the object answers it.
        m_pkcs11CallWatch = conn.addMatch(
            "type='method_call',interface='" + std::string{kPkcs11Iface} + "'",
            [this](sdbus::Message) { ++m_pkcs11Calls; }, sdbus::return_slot);
        m_listingWatch = conn.addMatch(
            "type='method_call',interface='" + std::string{kObjectManagerIface} + "',member='GetManagedObjects'",
            [this](sdbus::Message) { ++m_listings; }, sdbus::return_slot);

        m_root
            ->addVTable(
                sdbus::registerMethod("CertDer")
                    .implementedAs([](sdbus::ObjectPath, std::string) { return kCannedDer; })
                    .withInputParamNames("reader", "certId")
                    .withOutputParamNames("der"),
                sdbus::registerMethod("PublicKey")
                    .implementedAs([this](sdbus::ObjectPath, std::vector<std::uint8_t> key)
                                       -> std::tuple<std::vector<std::uint8_t>, std::vector<std::uint8_t>> {
                        if (!m_publicKeyError.empty())
                            throw sdbus::Error{sdbus::Error::Name{m_publicKeyError}, "pubkey err"};
                        ++m_publicKeyCalls;
                        std::lock_guard lk(m_modMtx);
                        m_publicKeyArguments.push_back(std::move(key));
                        return {m_modulus, kCannedExponent};
                    })
                    .withInputParamNames("reader", "keyIdentity")
                    .withOutputParamNames("modulus", "exponent"),
                sdbus::registerMethod("Login")
                    .implementedAs([this](sdbus::Result<std::uint32_t>&& result, sdbus::ObjectPath) {
                        if (!m_loginError.empty()) {
                            result.returnError(sdbus::Error{sdbus::Error::Name{m_loginError}, "login err"});
                            return;
                        }
                        answerLater(std::move(result), std::uint32_t{600});
                    })
                    .withInputParamNames("reader")
                    .withOutputParamNames("idleTimeoutSecs"),
                sdbus::registerMethod("Logout").implementedAs([](sdbus::ObjectPath) {}).withInputParamNames("reader"),
                sdbus::registerMethod("SignRaw")
                    .implementedAs([this](sdbus::Result<std::vector<std::uint8_t>>&& result, sdbus::ObjectPath,
                                          std::vector<std::uint8_t> key, std::string, std::vector<std::uint8_t>) {
                        {
                            const std::lock_guard lk(m_modMtx);
                            m_lastSignKey = std::move(key);
                        }
                        if (!m_signError.empty()) {
                            result.returnError(sdbus::Error{sdbus::Error::Name{m_signError}, "sign err"});
                            return;
                        }
                        answerLater(std::move(result), kCannedSig);
                    })
                    .withInputParamNames("reader", "keyIdentity", "mech", "input")
                    .withOutputParamNames("signature"),
                sdbus::registerMethod("Decrypt")
                    .implementedAs([this](sdbus::Result<std::vector<std::uint8_t>>&& result, sdbus::ObjectPath,
                                          std::vector<std::uint8_t>, std::string, std::vector<std::uint8_t>) {
                        if (!m_decryptError.empty()) {
                            result.returnError(sdbus::Error{sdbus::Error::Name{m_decryptError}, "dec err"});
                            return;
                        }
                        answerLater(std::move(result), kCannedPlain);
                    })
                    .withInputParamNames("reader", "keyIdentity", "mech", "ciphertext")
                    .withOutputParamNames("plaintext"),
                sdbus::registerMethod("Derive")
                    .implementedAs([this](sdbus::Result<std::vector<std::uint8_t>>&& result, sdbus::ObjectPath,
                                          std::vector<std::uint8_t>,
                                          std::vector<std::uint8_t>) { answerLater(std::move(result), kCannedZ); })
                    .withInputParamNames("reader", "keyIdentity", "point")
                    .withOutputParamNames("z"))
            .forInterface(sdbus::InterfaceName{kPkcs11Iface});

        // Reader1 child object — properties read by GetManagedObjects.
        m_reader = sdbus::createObject(conn, sdbus::ObjectPath{kReader0});
        m_reader
            ->addVTable(sdbus::registerProperty("Name").withGetter([] { return std::string{"FakeReader"}; }),
                        sdbus::registerProperty("HasCard").withGetter([this] { return m_hasCard.load(); }),
                        sdbus::registerProperty("Card").withGetter(
                            [this] { return m_hasCard ? sdbus::ObjectPath{kCard0} : sdbus::ObjectPath{"/"}; }))
            .forInterface(sdbus::InterfaceName{kReaderIface});

        if (m_hasCard) {
            // Card1 child object — Card1 properties + ReadCertificates.
            m_card = sdbus::createObject(conn, sdbus::ObjectPath{kCard0});
            m_card
                ->addVTable(sdbus::registerProperty("Capabilities").withGetter([] { return std::uint32_t{0x3}; }),
                            sdbus::registerProperty("Reader").withGetter([] { return sdbus::ObjectPath{kReader0}; }),
                            sdbus::registerProperty("PreReadAuthMethod").withGetter([this] {
                                const std::lock_guard lk(m_propMtx);
                                return m_preRead;
                            }),
                            sdbus::registerMethod("ReadCertificates")
                                .implementedAs([this] {
                                    ++m_readCalls;
                                    return readCertificates();
                                })
                                .withOutputParamNames("operation"))
                .forInterface(sdbus::InterfaceName{kCardIface});
            if (resolution) {
                m_card
                    ->addVTable(sdbus::registerProperty("Resolution").withGetter([this] {
                        const std::lock_guard lk(m_propMtx);
                        return m_resolution;
                    }))
                    .forInterface(sdbus::InterfaceName{kCardIface});
            }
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
                        ++m_getResultCalls;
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
                        sdbus::registerProperty("Status").withGetter([this] { return m_finishStatus.load(); }),
                        sdbus::registerProperty("ErrorCode").withGetter([this] { return m_finishErrorCode.load(); }),
                        sdbus::registerMethod("Cancel").implementedAs([this] { ++m_cancelCalls; }))
            .forInterface(sdbus::InterfaceName{kOperation1Iface});
    }

    // Emit Result and Finished before ReadCertificates replies, as the agent
    // does for a read it answers from its cache.
    void emitBeforeReply()
    {
        m_emitBeforeReply = true;
    }
    // Emit Result before ReadCertificates replies but mark the op complete
    // and emit Finished only afterwards: the agent's worker between its
    // Result and its completion when the client subscribes.
    void emitResultBeforeReplyFinishLater()
    {
        m_resultBeforeReplyFinishLater = true;
    }
    // Refuse the next ReadCertificates, as an agent that is busy or restarting does.
    void refuseNextRead()
    {
        m_refuseNextRead = true;
    }
    // Refuse every ReadCertificates with @p errorName; empty stops refusing.
    void refuseReadsWith(std::string errorName)
    {
        const std::lock_guard lk(m_propMtx);
        m_refuseReadsWith = std::move(errorName);
    }
    // Change the card's Card1.Resolution and PreReadAuthMethod while it stays
    // seated, as the agent does when it finishes recognising the card. Only a
    // PropertiesChanged would announce it, and this client does not follow
    // those, so nothing is emitted.
    void resolveAs(std::string preRead)
    {
        const std::lock_guard lk(m_propMtx);
        m_preRead = std::move(preRead);
        m_resolution = "resolved";
    }
    // End every read with Operation1 @p status and @p errorCode and no
    // certificates: the holder closing the CAN window ends it Cancelled.
    void finishReadsWith(LibreSCRS::Agent::Operations::OperationStatus status,
                         LibreSCRS::Agent::ErrorCode errorCode = LibreSCRS::Agent::ErrorCode::None)
    {
        m_finishStatus = static_cast<std::uint32_t>(status);
        m_finishErrorCode = static_cast<std::uint32_t>(errorCode);
    }
    // A second reader holding a card whose every read the agent refuses as
    // busy: the snapshot is never complete while it is seated.
    void seatABusySecondCard(sdbus::IConnection& conn)
    {
        m_reader1 = sdbus::createObject(conn, sdbus::ObjectPath{kReader1});
        m_reader1
            ->addVTable(sdbus::registerProperty("Name").withGetter([] { return std::string{"FakeReader 1"}; }),
                        sdbus::registerProperty("HasCard").withGetter([] { return true; }),
                        sdbus::registerProperty("Card").withGetter([] { return sdbus::ObjectPath{kCard1}; }))
            .forInterface(sdbus::InterfaceName{kReaderIface});
        m_card1 = sdbus::createObject(conn, sdbus::ObjectPath{kCard1});
        m_card1
            ->addVTable(sdbus::registerProperty("Capabilities").withGetter([] { return std::uint32_t{0x3}; }),
                        sdbus::registerProperty("Reader").withGetter([] { return sdbus::ObjectPath{kReader1}; }),
                        sdbus::registerProperty("PreReadAuthMethod").withGetter([] { return std::string{"None"}; }),
                        sdbus::registerMethod("ReadCertificates")
                            .implementedAs([this]() -> sdbus::ObjectPath {
                                ++m_secondCardReadCalls;
                                throw sdbus::Error{sdbus::Error::Name{kErrCommunication}, "busy"};
                            })
                            .withOutputParamNames("operation"))
            .forInterface(sdbus::InterfaceName{kCardIface});
    }
    // How the served certificate names its key: the pairing token and the
    // identity (empty: names none). Default: "proven" and kKeyBytes.
    void nameTheKeyAs(std::string pairing, std::vector<std::uint8_t> identity)
    {
        const std::lock_guard lk(m_resultMtx);
        m_pairing = std::move(pairing);
        m_certKeyIdentity = std::move(identity);
    }
    // Change the served key's record: set an entry, or erase it when @p value
    // is empty.
    void setKeyRecordEntry(const std::string& key, std::optional<sdbus::Variant> value)
    {
        const std::lock_guard lk(m_resultMtx);
        if (value)
            m_keyRecord.insert_or_assign(key, std::move(*value));
        else
            m_keyRecord.erase(key);
    }
    // Serve a second certificate, "cert-second", offering the key @p identity
    // beside a well-formed record of it; the served key's identity makes two
    // certificates of one key, which the listing describes once.
    void serveASecondCertificate(std::vector<std::uint8_t> identity)
    {
        const std::lock_guard lk(m_resultMtx);
        m_secondKeyIdentity = std::move(identity);
    }
    // What the served certificate's cert-info says of its key: the family
    // token, the size, whether the agent derives with it and the card's
    // per-operation PIN rule. Default: "RSA", 2048, no, no.
    void setCertKeyFacts(std::string keyType, std::uint32_t bits, bool canDerive, bool alwaysAuthenticate)
    {
        const std::lock_guard lk(m_resultMtx);
        m_certKeyType = std::move(keyType);
        m_certKeyBits = bits;
        m_certCanDerive = canDerive;
        m_certAlwaysAuthenticate = alwaysAuthenticate;
    }
    // Serve the listing with no key record at all.
    void serveNoKeyRecord()
    {
        const std::lock_guard lk(m_resultMtx);
        m_serveKeyRecord = false;
    }
    // Hold the next read open until releaseTheHeldRead(). It answers on an
    // operation of its own with the listing as it stood when it was asked
    // for, so a read asked for after it can end before it.
    void holdTheNextRead(sdbus::IConnection& conn)
    {
        m_held = sdbus::createObject(conn, sdbus::ObjectPath{kOpHeld});
        m_held
            ->addVTable(
                sdbus::registerSignal("Result")
                    .withParameters<std::vector<CertResultEntry>, std::vector<KeyRecordWire>>("certificates", "keys"),
                sdbus::registerMethod("GetResult")
                    .implementedAs([this]() -> std::tuple<std::vector<CertResultEntry>, std::vector<KeyRecordWire>> {
                        const std::lock_guard lk(m_resultMtx);
                        if (!m_heldCompleted)
                            throw sdbus::Error{sdbus::Error::Name{"org.librescrs.Agent.Error.NoResult"}, "no result"};
                        return {m_heldResult, m_heldKeys};
                    })
                    .withOutputParamNames("certificates", "keys"))
            .forInterface(sdbus::InterfaceName{kCertificatesIface});
        m_held
            ->addVTable(sdbus::registerSignal("Finished")
                            .withParameters<std::uint32_t, std::uint32_t, std::string, std::string>(
                                "status", "errorCode", "msgKey", "msgFallback"),
                        sdbus::registerProperty("Completed").withGetter([this] {
                            const std::lock_guard lk(m_resultMtx);
                            return m_heldCompleted;
                        }),
                        sdbus::registerProperty("Status").withGetter([] { return std::uint32_t{0}; }),
                        sdbus::registerProperty("ErrorCode").withGetter([] { return std::uint32_t{0}; }),
                        sdbus::registerMethod("Cancel").implementedAs([] {}))
            .forInterface(sdbus::InterfaceName{kOperation1Iface});
        m_holdNextRead = true;
    }
    [[nodiscard]] bool aReadIsHeld() const
    {
        return m_readHeld.load();
    }
    void releaseTheHeldRead()
    {
        std::vector<CertResultEntry> certs;
        std::vector<KeyRecordWire> keys;
        {
            const std::lock_guard lk(m_resultMtx);
            m_heldCompleted = true;
            certs = m_heldResult;
            keys = m_heldKeys;
        }
        m_held->emitSignal(sdbus::SignalName{"Result"})
            .onInterface(sdbus::InterfaceName{kCertificatesIface})
            .withArguments(certs, keys);
        m_held->emitSignal(sdbus::SignalName{"Finished"})
            .onInterface(sdbus::InterfaceName{kOperation1Iface})
            .withArguments(std::uint32_t{0}, std::uint32_t{0}, std::string{}, std::string{});
    }
    // Every GetManagedObjects that arrived: each is one listing the client asked for.
    [[nodiscard]] int listings() const
    {
        return m_listings.load();
    }
    // Every call that arrived on Pkcs11_1, a method this fake does not serve included.
    [[nodiscard]] int pkcs11Calls() const
    {
        return m_pkcs11Calls.load();
    }
    [[nodiscard]] std::vector<std::uint8_t> lastSignKey()
    {
        const std::lock_guard lk(m_modMtx);
        return m_lastSignKey;
    }
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> publicKeyArguments()
    {
        const std::lock_guard lk(m_modMtx);
        return m_publicKeyArguments;
    }
    // Start every read and never end it: a CAN window nobody answers.
    void neverFinishReads()
    {
        m_neverFinishReads = true;
    }
    [[nodiscard]] int readCalls() const
    {
        return m_readCalls.load();
    }
    [[nodiscard]] int secondCardReadCalls() const
    {
        return m_secondCardReadCalls.load();
    }
    [[nodiscard]] int cancelCalls() const
    {
        return m_cancelCalls.load();
    }
    [[nodiscard]] int getResultCalls() const
    {
        return m_getResultCalls.load();
    }

    // A human-paced call (PIN prompt): Login/SignRaw/Decrypt/Derive answer this
    // much later, from a thread of their own, so this fake's bus loop stays free.
    void setInteractiveDelayMs(int ms)
    {
        m_interactiveDelayMs.store(ms);
    }

    ~FakeAgent()
    {
        std::lock_guard lk(m_answerMtx);
        for (auto& t : m_answers)
            t.join();
    }

    void setSignError(const std::string& name)
    {
        m_signError = name;
    }
    void setDecryptError(const std::string& name)
    {
        m_decryptError = name;
    }
    void setLoginError(const std::string& name)
    {
        m_loginError = name;
    }
    void setPublicKeyError(const std::string& name)
    {
        m_publicKeyError = name;
    }
    // Populate the subject-CN field group in the next Certificates1.Result, built
    // in the EXACT a{sa{s(ssv)}} shape the agent marshals (the value rides in the
    // Variant, member 2 of the (ssv) struct). Used to exercise the CN demarshal
    // path the empty-fields default never covers.
    void setSubjectCn(const std::string& cn)
    {
        m_subjectCn = cn;
    }

    // Swap the modulus the next PublicKey call returns (tests that the client's
    // pubKeyCache is/ isn't refreshed).
    void setModulus(std::vector<std::uint8_t> mod)
    {
        std::lock_guard lk(m_modMtx);
        m_modulus = std::move(mod);
    }
    [[nodiscard]] int publicKeyCalls() const
    {
        return m_publicKeyCalls.load();
    }

    // Emit ObjectManager.InterfacesRemoved for the card path — exactly what the
    // agent does on a card-remove. The client must drop its caches (snapshot +
    // pubKey) so a later fetch re-enumerates.
    void emitInterfacesRemoved()
    {
        m_root->emitSignal(sdbus::SignalName{"InterfacesRemoved"})
            .onInterface(sdbus::InterfaceName{kObjectManagerIface})
            .withArguments(sdbus::ObjectPath{kCard0}, std::vector<std::string>{std::string{kCardIface}});
    }

private:
    [[nodiscard]] std::string readRefusal()
    {
        const std::lock_guard lk(m_propMtx);
        return m_refuseReadsWith;
    }

    sdbus::ObjectPath readCertificates()
    {
        if (m_refuseNextRead.exchange(false))
            throw sdbus::Error{sdbus::Error::Name{"org.librescrs.Agent.Error.CommunicationError"}, "busy"};
        if (const std::string refusal = readRefusal(); !refusal.empty())
            throw sdbus::Error{sdbus::Error::Name{refusal}, "refused"};
        {
            const std::lock_guard lk(m_resultMtx);
            m_completed = false;
        }
        if (m_neverFinishReads)
            return sdbus::ObjectPath{kOp0};
        if (m_holdNextRead.exchange(false)) {
            const auto certs = certificates(m_subjectCn);
            const auto keys = keyRecords();
            {
                const std::lock_guard lk(m_resultMtx);
                m_heldResult = certs;
                m_heldKeys = keys;
            }
            m_readHeld = true;
            return sdbus::ObjectPath{kOpHeld};
        }
        if (m_emitBeforeReply) {
            finishRead(m_subjectCn);
            return sdbus::ObjectPath{kOp0};
        }
        if (m_resultBeforeReplyFinishLater) {
            const auto certs = certificates(m_subjectCn);
            const auto keys = keyRecords();
            {
                const std::lock_guard lk(m_resultMtx);
                m_lastResult = certs;
                m_lastKeys = keys;
            }
            m_op->emitSignal(sdbus::SignalName{"Result"})
                .onInterface(sdbus::InterfaceName{kCertificatesIface})
                .withArguments(certs, keys);
            std::thread([this] {
                std::this_thread::sleep_for(std::chrono::milliseconds(80));
                {
                    const std::lock_guard lk(m_resultMtx);
                    m_completed = true;
                }
                emitFinished();
            }).detach();
            return sdbus::ObjectPath{kOp0};
        }
        // Otherwise finish shortly after the method returns, so the client has
        // installed its match rules by the time the signals fire.
        std::thread([this, cn = m_subjectCn] {
            std::this_thread::sleep_for(std::chrono::milliseconds(80));
            finishRead(cn);
        }).detach();
        return sdbus::ObjectPath{kOp0};
    }

    std::vector<CertResultEntry> certificates(const std::string& cn)
    {
        CertFieldGroups fields;
        if (!cn.empty()) {
            // fields["subject"]["cn"] = (labelKey, fallback, Variant{cn})
            fields["subject"]["cn"] =
                sdbus::Struct{std::string{"label.subject.cn"}, std::string{"CN"}, sdbus::Variant{cn}};
        }
        CertResultEntry e{std::string{"cert-abc"},
                          true,
                          fields,
                          std::uint32_t{0x0C} /*keyEnc|dataEnc*/,
                          std::vector<std::string>{},
                          std::vector<std::string>{},
                          std::uint32_t{255},
                          false,
                          std::vector<std::uint8_t>{0x01},
                          std::string{"RSA"},
                          std::uint32_t{2048},
                          false,
                          std::string{},
                          std::vector<std::uint8_t>{}};
        CertResultEntry second = e;
        {
            const std::lock_guard lk(m_resultMtx);
            e.get<7>() = m_certAlwaysAuthenticate;
            e.get<9>() = m_certKeyType;
            e.get<10>() = m_certKeyBits;
            e.get<11>() = m_certCanDerive;
            e.get<12>() = m_pairing;
            e.get<13>() = m_certKeyIdentity;
            if (m_secondKeyIdentity.empty())
                return {e};
            second.get<0>() = "cert-second";
            second.get<12>() = "proven";
            second.get<13>() = m_secondKeyIdentity;
        }
        return {e, second};
    }

    std::vector<KeyRecordWire> keyRecords()
    {
        const std::lock_guard lk(m_resultMtx);
        std::vector<KeyRecordWire> out;
        if (m_serveKeyRecord)
            out.push_back(m_keyRecord);
        if (!m_secondKeyIdentity.empty() && m_secondKeyIdentity != kKeyBytes)
            out.push_back(wellFormedKeyRecord(m_secondKeyIdentity));
        return out;
    }

    void emitFinished()
    {
        m_op->emitSignal(sdbus::SignalName{"Finished"})
            .onInterface(sdbus::InterfaceName{kOperation1Iface})
            .withArguments(m_finishStatus.load(), m_finishErrorCode.load(), std::string{}, std::string{});
    }

    // The agent's order: the result is kept and the op marked complete, then
    // Result and Finished go out. A read that did not end Ok has no result.
    void finishRead(const std::string& cn)
    {
        if (m_finishStatus.load() != 0) {
            {
                const std::lock_guard lk(m_resultMtx);
                m_lastResult.clear();
                m_lastKeys.clear();
                m_completed = true;
            }
            emitFinished();
            return;
        }
        const auto certs = certificates(cn);
        const auto keys = keyRecords();
        {
            const std::lock_guard lk(m_resultMtx);
            m_lastResult = certs;
            m_lastKeys = keys;
            m_completed = true;
        }
        m_op->emitSignal(sdbus::SignalName{"Result"})
            .onInterface(sdbus::InterfaceName{kCertificatesIface})
            .withArguments(certs, keys);
        emitFinished();
    }

    std::unique_ptr<sdbus::IObject> m_root;
    std::unique_ptr<sdbus::IObject> m_reader;
    std::unique_ptr<sdbus::IObject> m_card;
    std::unique_ptr<sdbus::IObject> m_op;
    std::unique_ptr<sdbus::IObject> m_reader1;
    std::unique_ptr<sdbus::IObject> m_card1;
    std::atomic<bool> m_hasCard;
    // Read on the bus thread, changed from the test's: guarded.
    std::mutex m_propMtx;
    std::string m_preRead;
    std::string m_resolution;
    std::string m_refuseReadsWith;
    std::atomic<std::uint32_t> m_finishStatus{0};
    std::atomic<std::uint32_t> m_finishErrorCode{0};
    std::atomic<int> m_readCalls{0};
    std::atomic<int> m_secondCardReadCalls{0};
    std::atomic<int> m_cancelCalls{0};
    std::atomic<bool> m_neverFinishReads{false};
    template <typename Value>
    void answerLater(sdbus::Result<Value>&& result, Value value)
    {
        const int delayMs = m_interactiveDelayMs.load();
        if (delayMs <= 0) {
            result.returnResults(value);
            return;
        }
        std::lock_guard lk(m_answerMtx);
        m_answers.emplace_back([r = std::move(result), v = std::move(value), delayMs] {
            std::this_thread::sleep_for(std::chrono::milliseconds(delayMs));
            r.returnResults(v);
        });
    }

    std::atomic<int> m_interactiveDelayMs{0};
    std::mutex m_answerMtx;
    std::vector<std::thread> m_answers;
    std::string m_signError;
    std::string m_decryptError;
    std::string m_loginError;
    std::string m_publicKeyError;
    std::string m_subjectCn;
    std::mutex m_modMtx;
    std::vector<std::uint8_t> m_modulus = kCannedModulus;
    std::atomic<int> m_publicKeyCalls{0};
    std::atomic<bool> m_emitBeforeReply{false};
    std::atomic<bool> m_resultBeforeReplyFinishLater{false};
    std::atomic<bool> m_refuseNextRead{false};
    std::atomic<int> m_getResultCalls{0};
    std::vector<std::uint8_t> m_lastSignKey;
    std::vector<std::vector<std::uint8_t>> m_publicKeyArguments;
    // Declared before the watch that counts into it, so the watch is gone
    // before the count is.
    std::atomic<int> m_pkcs11Calls{0};
    sdbus::Slot m_pkcs11CallWatch;
    std::atomic<int> m_listings{0};
    sdbus::Slot m_listingWatch;
    std::atomic<bool> m_holdNextRead{false};
    std::atomic<bool> m_readHeld{false};
    bool m_heldCompleted = false;
    std::vector<CertResultEntry> m_heldResult;
    std::vector<KeyRecordWire> m_heldKeys;
    std::mutex m_resultMtx;
    bool m_completed = false;
    std::vector<CertResultEntry> m_lastResult;
    std::vector<KeyRecordWire> m_lastKeys;
    std::string m_pairing{"proven"};
    std::vector<std::uint8_t> m_certKeyIdentity = kKeyBytes;
    std::string m_certKeyType{"RSA"};
    std::uint32_t m_certKeyBits = 2048;
    bool m_certCanDerive = false;
    bool m_certAlwaysAuthenticate = false;
    bool m_serveKeyRecord = true;
    // The served key's record.
    KeyRecordWire m_keyRecord = wellFormedKeyRecord(kKeyBytes);
    std::vector<std::uint8_t> m_secondKeyIdentity; // empty: no second certificate
    // Last, so the held read's object goes before the state it answers from.
    std::unique_ptr<sdbus::IObject> m_held;
};

struct BusFixture
{
    std::unique_ptr<sdbus::IConnection> serverConn;
    std::unique_ptr<FakeAgent> fake;

    explicit BusFixture(bool hasCard = true, const std::string& preRead = "None",
                        const std::function<void(FakeAgent&)>& cfg = {},
                        std::optional<std::string> resolution = std::nullopt)
    {
        serverConn = sdbus::createSessionBusConnection();
        fake = std::make_unique<FakeAgent>(*serverConn, hasCard, preRead, std::move(resolution));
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

// The slot listing a loader makes before it uses a key: the listing is what
// offers the key to the client.
void listSlots(DBusAgentClient& client)
{
    const auto snap = client.snapshot();
    ASSERT_EQ(snap.readers.size(), 1u);
    ASSERT_EQ(snap.readers[0].certs.size(), 1u);
}

// The card is pulled: the client forgets its listing, and the next snapshot()
// asks the agent again.
void forgetTheListing(BusFixture& bus)
{
    bus.fake->emitInterfacesRemoved();
    // Let the client's event loop dispatch the signal.
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
}

} // namespace

TEST(DBusAgentClient, MapErrorNamePure)
{
    EXPECT_EQ(mapErrorName("org.librescrs.Agent.Error.UserNotLoggedIn"), Status::UserNotLoggedIn);
    EXPECT_EQ(mapErrorName("org.librescrs.Agent.Error.NotSupported"), Status::NotSupported);
    EXPECT_EQ(mapErrorName("org.librescrs.Agent.Error.Cancelled"), Status::Cancelled);
    EXPECT_EQ(mapErrorName("org.librescrs.Agent.Error.AuthFailed"), Status::AuthFailed);
    EXPECT_EQ(mapErrorName("org.librescrs.Agent.Error.KeyNotFound"), Status::KeyNotFound);
    EXPECT_EQ(mapErrorName("org.librescrs.Agent.Error.RateLimited"), Status::RateLimited);
    EXPECT_EQ(mapErrorName("org.librescrs.Agent.Error.CommunicationError"), Status::Communication);
    EXPECT_EQ(mapErrorName("org.example.Other"), Status::GeneralError);
}

TEST(DBusAgentClient, SignRawReturnsCannedSignature)
{
    BusFixture bus;
    DBusAgentClient client;
    ASSERT_TRUE(client.connected());
    listSlots(client);
    const std::vector<std::uint8_t> input{0x01, 0x02};
    auto r = client.signRaw(kReader0, kKey, LibreSCRS::Agent::Mechanism::RsaPkcs1Sign, input);
    EXPECT_EQ(r.status, Status::Ok);
    EXPECT_EQ(r.bytes, kCannedSig);
}

TEST(DBusAgentClient, DecryptReturnsCannedPlaintext)
{
    BusFixture bus;
    DBusAgentClient client;
    listSlots(client);
    const std::vector<std::uint8_t> input{0x09};
    auto r = client.decrypt(kReader0, kKey, input);
    EXPECT_EQ(r.status, Status::Ok);
    EXPECT_EQ(r.bytes, kCannedPlain);
}

TEST(DBusAgentClient, LoginReturnsIdleTimeout)
{
    BusFixture bus;
    DBusAgentClient client;
    auto r = client.login(kReader0);
    EXPECT_EQ(r.status, Status::Ok);
    EXPECT_EQ(r.idleTimeoutSecs, 600u);
}

TEST(DBusAgentClient, CertDerReturnsBytes)
{
    BusFixture bus;
    DBusAgentClient client;
    auto r = client.certDer(kReader0, "cert-abc");
    EXPECT_EQ(r.status, Status::Ok);
    EXPECT_EQ(r.bytes, kCannedDer);
}

TEST(DBusAgentClient, PublicKeyReturnsModulusAndExponent)
{
    BusFixture bus;
    DBusAgentClient client;
    listSlots(client);
    auto r = client.publicKey(kReader0, kKey, LibreSCRS::Agent::KeyType::Rsa);
    ASSERT_TRUE(r.has_value()) << static_cast<int>(r.error());
    EXPECT_EQ(rsaOf(r).modulus, kCannedModulus);
    EXPECT_EQ(rsaOf(r).exponent, kCannedExponent);
}

TEST(DBusAgentClient, PublicKeyServesFromCacheOnSecondCall)
{
    // The RSA public key is immutable for a cert, so the second fetch is served
    // from the client's pubKeyCache without a second round-trip (the modulus the
    // fake swaps in between is NOT observed).
    BusFixture bus;
    DBusAgentClient client;
    listSlots(client);
    auto r1 = client.publicKey(kReader0, kKey, LibreSCRS::Agent::KeyType::Rsa);
    ASSERT_TRUE(r1.has_value());
    EXPECT_EQ(rsaOf(r1).modulus, kCannedModulus);
    EXPECT_EQ(bus.fake->publicKeyCalls(), 1);

    bus.fake->setModulus({0xDE, 0xAD, 0xBE, 0xEF});
    auto r2 = client.publicKey(kReader0, kKey, LibreSCRS::Agent::KeyType::Rsa);
    ASSERT_TRUE(r2.has_value());
    EXPECT_EQ(rsaOf(r2).modulus, kCannedModulus) << "second call served from cache, not re-fetched";
    EXPECT_EQ(bus.fake->publicKeyCalls(), 1) << "no second round-trip";
}

TEST(DBusAgentClient, PublicKeyCacheClearedOnCardRemove)
{
    // Hygiene: a card-remove (ObjectManager InterfacesRemoved) must clear the
    // pubKeyCache so a later fetch re-enumerates rather than serving the removed
    // card's stale public key. Observable: after the signal, the fake's swapped
    // modulus IS returned (a fresh round-trip happened).
    BusFixture bus;
    DBusAgentClient client;
    listSlots(client);
    auto r1 = client.publicKey(kReader0, kKey, LibreSCRS::Agent::KeyType::Rsa);
    ASSERT_TRUE(r1.has_value());
    EXPECT_EQ(rsaOf(r1).modulus, kCannedModulus);
    EXPECT_EQ(bus.fake->publicKeyCalls(), 1);

    // The card is pulled; the agent emits InterfacesRemoved.
    const std::vector<std::uint8_t> swapped = {0xDE, 0xAD, 0xBE, 0xEF};
    bus.fake->setModulus(swapped);
    bus.fake->emitInterfacesRemoved();
    // Let the client's async event loop dispatch the signal + clear the cache.
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    auto r2 = client.publicKey(kReader0, kKey, LibreSCRS::Agent::KeyType::Rsa);
    ASSERT_TRUE(r2.has_value());
    EXPECT_EQ(rsaOf(r2).modulus, swapped) << "card-remove must clear the pubKeyCache (stale key served otherwise)";
    EXPECT_EQ(bus.fake->publicKeyCalls(), 2) << "a fresh round-trip happened after the cache clear";
}

TEST(DBusAgentClient, PublicKeyKeyNotFoundMapped)
{
    BusFixture bus(true, "None", [](FakeAgent& f) { f.setPublicKeyError("org.librescrs.Agent.Error.KeyNotFound"); });
    DBusAgentClient client;
    listSlots(client);
    auto r = client.publicKey(kReader0, kKey, LibreSCRS::Agent::KeyType::Rsa);
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error(), Status::KeyNotFound);
}

TEST(DBusAgentClient, PublicKeyNotSupportedMapped)
{
    BusFixture bus(true, "None", [](FakeAgent& f) { f.setPublicKeyError("org.librescrs.Agent.Error.NotSupported"); });
    DBusAgentClient client;
    listSlots(client);
    auto r = client.publicKey(kReader0, kKey, LibreSCRS::Agent::KeyType::Rsa);
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error(), Status::NotSupported);
}

TEST(DBusAgentClient, NotLoggedInErrorMapped)
{
    BusFixture bus(true, "None", [](FakeAgent& f) { f.setSignError("org.librescrs.Agent.Error.UserNotLoggedIn"); });
    DBusAgentClient client;
    listSlots(client);
    const std::vector<std::uint8_t> input{0x01};
    auto r = client.signRaw(kReader0, kKey, LibreSCRS::Agent::Mechanism::RsaPkcs1Sign, input);
    EXPECT_EQ(r.status, Status::UserNotLoggedIn);
}

TEST(DBusAgentClient, NotSupportedErrorMapped)
{
    BusFixture bus(true, "None", [](FakeAgent& f) { f.setSignError("org.librescrs.Agent.Error.NotSupported"); });
    DBusAgentClient client;
    listSlots(client);
    const std::vector<std::uint8_t> input{0x01};
    auto r = client.signRaw(kReader0, kKey, LibreSCRS::Agent::Mechanism::RsaPkcs1Sign, input);
    EXPECT_EQ(r.status, Status::NotSupported);
}

TEST(DBusAgentClient, CancelErrorMapped)
{
    BusFixture bus(true, "None", [](FakeAgent& f) { f.setLoginError("org.librescrs.Agent.Error.Cancelled"); });
    DBusAgentClient client;
    auto r = client.login(kReader0);
    EXPECT_EQ(r.status, Status::Cancelled);
}

TEST(DBusAgentClient, SnapshotEnumeratesReaderCardAndCerts)
{
    BusFixture bus; // PreReadAuthMethod="None" -> sign/decrypt capable
    DBusAgentClient client;
    auto snap = client.snapshot();
    ASSERT_EQ(snap.readers.size(), 1u);
    EXPECT_EQ(snap.readers[0].readerPath, kReader0);
    EXPECT_TRUE(snap.readers[0].hasCard);
    ASSERT_EQ(snap.readers[0].certs.size(), 1u);
    const auto& c = snap.readers[0].certs[0];
    EXPECT_EQ(c.certId, "cert-abc");
    EXPECT_TRUE(c.signingCapable);
    EXPECT_TRUE(c.canSign);    // PreRead None + signingCapable
    EXPECT_TRUE(c.canDecrypt); // keyUsage has keyEnc|dataEnc
}

TEST(DBusAgentClient, SnapshotDemarshalsSubjectCnLabel)
{
    // The default Certificates1.Result carries empty fields, so the CN-label
    // demarshal (the a{sa{s(ssv)}} -> get<2>().get<std::string>() path) was only
    // tested empty. Populate fields["subject"]["cn"] in the agent's OWN marshal
    // shape and assert the snapshot label is the CN, not the certId fallback.
    BusFixture bus(true, "None", [](FakeAgent& f) { f.setSubjectCn("Pera Perić"); });
    DBusAgentClient client;
    auto snap = client.snapshot();
    ASSERT_EQ(snap.readers.size(), 1u);
    ASSERT_EQ(snap.readers[0].certs.size(), 1u);
    EXPECT_EQ(snap.readers[0].certs[0].label, "Pera Perić");
}

// What a key may do is its record's. A card that asks for its CAN offers the
// same key the same way: the CAN opens the channel and says nothing of the key.
TEST(DBusAgentClient, TheKeyRecordDecidesWhatAKeyDoesNotTheCardsReadingSecret)
{
    for (const std::string method : {"None", "Can"}) {
        SCOPED_TRACE(method);
        BusFixture bus(true, method);
        DBusAgentClient client;
        auto snap = client.snapshot();
        ASSERT_EQ(snap.readers.size(), 1u);
        ASSERT_EQ(snap.readers[0].certs.size(), 1u);
        EXPECT_TRUE(snap.readers[0].certs[0].canSign);
        EXPECT_TRUE(snap.readers[0].certs[0].canDecrypt);
    }
    BusFixture bus(true, "None", [](FakeAgent& f) { f.setKeyRecordEntry("can_decipher", sdbus::Variant{false}); });
    DBusAgentClient client;
    auto snap = client.snapshot();
    ASSERT_EQ(snap.readers.size(), 1u);
    ASSERT_EQ(snap.readers[0].certs.size(), 1u);
    EXPECT_TRUE(snap.readers[0].certs[0].canSign);
    EXPECT_FALSE(snap.readers[0].certs[0].canDecrypt) << "can_decipher is false";
}

TEST(DBusAgentClient, SnapshotNoCardNoCerts)
{
    BusFixture bus(false);
    DBusAgentClient client;
    auto snap = client.snapshot();
    ASSERT_EQ(snap.readers.size(), 1u);
    EXPECT_FALSE(snap.readers[0].hasCard);
    EXPECT_TRUE(snap.readers[0].certs.empty());
}

// The token is named after the holder the signing certificate names, through
// the same CN demarshal the certificate's own label uses, and the card path's
// tail tells it apart from any other.
TEST(DBusAgentClient, SnapshotNamesTheTokenAfterTheCertificateHolder)
{
    BusFixture bus(true, "None", [](FakeAgent& f) { f.setSubjectCn("Pera Perić"); });
    DBusAgentClient client;
    auto snap = client.snapshot();
    ASSERT_EQ(snap.readers.size(), 1u);
    EXPECT_EQ(snap.readers[0].tokenLabel, "Pera Perić");
    EXPECT_EQ(snap.readers[0].tokenSerial, "0"); // kCard0's tail
}

TEST(DBusAgentClient, SnapshotEmptyReaderNamesNoToken)
{
    BusFixture bus(false);
    DBusAgentClient client;
    auto snap = client.snapshot();
    ASSERT_EQ(snap.readers.size(), 1u);
    EXPECT_TRUE(snap.readers[0].tokenLabel.empty());
    EXPECT_TRUE(snap.readers[0].tokenSerial.empty());
    EXPECT_EQ(snap.readers[0].readerName, "FakeReader") << "an empty reader still describes its slot";
}

// A read the agent answers from its cache finishes before its reply leaves the
// agent: Result and Finished pass before this client has subscribed to the op.
// The client recovers the outcome from the op's terminal state and GetResult
// instead of waiting for signals that already went by.
TEST(DBusAgentClient, ACachedReadThatFinishedBeforeItsReplyStillYieldsTheCertificates)
{
    BusFixture bus(true, "None", [](FakeAgent& f) { f.emitBeforeReply(); });
    DBusAgentClient client;
    const auto started = std::chrono::steady_clock::now();
    auto snap = client.snapshot();
    const auto took = std::chrono::steady_clock::now() - started;
    ASSERT_EQ(snap.readers.size(), 1u);
    ASSERT_EQ(snap.readers[0].certs.size(), 1u) << "the certificates the agent already served";
    EXPECT_EQ(snap.readers[0].certs[0].certId, "cert-abc");
    EXPECT_LT(took, std::chrono::seconds(5)) << "no wait for signals that already passed";
    EXPECT_EQ(bus.fake->getResultCalls(), 1);
}

// A read that finishes after the client subscribed is collected once its
// Finished arrives.
TEST(DBusAgentClient, AReadThatFinishesLaterIsCollectedWhenItFinishes)
{
    BusFixture bus;
    DBusAgentClient client;
    auto snap = client.snapshot();
    ASSERT_EQ(snap.readers.size(), 1u);
    ASSERT_EQ(snap.readers[0].certs.size(), 1u);
    EXPECT_EQ(bus.fake->getResultCalls(), 1);
}

// The agent emits Result before it marks the read complete. A client that
// subscribes between the two misses Result, finds the read not complete yet
// and catches only Finished(Ok): the certificates must still come back, not
// an empty token that is then kept as complete.
TEST(DBusAgentClient, AReadWhoseResultPassedBeforeItsFinishedStillYieldsTheCertificates)
{
    BusFixture bus(true, "None", [](FakeAgent& f) { f.emitResultBeforeReplyFinishLater(); });
    DBusAgentClient client;
    auto snap = client.snapshot();
    ASSERT_EQ(snap.readers.size(), 1u);
    ASSERT_EQ(snap.readers[0].certs.size(), 1u) << "the certificates whose Result passed before the subscription";
    EXPECT_EQ(snap.readers[0].certs[0].certId, "cert-abc");
}

// A snapshot that failed somewhere is not the truth until a reader or card
// next changes: the next call asks the agent again.
TEST(DBusAgentClient, AFailedReadIsAskedForAgainNotCached)
{
    BusFixture bus(true, "None", [](FakeAgent& f) { f.refuseNextRead(); });
    DBusAgentClient client;
    auto first = client.snapshot();
    ASSERT_EQ(first.readers.size(), 1u);
    EXPECT_TRUE(first.readers[0].certs.empty()) << "the refused read yields no certificates";

    auto second = client.snapshot(); // no InterfacesAdded/Removed in between
    ASSERT_EQ(second.readers.size(), 1u);
    EXPECT_EQ(second.readers[0].certs.size(), 1u) << "the next snapshot reads the card again";
}

// A read the holder ended -- the CAN window closed with "Cancel" -- ends the
// same way when asked again, and asking again raises the window again. It
// stands until a reader or card changes; the next slot query does not read.
TEST(DBusAgentClient, AReadTheHolderCancelledIsNotAskedForAgain)
{
    BusFixture bus(true, "Can", [](FakeAgent& f) { f.finishReadsWith(OperationStatus::Cancelled); });
    DBusAgentClient client;
    auto first = client.snapshot();
    ASSERT_EQ(first.readers.size(), 1u);
    EXPECT_TRUE(first.readers[0].certs.empty());

    auto second = client.snapshot(); // no InterfacesAdded/Removed in between
    ASSERT_EQ(second.readers.size(), 1u);
    EXPECT_TRUE(second.readers[0].certs.empty());
    EXPECT_EQ(bus.fake->readCalls(), 1) << "a cancelled read must not raise the window again";
}

// The holder's entry time running out is the holder's answer too.
TEST(DBusAgentClient, AReadWhoseEntryWindowExpiredIsNotAskedForAgain)
{
    BusFixture bus(true, "Can",
                   [](FakeAgent& f) { f.finishReadsWith(OperationStatus::Error, ErrorCode::EntryExpired); });
    DBusAgentClient client;
    (void)client.snapshot();
    (void)client.snapshot();
    EXPECT_EQ(bus.fake->readCalls(), 1);
}

// A prompter the agent could not reach is a broken install, not a race: the
// next slot query would end the same way, so it does not ask again.
TEST(DBusAgentClient, AReadWhosePrompterCouldNotBeReachedIsNotAskedForAgain)
{
    BusFixture bus(true, "Can",
                   [](FakeAgent& f) { f.finishReadsWith(OperationStatus::Error, ErrorCode::PrompterError); });
    DBusAgentClient client;
    (void)client.snapshot();
    (void)client.snapshot();
    EXPECT_EQ(bus.fake->readCalls(), 1);
}

// A card without certificates the agent can read is refused at the method;
// that refusal does not change while the card stays seated.
TEST(DBusAgentClient, ACardTheAgentHasNoCertificatesForIsNotAskedForAgain)
{
    BusFixture bus(true, "None", [](FakeAgent& f) { f.refuseReadsWith(kErrUnsupportedOnThisCard); });
    DBusAgentClient client;
    auto first = client.snapshot();
    ASSERT_EQ(first.readers.size(), 1u);
    EXPECT_TRUE(first.readers[0].certs.empty());
    (void)client.snapshot();
    EXPECT_EQ(bus.fake->readCalls(), 1);
}

// A card the agent is still recognising is not read: its PreReadAuthMethod
// means nothing yet, so a key built from it could be offered, or withheld,
// wrongly. The slot shows no key and the next query asks again; once the
// card is resolved, its key is built from the card's own method.
TEST(DBusAgentClient, AResolvingCardIsAskedAgainAndPublishesNoKey)
{
    BusFixture bus(true, "Mrz", {}, std::string{"resolving"});
    DBusAgentClient client;
    auto first = client.snapshot();
    ASSERT_EQ(first.readers.size(), 1u);
    EXPECT_TRUE(first.readers[0].hasCard);
    EXPECT_TRUE(first.readers[0].certs.empty()) << "no key for a card that is still being resolved";
    EXPECT_EQ(bus.fake->readCalls(), 0) << "the agent is not asked to read a card it is still resolving";
    const int listingsAfterFirst = bus.fake->listings();

    // The agent finishes: a Can card. No InterfacesAdded/Removed in between.
    bus.fake->resolveAs("Can");
    auto second = client.snapshot();
    EXPECT_GT(bus.fake->listings(), listingsAfterFirst) << "a snapshot with a resolving card is not kept";
    ASSERT_EQ(second.readers.size(), 1u);
    ASSERT_EQ(second.readers[0].certs.size(), 1u);
    EXPECT_TRUE(second.readers[0].certs[0].canSign) << "the key follows the resolved Can, not the earlier Mrz";
    EXPECT_EQ(bus.fake->readCalls(), 1);
}

// The agent refuses every method while it resolves a card, with the same
// error a card without certificates gets. That refusal must not stand for
// the card: once it is resolved, the next query reads it.
TEST(DBusAgentClient, AResolvingCardIsNeverSettledByARefusal)
{
    BusFixture bus(
        true, "", [](FakeAgent& f) { f.refuseReadsWith(kErrUnsupportedOnThisCard); }, std::string{"resolving"});
    DBusAgentClient client;
    auto first = client.snapshot();
    ASSERT_EQ(first.readers.size(), 1u);
    EXPECT_TRUE(first.readers[0].certs.empty());

    bus.fake->refuseReadsWith({});
    bus.fake->resolveAs("None");
    auto second = client.snapshot(); // no InterfacesAdded/Removed in between
    ASSERT_EQ(second.readers.size(), 1u);
    EXPECT_EQ(second.readers[0].certs.size(), 1u) << "the resolved card is read";
}

// A read that failed on the way to the card says nothing about the card: the
// next slot query asks again.
TEST(DBusAgentClient, AReadThatFailedOnTheWayToTheCardIsAskedForAgain)
{
    BusFixture bus(true, "None",
                   [](FakeAgent& f) { f.finishReadsWith(OperationStatus::Error, ErrorCode::CommunicationError); });
    DBusAgentClient client;
    (void)client.snapshot();
    (void)client.snapshot();
    EXPECT_EQ(bus.fake->readCalls(), 2);
}

// A settled read stands only until a reader or card changes.
TEST(DBusAgentClient, ACancelledReadIsAskedForAgainOnceACardChanges)
{
    BusFixture bus(true, "Can", [](FakeAgent& f) { f.finishReadsWith(OperationStatus::Cancelled); });
    DBusAgentClient client;
    (void)client.snapshot();
    ASSERT_EQ(bus.fake->readCalls(), 1);

    bus.fake->emitInterfacesRemoved();
    std::this_thread::sleep_for(std::chrono::milliseconds(200)); // the client's loop dispatches it
    (void)client.snapshot();
    EXPECT_EQ(bus.fake->readCalls(), 2);
}

// Another card's read failing on the way is asked for again on the next slot
// query; that must not re-read a card whose read the holder already ended.
TEST(DBusAgentClient, ACancelledReadStaysSettledWhileAnotherCardIsAskedForAgain)
{
    BusFixture bus(true, "Can", [](FakeAgent& f) { f.finishReadsWith(OperationStatus::Cancelled); });
    bus.fake->seatABusySecondCard(*bus.serverConn);
    DBusAgentClient client;
    for (int i = 0; i < 3; ++i) {
        auto snap = client.snapshot();
        ASSERT_EQ(snap.readers.size(), 2u);
    }
    EXPECT_EQ(bus.fake->secondCardReadCalls(), 3) << "the busy card is asked for again on every query";
    EXPECT_EQ(bus.fake->readCalls(), 1) << "the cancelled card is not";
}

// A read that does not end within its budget is given up, and the agent is
// told so: a CAN window it raised must not stay open with nobody to answer to.
TEST(DBusAgentClient, AReadThatOutlastsItsBudgetIsCancelledAtTheAgent)
{
    BusFixture bus(true, "Can", [](FakeAgent& f) { f.neverFinishReads(); });
    auto conn = sdbus::createSessionBusConnection();
    conn->enterEventLoopAsync();
    const auto read = readCertificates(*conn, sdbus::ObjectPath{kCard0}, std::chrono::seconds(1));
    EXPECT_TRUE(read.timedOut);
    EXPECT_FALSE(read.settled()) << "a read nobody saw end is asked for again";
    for (int i = 0; i < 40 && bus.fake->cancelCalls() == 0; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    EXPECT_EQ(bus.fake->cancelCalls(), 1);
    conn->leaveEventLoop();
}

// --- the keys of a listing: what the key records say, read the socket's way ---

namespace {

// The one certificate of the one card in @p snap; nullptr when the snapshot
// does not hold exactly that.
const CertEntry* theOnlyCertificate(const AgentSnapshot& snap)
{
    if (snap.readers.size() != 1 || snap.readers[0].certs.size() != 1)
        return nullptr;
    return &snap.readers[0].certs[0];
}

} // namespace

// A raw signature names the key by its identity, as the bus spells it.
TEST(DBusAgentClient, SignRawSendsKeyIdentity)
{
    BusFixture bus;
    DBusAgentClient client;
    listSlots(client);
    const std::vector<std::uint8_t> input{0x01, 0x02};
    const auto r = client.signRaw(kReader0, kKey, LibreSCRS::Agent::Mechanism::RsaPkcs1Sign, input);
    ASSERT_EQ(r.status, Status::Ok);
    EXPECT_EQ(bus.fake->lastSignKey(), kKeyBytes);
}

// The public half is cached by the identity the call names: another key is
// another round trip, the same key is none.
TEST(DBusAgentClient, PublicKeyCacheIsKeyedByKeyIdentity)
{
    LibreSCRS::Agent::KeyIdentityBytes other = kKey;
    other.back() ^= 0x01;
    BusFixture bus(true, "None", [&other](FakeAgent& f) { f.serveASecondCertificate({other.begin(), other.end()}); });
    DBusAgentClient client;
    const auto snap = client.snapshot();
    ASSERT_EQ(snap.readers.size(), 1u);
    ASSERT_EQ(snap.readers[0].certs.size(), 2u);
    ASSERT_TRUE(client.publicKey(kReader0, kKey, LibreSCRS::Agent::KeyType::Rsa).has_value());
    ASSERT_TRUE(client.publicKey(kReader0, other, LibreSCRS::Agent::KeyType::Rsa).has_value());
    ASSERT_TRUE(client.publicKey(kReader0, kKey, LibreSCRS::Agent::KeyType::Rsa).has_value());
    ASSERT_TRUE(client.publicKey(kReader0, other, LibreSCRS::Agent::KeyType::Rsa).has_value());
    const std::vector<std::vector<std::uint8_t>> asked{kKeyBytes, {other.begin(), other.end()}};
    EXPECT_EQ(bus.fake->publicKeyArguments(), asked);
}

// The entry names the key its certificate offers.
TEST(DBusAgentClient, TheEntryCarriesTheOfferedKeysIdentity)
{
    BusFixture bus;
    DBusAgentClient client;
    const auto snap = client.snapshot();
    const auto* cert = theOnlyCertificate(snap);
    ASSERT_NE(cert, nullptr);
    EXPECT_EQ(cert->keyIdentity, kKey);
}

// RSA-PSS is what the key's record says, and nothing else.
TEST(DBusAgentClient, CanSignPssComesFromTheKeysArgument)
{
    for (const bool signsPss : {true, false}) {
        BusFixture bus(true, "None",
                       [signsPss](FakeAgent& f) { f.setKeyRecordEntry("can_sign_pss", sdbus::Variant{signsPss}); });
        DBusAgentClient client;
        const auto snap = client.snapshot();
        const auto* cert = theOnlyCertificate(snap);
        ASSERT_NE(cert, nullptr) << signsPss;
        EXPECT_EQ(cert->canSignPss, signsPss);
    }
}

// Whether the agent derives with a key, and the card's per-operation PIN rule,
// come from the key's record whatever the certificate's entry says; the key's
// family and size stay the certificate's.
TEST(DBusAgentClient, DeriveAndAlwaysAuthenticateComeFromTheKeyRecord)
{
    for (const bool record : {true, false}) {
        BusFixture bus(true, "None", [record](FakeAgent& f) {
            f.setCertKeyFacts("EC", 384, !record, !record);
            f.setKeyRecordEntry("key_type", sdbus::Variant{std::string{"RSA"}});
            f.setKeyRecordEntry("key_bits", sdbus::Variant{std::uint32_t{2048}});
            f.setKeyRecordEntry("can_derive", sdbus::Variant{record});
            f.setKeyRecordEntry("always_authenticate", sdbus::Variant{record});
        });
        DBusAgentClient client;
        const auto snap = client.snapshot();
        const auto* cert = theOnlyCertificate(snap);
        ASSERT_NE(cert, nullptr) << record;
        EXPECT_EQ(cert->keyType, LibreSCRS::Agent::KeyType::Ec) << record;
        EXPECT_EQ(cert->keyBits, 384u) << record;
        EXPECT_EQ(cert->canDerive, record) << "record=" << record;
        EXPECT_EQ(cert->alwaysAuthenticate, record) << "record=" << record;
    }
}

// A certificate the agent could not match to a key is listed without one,
// under its own CKA_ID and label; it makes no pair.
TEST(DBusAgentClient, AMismatchedCertificateIsListedWithoutAKey)
{
    BusFixture bus(true, "None", [](FakeAgent& f) {
        f.setSubjectCn("Fake Holder");
        f.nameTheKeyAs("keyMismatch", {});
    });
    DBusAgentClient client;
    const auto snap = client.snapshot();
    ASSERT_EQ(snap.readers.size(), 1u);
    EXPECT_TRUE(snap.readers[0].certs.empty());
    ASSERT_EQ(snap.readers[0].certsWithoutKey.size(), 1u);
    const CertObject& only = snap.readers[0].certsWithoutKey.front();
    EXPECT_EQ(only.certId, "cert-abc");
    EXPECT_EQ(only.ckaId, (std::vector<std::uint8_t>{0x01}));
    EXPECT_EQ(only.label, "Fake Holder");
}

// Two certificates of one key name that one key: both pairs carry its
// identity, and its public half is one read.
TEST(DBusAgentClient, TwoCertificatesOfOneKeyNameOneKey)
{
    BusFixture bus(true, "None", [](FakeAgent& f) { f.serveASecondCertificate(kKeyBytes); });
    DBusAgentClient client;
    const auto snap = client.snapshot();
    ASSERT_EQ(snap.readers.size(), 1u);
    ASSERT_EQ(snap.readers[0].certs.size(), 2u);
    EXPECT_TRUE(snap.readers[0].certsWithoutKey.empty());
    for (const CertEntry& e : snap.readers[0].certs) {
        EXPECT_EQ(e.keyIdentity, kKey) << e.certId;
        ASSERT_TRUE(client.publicKey(kReader0, e.keyIdentity, LibreSCRS::Agent::KeyType::Rsa).has_value());
    }
    EXPECT_EQ(bus.fake->publicKeyArguments(), std::vector<std::vector<std::uint8_t>>{kKeyBytes});
}

// Listing the slots asks Pkcs11_1 nothing: the key records carry every fact a
// slot needs, RSA-PSS included.
TEST(DBusAgentClient, ASnapshotMakesNoPkcs11Call)
{
    BusFixture bus(true, "None", [](FakeAgent& f) { f.setKeyRecordEntry("can_sign_pss", sdbus::Variant{true}); });
    DBusAgentClient client;
    const auto snap = client.snapshot();
    ASSERT_NE(theOnlyCertificate(snap), nullptr);
    EXPECT_EQ(bus.fake->readCalls(), 1);
    EXPECT_EQ(bus.fake->pkcs11Calls(), 0);
}

// A key the card reports as not yet usable signs only when the agent can
// activate it; one it cannot is refused before any PIN, by the rule the socket
// transport applies through the same certEntryFrom.
TEST(DBusAgentClient, InactiveKeyWithoutProvenActivationHasNoSign)
{
    struct Case
    {
        bool pending;
        bool activatable;
        bool signs;
    };
    for (const Case c : {Case{true, false, false}, Case{true, true, true}, Case{false, false, true}}) {
        BusFixture bus(true, "None", [c](FakeAgent& f) {
            f.setKeyRecordEntry("activation_pending", sdbus::Variant{c.pending});
            f.setKeyRecordEntry("activatable", sdbus::Variant{c.activatable});
        });
        DBusAgentClient client;
        const auto snap = client.snapshot();
        const auto* cert = theOnlyCertificate(snap);
        ASSERT_NE(cert, nullptr) << c.pending << c.activatable;
        EXPECT_EQ(cert->canSign, c.signs) << "pending=" << c.pending << " activatable=" << c.activatable;
    }
}

// Only a pairing that offers a key makes the certificate a pair; one the
// client does not know offers none, and the key it named is dropped.
TEST(DBusAgentClient, OnlyAnOfferingPairingMakesAPair)
{
    for (const char* pairing : {"proven", "cardDeclared"}) {
        BusFixture bus(true, "None", [pairing](FakeAgent& f) { f.nameTheKeyAs(pairing, kKeyBytes); });
        DBusAgentClient client;
        EXPECT_NE(theOnlyCertificate(client.snapshot()), nullptr) << pairing;
    }
    for (const char* pairing : {"noKey", "keyMismatch"}) {
        BusFixture bus(true, "None", [pairing](FakeAgent& f) { f.nameTheKeyAs(pairing, {}); });
        DBusAgentClient client;
        const auto snap = client.snapshot();
        ASSERT_EQ(snap.readers.size(), 1u) << pairing;
        EXPECT_TRUE(snap.readers[0].certs.empty()) << pairing;
    }
    BusFixture bus(true, "None", [](FakeAgent& f) { f.nameTheKeyAs("aNewerPairing", kKeyBytes); });
    DBusAgentClient client;
    const auto snap = client.snapshot();
    ASSERT_EQ(snap.readers.size(), 1u);
    EXPECT_TRUE(snap.readers[0].certs.empty()) << "a pairing this client does not know offers no key";
}

// A key the listing has no record of is not offered: the record is where
// what the key may do lives.
TEST(DBusAgentClient, AKeyWithoutARecordIsNotOffered)
{
    BusFixture bus(true, "None", [](FakeAgent& f) { f.serveNoKeyRecord(); });
    DBusAgentClient client;
    const auto snap = client.snapshot();
    ASSERT_EQ(snap.readers.size(), 1u);
    EXPECT_TRUE(snap.readers[0].certs.empty());
}

// A listing the socket transport refuses whole is refused whole here too: no
// certificate of it is served, and the next slot query asks again.
TEST(DBusAgentClient, AMalformedListingIsRefusedWholeAndAskedForAgain)
{
    struct Case
    {
        const char* what;
        std::function<void(FakeAgent&)> script;
    };
    const std::vector<std::uint8_t> shortKey(31, 0x4B);
    const std::vector<Case> cases{
        {"a certificate naming a key of 31 bytes", [&](FakeAgent& f) { f.nameTheKeyAs("proven", shortKey); }},
        {"a key named beside noKey", [](FakeAgent& f) { f.nameTheKeyAs("noKey", kKeyBytes); }},
        {"a key named beside keyMismatch", [](FakeAgent& f) { f.nameTheKeyAs("keyMismatch", kKeyBytes); }},
        {"a short key named beside an unknown pairing",
         [&](FakeAgent& f) { f.nameTheKeyAs("aNewerPairing", shortKey); }},
        {"a key record of 31 bytes",
         [&](FakeAgent& f) { f.setKeyRecordEntry("key_identity", sdbus::Variant{shortKey}); }},
        {"a key record without an identity", [](FakeAgent& f) { f.setKeyRecordEntry("key_identity", {}); }},
        {"a PIN-protected key naming no PIN", [](FakeAgent& f) { f.setKeyRecordEntry("pin_id", {}); }},
        {"an unprotected key naming a PIN",
         [](FakeAgent& f) { f.setKeyRecordEntry("protection", sdbus::Variant{std::string{"none"}}); }},
        {"a key of unknown protection naming a PIN",
         [](FakeAgent& f) { f.setKeyRecordEntry("protection", sdbus::Variant{std::string{"unknown"}}); }},
        {"a key identity that is a string (ay)",
         [](FakeAgent& f) { f.setKeyRecordEntry("key_identity", sdbus::Variant{std::string(32, 'K')}); }},
        {"a text entry that is a number (s)",
         [](FakeAgent& f) { f.setKeyRecordEntry("label", sdbus::Variant{std::uint32_t{7}}); }},
        {"key bits that are a numeric string (u)",
         [](FakeAgent& f) { f.setKeyRecordEntry("key_bits", sdbus::Variant{std::string{"2048"}}); }},
        {"a boolean entry that is a string (b)",
         [](FakeAgent& f) { f.setKeyRecordEntry("activatable", sdbus::Variant{std::string{"yes"}}); }},
    };
    for (const auto& c : cases) {
        BusFixture bus(true, "None", c.script);
        DBusAgentClient client;
        const auto snap = client.snapshot();
        ASSERT_EQ(snap.readers.size(), 1u) << c.what;
        EXPECT_TRUE(snap.readers[0].certs.empty()) << c.what;
        (void)client.snapshot();
        EXPECT_EQ(bus.fake->readCalls(), 2) << c.what << ": a refused listing is not kept";
    }
}

// Refused whole means every certificate of the listing: a well-formed second
// certificate, beside a well-formed record of its own key, is not served
// either when another entry or record of the listing is malformed.
TEST(DBusAgentClient, AMalformedListingDropsAWellFormedSecondCertificateToo)
{
    const std::vector<std::uint8_t> secondKey(32, 0x5C);
    {
        BusFixture bus(true, "None", [&](FakeAgent& f) { f.serveASecondCertificate(secondKey); });
        DBusAgentClient client;
        const auto snap = client.snapshot();
        ASSERT_EQ(snap.readers.size(), 1u);
        EXPECT_EQ(snap.readers[0].certs.size(), 2u) << "the control: both certificates are served";
    }
    struct Case
    {
        const char* what;
        std::function<void(FakeAgent&)> script;
    };
    const std::vector<std::uint8_t> shortKey(31, 0x4B);
    const std::vector<Case> cases{
        {"the other certificate naming a key of 31 bytes", [&](FakeAgent& f) { f.nameTheKeyAs("proven", shortKey); }},
        {"the other key's record with an entry of the wrong type",
         [](FakeAgent& f) { f.setKeyRecordEntry("key_bits", sdbus::Variant{std::string{"2048"}}); }},
        {"the other key's record naming no PIN", [](FakeAgent& f) { f.setKeyRecordEntry("pin_id", {}); }},
    };
    for (const auto& c : cases) {
        BusFixture bus(true, "None", [&](FakeAgent& f) {
            f.serveASecondCertificate(secondKey);
            c.script(f);
        });
        DBusAgentClient client;
        const auto snap = client.snapshot();
        ASSERT_EQ(snap.readers.size(), 1u) << c.what;
        EXPECT_TRUE(snap.readers[0].certs.empty()) << c.what;
    }
}

// A key no certificate of the last listing offers is answered KeyNotFound by
// the client itself, by every key call, without asking the agent, as the
// socket client answers it. Every listing rebuilds what is offered.
TEST(DBusAgentClient, AKeyTheLastListingDoesNotOfferIsRefusedWithoutAskingTheAgent)
{
    BusFixture bus;
    DBusAgentClient client;
    ASSERT_TRUE(client.connected());
    LibreSCRS::Agent::KeyIdentityBytes other = kKey;
    other.back() ^= 0x01;
    const std::vector<std::uint8_t> input{0x01, 0x02};
    const auto everyKeyCall = [&](const LibreSCRS::Agent::KeyIdentityBytes& key) {
        std::vector<Status> out;
        out.push_back(client.signRaw(kReader0, key, LibreSCRS::Agent::Mechanism::RsaPkcs1Sign, input).status);
        out.push_back(client.decrypt(kReader0, key, input).status);
        out.push_back(client.derive(kReader0, key, input).status);
        const auto pub = client.publicKey(kReader0, key, LibreSCRS::Agent::KeyType::Rsa);
        out.push_back(pub ? Status::Ok : pub.error());
        return out;
    };
    const std::vector<Status> refused(4, Status::KeyNotFound);
    const std::vector<Status> served(4, Status::Ok);

    EXPECT_EQ(everyKeyCall(kKey), refused) << "before a listing, no key is offered";
    listSlots(client);
    EXPECT_EQ(everyKeyCall(other), refused) << "a key no certificate of the listing offers";
    EXPECT_EQ(bus.fake->pkcs11Calls(), 0) << "refused without asking the agent";
    EXPECT_EQ(everyKeyCall(kKey), served);
    EXPECT_EQ(bus.fake->pkcs11Calls(), 4);

    // The next listing offers the key no more.
    bus.fake->nameTheKeyAs("noKey", {});
    forgetTheListing(bus);
    const auto snap = client.snapshot();
    ASSERT_EQ(snap.readers.size(), 1u);
    EXPECT_TRUE(snap.readers[0].certs.empty());
    EXPECT_EQ(everyKeyCall(kKey), refused) << "what is offered is rebuilt by every listing";
    EXPECT_EQ(bus.fake->pkcs11Calls(), 4);
}

// Two listings can overlap: a slot query asks again while an older listing
// still waits on a card. The older one ending last keeps neither its slots nor
// the keys it offers over what the newer one found.
TEST(DBusAgentClient, AnOlderListingThatEndsLastDoesNotOverwriteANewerOne)
{
    BusFixture bus;
    bus.fake->holdTheNextRead(*bus.serverConn);
    DBusAgentClient client;
    ASSERT_TRUE(client.connected());
    const auto certCount = [](const AgentSnapshot& snap) {
        return snap.readers.size() == 1 ? static_cast<int>(snap.readers[0].certs.size()) : -1;
    };

    AgentSnapshot older;
    std::thread first([&] { older = client.snapshot(); });
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!bus.fake->aReadIsHeld() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    EXPECT_TRUE(bus.fake->aReadIsHeld()) << "the older listing waits on the card";

    // The newer listing finds a second certificate and its key.
    std::vector<std::uint8_t> otherBytes = kKeyBytes;
    otherBytes.back() ^= 0x01;
    const auto other = LibreSCRS::Agent::keyIdentityFrom(otherBytes).value();
    bus.fake->serveASecondCertificate(otherBytes);
    forgetTheListing(bus);
    const auto newer = client.snapshot();
    EXPECT_EQ(bus.fake->listings(), 2) << "the newer listing asked the agent";
    EXPECT_EQ(certCount(newer), 2);

    bus.fake->releaseTheHeldRead();
    first.join();
    EXPECT_EQ(certCount(older), 2) << "the older listing answers what the newer one found";

    const auto kept = client.snapshot();
    EXPECT_EQ(bus.fake->listings(), 2) << "served from what was kept";
    EXPECT_EQ(certCount(kept), 2) << "the older listing did not overwrite the newer one";
    const std::vector<std::uint8_t> input{0x01, 0x02};
    EXPECT_EQ(client.signRaw(kReader0, other, LibreSCRS::Agent::Mechanism::RsaPkcs1Sign, input).status, Status::Ok)
        << "the newer listing's keys stay offered";
}

// A protection token this client does not know reads as unknown, and the PIN
// it names is dropped: the listing is not malformed for it.
TEST(DBusAgentClient, AnUnknownProtectionIsNotMalformed)
{
    BusFixture bus(true, "None", [](FakeAgent& f) {
        f.setKeyRecordEntry("protection", sdbus::Variant{std::string{"aNewerProtection"}});
    });
    DBusAgentClient client;
    EXPECT_NE(theOnlyCertificate(client.snapshot()), nullptr);
}

// A call that waits on a human (PIN prompt) must not hold the module's bus
// connection: another thread of the same application asking for the slots
// meanwhile is answered at once, not when the human is done.
namespace {

constexpr int kHumanDelayMs = 3000;
constexpr std::chrono::milliseconds kPromptSlotQuery{1000};

// The slot query must ask the agent: one served from the cache would answer
// at once whatever the waiting call holds.
template <typename Call>
std::chrono::milliseconds snapshotWhile(BusFixture& bus, DBusAgentClient& client, Call call)
{
    std::thread waiting(call);
    std::this_thread::sleep_for(std::chrono::milliseconds(300)); // the call is on the wire
    const int listingsBefore = bus.fake->listings();
    const auto t0 = std::chrono::steady_clock::now();
    const auto snap = client.snapshot();
    const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0);
    EXPECT_EQ(bus.fake->listings(), listingsBefore + 1) << "the slot query asked the agent";
    waiting.join();
    EXPECT_EQ(snap.readers.size(), 1u);
    return took;
}

void slowAgent(FakeAgent& f)
{
    f.setInteractiveDelayMs(kHumanDelayMs);
}

} // namespace

TEST(DBusAgentClient, ASlotQueryIsNotHeldBehindASignatureWaitingOnThePin)
{
    BusFixture bus(true, "None", slowAgent);
    DBusAgentClient client;
    ASSERT_TRUE(client.connected());
    listSlots(client);
    forgetTheListing(bus); // the slot query below asks the agent, not the cache
    const auto took = snapshotWhile(bus, client, [&] {
        const std::vector<std::uint8_t> input{0x01, 0x02};
        const auto r = client.signRaw(kReader0, kKey, LibreSCRS::Agent::Mechanism::RsaPkcs1Sign, input);
        EXPECT_EQ(r.status, Status::Ok);
        EXPECT_EQ(r.bytes, kCannedSig);
    });
    EXPECT_LT(took, kPromptSlotQuery);
}

TEST(DBusAgentClient, ASlotQueryIsNotHeldBehindADecryptionWaitingOnThePin)
{
    BusFixture bus(true, "None", slowAgent);
    DBusAgentClient client;
    ASSERT_TRUE(client.connected());
    listSlots(client);
    forgetTheListing(bus); // the slot query below asks the agent, not the cache
    const auto took = snapshotWhile(bus, client, [&] {
        const std::vector<std::uint8_t> ciphertext{0x05, 0x06};
        const auto r = client.decrypt(kReader0, kKey, ciphertext);
        EXPECT_EQ(r.status, Status::Ok);
        EXPECT_EQ(r.bytes, kCannedPlain);
    });
    EXPECT_LT(took, kPromptSlotQuery);
}

TEST(DBusAgentClient, ASlotQueryIsNotHeldBehindAKeyAgreementWaitingOnThePin)
{
    BusFixture bus(true, "None", slowAgent);
    DBusAgentClient client;
    ASSERT_TRUE(client.connected());
    listSlots(client);
    forgetTheListing(bus); // the slot query below asks the agent, not the cache
    const auto took = snapshotWhile(bus, client, [&] {
        const std::vector<std::uint8_t> peerPoint(97, 0x04);
        const auto r = client.derive(kReader0, kKey, peerPoint);
        EXPECT_EQ(r.status, Status::Ok);
        EXPECT_EQ(r.bytes, kCannedZ);
    });
    EXPECT_LT(took, kPromptSlotQuery);
}

TEST(DBusAgentClient, ASlotQueryIsNotHeldBehindALoginWaitingOnThePin)
{
    BusFixture bus(true, "None", slowAgent);
    DBusAgentClient client;
    ASSERT_TRUE(client.connected());
    const auto took = snapshotWhile(bus, client, [&] {
        const auto r = client.login(kReader0);
        EXPECT_EQ(r.status, Status::Ok);
        EXPECT_EQ(r.idleTimeoutSecs, 600u);
    });
    EXPECT_LT(took, kPromptSlotQuery);
}

// callInteractive measures its own deadline: an answer that does not come in
// time fails with the error a synchronous call gave, never with the NoReply an
// asynchronous sd-bus timeout would report (which reads as "agent gone").
namespace {

struct InteractiveProxy
{
    std::unique_ptr<sdbus::IConnection> conn = sdbus::createSessionBusConnection();
    std::unique_ptr<sdbus::IProxy> proxy =
        sdbus::createProxy(*conn, sdbus::ServiceName{kServiceName}, sdbus::ObjectPath{kRootPath});
    InteractiveProxy()
    {
        conn->enterEventLoopAsync();
    }
    ~InteractiveProxy()
    {
        proxy.reset();
        conn->leaveEventLoop();
    }
    std::vector<std::uint8_t> sign(std::chrono::milliseconds deadline)
    {
        return callInteractive<std::vector<std::uint8_t>>(*proxy, sdbus::InterfaceName{kPkcs11Iface}, "SignRaw",
                                                          deadline, sdbus::ObjectPath{kReader0}, kKeyBytes,
                                                          std::string{"rsa-pkcs"}, std::vector<std::uint8_t>{0x01});
    }
};

std::string errorNameOf(const std::function<void()>& call)
{
    try {
        call();
    } catch (const sdbus::Error& e) {
        return e.getName();
    }
    return {};
}

} // namespace

TEST(InteractiveCall, AnAnswerInTimeIsReturned)
{
    BusFixture bus;
    InteractiveProxy p;
    EXPECT_EQ(p.sign(std::chrono::seconds(5)), kCannedSig);
}

TEST(InteractiveCall, AnAgentErrorPassesThroughUnchanged)
{
    BusFixture bus(true, "None", [](FakeAgent& f) { f.setSignError("org.librescrs.Agent.Error.Cancelled"); });
    InteractiveProxy p;
    EXPECT_EQ(errorNameOf([&] { (void)p.sign(std::chrono::seconds(5)); }), "org.librescrs.Agent.Error.Cancelled");
}

TEST(InteractiveCall, ADeadlineEndsTheWaitWithTheErrorASynchronousCallGave)
{
    BusFixture bus(true, "None", slowAgent);
    InteractiveProxy p;
    const auto synchronous = errorNameOf([&] {
        std::vector<std::uint8_t> sig;
        p.proxy->callMethod("SignRaw")
            .onInterface(sdbus::InterfaceName{kPkcs11Iface})
            .withTimeout(std::chrono::seconds(1))
            .withArguments(sdbus::ObjectPath{kReader0}, kKeyBytes, std::string{"rsa-pkcs"},
                           std::vector<std::uint8_t>{0x01})
            .storeResultsTo(sig);
    });
    ASSERT_FALSE(synchronous.empty()) << "the slow fake must outlast a 1 s synchronous call";

    const auto t0 = std::chrono::steady_clock::now();
    const auto interactive = errorNameOf([&] { (void)p.sign(std::chrono::seconds(1)); });
    const auto took = std::chrono::steady_clock::now() - t0;

    EXPECT_EQ(interactive, synchronous);
    EXPECT_GE(took, std::chrono::milliseconds(900));
    EXPECT_LT(took, std::chrono::milliseconds(kHumanDelayMs)) << "the deadline, not the agent's answer, ended the wait";
}

// --- closeInheritedTransport: what a forked child does with the bus socket ---

namespace {

std::set<int> openSockets()
{
    std::set<int> sockets;
    for (const auto& entry : std::filesystem::directory_iterator("/proc/self/fd")) {
        const int fd = std::stoi(entry.path().filename().string());
        struct stat st{};
        if (::fstat(fd, &st) == 0 && S_ISSOCK(st.st_mode))
            sockets.insert(fd);
    }
    return sockets;
}

// A client and the one socket that constructing it opened: its connection.
struct ClientAndItsSocket
{
    std::unique_ptr<DBusAgentClient> client;
    int socket = -1;

    ClientAndItsSocket()
    {
        const std::set<int> before = openSockets();
        client = std::make_unique<DBusAgentClient>();
        for (const int fd : openSockets()) {
            if (before.contains(fd))
                continue;
            EXPECT_EQ(socket, -1) << "the client opened more than one socket";
            socket = fd;
        }
    }
};

// The exit status of a forked child that runs @p body, which may use only what
// is safe after fork in a process with threads; -1 if it did not exit.
template <typename Body>
int exitStatusOfForkedChild(Body body)
{
    const pid_t pid = ::fork();
    if (pid == 0)
        ::_exit(body());
    int status = 0;
    if (pid < 0 || ::waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
        return -1;
    return WEXITSTATUS(status);
}

} // namespace

TEST(DBusAgentClient, AForkedChildClosesItsCopyOfTheBusSocketAndTheParentKeepsIts)
{
    BusFixture bus;
    ClientAndItsSocket c;
    ASSERT_TRUE(c.client->connected());
    ASSERT_GE(c.socket, 0);

    EXPECT_EQ(exitStatusOfForkedChild([&] {
                  c.client->closeInheritedTransport();
                  return ::fcntl(c.socket, F_GETFD) == -1 && errno == EBADF ? 0 : 1;
              }),
              0)
        << "the child still holds the connection's descriptor";

    EXPECT_NE(::fcntl(c.socket, F_GETFD), -1);
    EXPECT_TRUE(c.client->connected());
    EXPECT_EQ(c.client->snapshot().readers.size(), 1u) << "the parent's connection no longer answers";
}

// The bus library closes the socket itself when the bus goes away, and the
// number may be the application's by the time a child is forked.
TEST(DBusAgentClient, ADescriptorThatNowNamesAnotherFileIsNotClosedInTheChild)
{
    BusFixture bus;
    ClientAndItsSocket c;
    ASSERT_GE(c.socket, 0);

    EXPECT_EQ(exitStatusOfForkedChild([&] {
                  const int other = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
                  if (other < 0 || ::dup2(other, c.socket) != c.socket)
                      return 2;
                  c.client->closeInheritedTransport();
                  return ::fcntl(c.socket, F_GETFD) != -1 ? 0 : 1;
              }),
              0)
        << "the child closed a descriptor that was no longer the connection";
}
