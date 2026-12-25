// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// A card for the bus tests that need the agent to resolve a key: one plugin
// that describes one certificate, the key it is proven with, and the PIN that
// guards the key. It answers from memory -- the session it is handed is a
// detached one -- and counts every step it is asked to take on the PIN or the
// key, so a test can say that nothing was changed.
#pragma once

#include <LibreSCRS/Agent/backend/Authorizer.h>
#include <LibreSCRS/Agent/backend/PrompterClientBase.h>
#include <LibreSCRS/Agent/backend/PrompterWire.h>
#include <LibreSCRS/Agent/presence/CapabilityResolver.h>
#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Auth/ErrorKeys.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Plugin/ReadResult.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>

#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace LibreSCRS::Agent::Testing {

// A self-signed certificate over a fresh RSA-2048 key, for signing; empty on
// failure.
[[nodiscard]] inline std::vector<std::uint8_t> mintRsaCertificate(const char* commonName = "Key Card")
{
    std::vector<std::uint8_t> der;
    EVP_PKEY* key = EVP_RSA_gen(2048);
    X509* cert = X509_new();
    X509_NAME* name = X509_NAME_new();
    if (key != nullptr && cert != nullptr && name != nullptr) {
        X509_set_version(cert, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
        X509_gmtime_adj(X509_getm_notBefore(cert), -60L * 60);
        X509_gmtime_adj(X509_getm_notAfter(cert), 60L * 60 * 24);
        X509_set_pubkey(cert, key);
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(commonName), -1, -1,
                                   0);
        X509_set_issuer_name(cert, name);
        X509_set_subject_name(cert, name);
        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, cert, cert, nullptr, nullptr, 0);
        X509_EXTENSION* usage =
            X509V3_EXT_conf_nid(nullptr, &ctx, NID_key_usage, "critical,digitalSignature,nonRepudiation");
        const bool extended = usage != nullptr && X509_add_ext(cert, usage, -1) == 1;
        X509_EXTENSION_free(usage);
        if (extended && X509_sign(cert, key, EVP_sha256()) > 0) {
            unsigned char* encoded = nullptr;
            const int length = i2d_X509(cert, &encoded);
            if (length > 0) {
                der.assign(encoded, encoded + length);
            }
            OPENSSL_free(encoded);
        }
    }
    X509_NAME_free(name);
    X509_free(cert);
    EVP_PKEY_free(key);
    return der;
}

// The agent's certId for @p der: lowercase-hex SHA-256 of the encoding.
[[nodiscard]] inline std::string certIdOf(const std::vector<std::uint8_t>& der)
{
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    if (EVP_Digest(der.data(), der.size(), digest, &length, EVP_sha256(), nullptr) != 1) {
        return {};
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string hex;
    for (unsigned int i = 0; i < length; ++i) {
        hex.push_back(kHex[digest[i] >> 4]);
        hex.push_back(kHex[digest[i] & 0x0F]);
    }
    return hex;
}

class KeyCardPlugin final : public LibreSCRS::Plugin::CardPlugin
{
public:
    // What the card says about its key and the key's PIN. Set before the card
    // is read; the plugin reads it on every call.
    struct State
    {
        LibreSCRS::Plugin::PinState pinState = LibreSCRS::Plugin::PinState::Operational;
        bool pinCanChange = true;
        bool pinActivatable = false;
        bool keyActivationPending = false;
        bool keyActivatable = false;
        bool canSignPss = true;
        // The card also lists the code that unblocks the PIN.
        bool withUnblockingCode = false;
    };

    // The PIN that guards the key, and the code that unblocks it.
    static constexpr std::uint8_t kPinReference = 0x81;
    static constexpr std::uint8_t kUnblockingReference = 0x82;

    explicit KeyCardPlugin(std::vector<std::uint8_t> der) : KeyCardPlugin(std::move(der), State{}) {}
    KeyCardPlugin(std::vector<std::uint8_t> der, State state) : m_der(std::move(der)), m_state(state)
    {
        setIdentity("key-card-stub", 100);
        const auto canonical = LibreSCRS::Plugin::CanonicalPublicKey::fromCertificate(m_der);
        if (!canonical) {
            throw std::runtime_error{"key card: the certificate has no canonical public key"};
        }
        m_keyId = canonical->id;
        m_spki = canonical->spki;
        m_keyInfo = canonical->info;
    }

    [[nodiscard]] const LibreSCRS::Plugin::KeyId& keyId() const noexcept
    {
        return m_keyId;
    }
    [[nodiscard]] std::vector<std::uint8_t> keyIdentityBytes() const
    {
        return {m_keyId.bytes.begin(), m_keyId.bytes.end()};
    }
    [[nodiscard]] static LibreSCRS::Plugin::PinId pinId()
    {
        return LibreSCRS::Plugin::PinId{.reference = kPinReference};
    }
    [[nodiscard]] static LibreSCRS::Plugin::PinId unblockingCodeId()
    {
        return LibreSCRS::Plugin::PinId{.reference = kUnblockingReference};
    }
    // Every step the card was asked to take on the PIN or the key.
    [[nodiscard]] int mutations() const noexcept
    {
        return m_mutations.load();
    }

    LibreSCRS::Plugin::CardCapabilities capabilities() const override
    {
        return LibreSCRS::Plugin::CardCapabilities::PKI | LibreSCRS::Plugin::CardCapabilities::PinManagement;
    }
    std::span<const LibreSCRS::Plugin::Atr> supportedAtrs() const noexcept override
    {
        return {};
    }
    LibreSCRS::Auth::PreReadAuthMethod preReadAuth(LibreSCRS::SmartCard::CardSession&) const override
    {
        return LibreSCRS::Auth::PreReadAuthMethod::None;
    }

protected:
    LibreSCRS::Plugin::ReadResult doReadCard(LibreSCRS::SmartCard::CardSession&, GroupCallback) const override
    {
        return LibreSCRS::Plugin::ReadResult::communicationError(LibreSCRS::Auth::ErrorKeys::genericComm());
    }
    std::vector<LibreSCRS::Plugin::CertificateData>
    doReadCertificates(LibreSCRS::SmartCard::CardSession&) const override
    {
        LibreSCRS::Plugin::CertificateData cert;
        cert.label = "Signing certificate";
        cert.derBytes = m_der;
        cert.pairing = LibreSCRS::Plugin::Pairing::Proven;
        cert.key = m_keyId;
        return {cert};
    }
    std::vector<LibreSCRS::Plugin::KeyData> doReadKeys(LibreSCRS::SmartCard::CardSession&) const override
    {
        LibreSCRS::Plugin::KeyData key;
        key.id = m_keyId;
        key.publicKey = m_spki;
        key.keyInfo = m_keyInfo;
        key.label = "Signing key";
        key.cardId = {0x01};
        key.protection = LibreSCRS::Plugin::KeyProtection::Pin;
        key.pin = pinId();
        key.canSign = true;
        const State state = current();
        key.canSignPss = state.canSignPss;
        key.activationPending = state.keyActivationPending;
        key.activatable = state.keyActivatable;
        return {key};
    }
    std::vector<LibreSCRS::Plugin::PinStatusEntry> doGetPINList(LibreSCRS::SmartCard::CardSession&) const override
    {
        const State state = current();
        LibreSCRS::Plugin::PinStatusEntry pin;
        pin.id = pinId();
        pin.protects = {m_keyId};
        pin.label = "Signing PIN";
        pin.kind = LibreSCRS::Plugin::PinKind::SignPin;
        pin.state = state.pinState;
        pin.canChange = state.pinCanChange;
        pin.activatable = state.pinActivatable;
        pin.retriesLeft = state.pinState == LibreSCRS::Plugin::PinState::Blocked ? 0 : 3;
        pin.retriesMax = 3;
        pin.minLength = 4;
        pin.maxLength = 8;
        if (!state.withUnblockingCode) {
            return {pin};
        }
        pin.unblockedBy = unblockingCodeId();
        pin.unblockable = true;
        pin.unblockStyle = LibreSCRS::Plugin::UnblockStyle::SetsNewPin;
        pin.recovery = LibreSCRS::Plugin::PinRecovery::HolderViaPuk;
        LibreSCRS::Plugin::PinStatusEntry code;
        code.id = unblockingCodeId();
        code.label = "Unblocking code";
        code.kind = LibreSCRS::Plugin::PinKind::Puk;
        code.state = LibreSCRS::Plugin::PinState::Operational;
        code.retriesLeft = 5;
        code.retriesMax = 5;
        code.minLength = 8;
        code.maxLength = 8;
        return {pin, code};
    }
    LibreSCRS::Plugin::PINResult doChangePIN(LibreSCRS::SmartCard::CardSession&, const LibreSCRS::Plugin::PinId&,
                                             const LibreSCRS::Secure::String&,
                                             const LibreSCRS::Secure::String&) const override
    {
        // The card takes the new PIN: one it wanted changed is in use now.
        {
            const std::lock_guard lock{m_stateMutex};
            m_state.pinState = LibreSCRS::Plugin::PinState::Operational;
        }
        return mutate();
    }
    LibreSCRS::Plugin::PINResult doActivateTransportPin(LibreSCRS::SmartCard::CardSession&,
                                                        const LibreSCRS::Plugin::PinId&,
                                                        const LibreSCRS::Secure::String&,
                                                        const LibreSCRS::Secure::String&) const override
    {
        return mutate();
    }
    LibreSCRS::Plugin::PINResult doActivateSigningKey(LibreSCRS::SmartCard::CardSession&,
                                                      const LibreSCRS::Plugin::KeyId&,
                                                      const LibreSCRS::Secure::String&) const override
    {
        return mutate();
    }
    LibreSCRS::Plugin::PINResult doUnblockPIN(LibreSCRS::SmartCard::CardSession&, const LibreSCRS::Plugin::PinId&,
                                              const LibreSCRS::Plugin::PinId&, const LibreSCRS::Secure::String&,
                                              const LibreSCRS::Secure::String&) const override
    {
        return mutate();
    }

private:
    [[nodiscard]] State current() const
    {
        const std::lock_guard lock{m_stateMutex};
        return m_state;
    }
    LibreSCRS::Plugin::PINResult mutate() const
    {
        ++m_mutations;
        LibreSCRS::Plugin::PINResult r;
        r.outcome = LibreSCRS::Plugin::PINResultOutcome::Ok;
        return r;
    }

    std::vector<std::uint8_t> m_der;
    mutable std::mutex m_stateMutex;
    mutable State m_state;
    LibreSCRS::Plugin::KeyId m_keyId;
    std::vector<std::uint8_t> m_spki;
    LibreSCRS::Certificate::PublicKeyInfo m_keyInfo;
    mutable std::atomic<int> m_mutations{0};
};

// Resolves the one plugin for every card.
class OnePluginResolver final : public CapabilityResolver
{
public:
    explicit OnePluginResolver(std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> plugin)
        : m_plugin(std::move(plugin))
    {}
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>
    resolvePlugin(std::span<const std::uint8_t>) const noexcept override
    {
        return m_plugin;
    }
    std::vector<std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>>
    resolveCandidates(std::span<const std::uint8_t>, LibreSCRS::SmartCard::CardSession&) override
    {
        return {m_plugin};
    }

private:
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> m_plugin;
};

// Grants everything but a step on the PIN.
class DenyManageAuthorizer final : public Authorizer
{
public:
    AuthorizationOutcome authorize(std::string_view actionId, const CallerToken&) override
    {
        return actionId == kActionCredentialsManage ? AuthorizationOutcome::Denied : AuthorizationOutcome::Granted;
    }
};

// Counts every dialog that would take a secret, and keeps every notice.
class CountingPrompter final : public Operations::PrompterClientBase
{
public:
    PromptResult requestPin(const PromptOptions&) override
    {
        ++m_secretDialogs;
        return {};
    }
    PromptResult requestCan(const PromptOptions&) override
    {
        ++m_secretDialogs;
        return {};
    }
    PromptResult requestMrz(const PromptOptions&) override
    {
        ++m_secretDialogs;
        return {};
    }
    PinChangePromptResult requestPinChange(const PromptOptions&) override
    {
        ++m_secretDialogs;
        return {};
    }
    PromptStatus showNotice(LibreSCRS::PrompterWire::NoticeKind kind, const PromptOptions&) override
    {
        const std::lock_guard lock{m_mutex};
        m_notices.push_back(kind);
        return PromptStatus::Ok;
    }
    [[nodiscard]] int secretDialogs() const noexcept
    {
        return m_secretDialogs.load();
    }
    [[nodiscard]] std::vector<LibreSCRS::PrompterWire::NoticeKind> notices()
    {
        const std::lock_guard lock{m_mutex};
        return m_notices;
    }

private:
    std::atomic<int> m_secretDialogs{0};
    std::mutex m_mutex;
    std::vector<LibreSCRS::PrompterWire::NoticeKind> m_notices;
};

} // namespace LibreSCRS::Agent::Testing
