// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "DBusAgentClient.h"
#include "InteractiveCall.h"

#include "AgentInterfaceNames.h" // shared service/path/interface names
#include "CertResultWire.h"
#include "CertificateRead.h" // the one way a certificate read is collected

#include "AgentErrorNames.h" // shared wire error-name table (LibreLinux::AgentWire)

#include <sdbus-c++/sdbus-c++.h>

#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace LibreSCRS::Pkcs11Agent {

namespace {

// Service / path / interface names live in common/AgentInterfaceNames.h (shared
// with the agent producer and the test fake so none can drift).
using LibreLinux::AgentWire::kCardIface;
using LibreLinux::AgentWire::kObjectManagerIface;
using LibreLinux::AgentWire::kPkcs11Iface;
using LibreLinux::AgentWire::kReaderIface;
using LibreLinux::AgentWire::kRootPath;
using LibreLinux::AgentWire::kServiceName;

// sd-bus's default method-call timeout is ~25s, which a human-paced PIN prompt
// routinely exceeds; a timeout would surface as NoReply -> CKR_DEVICE_REMOVED
// while the agent is still prompting. The budgets are the module's, the same
// on every transport (pkcs11/AgentClient.h).
constexpr std::chrono::seconds kInteractiveTimeout{kInteractiveTimeoutSecs};
constexpr std::chrono::seconds kPublicDataTimeout{kPublicDataTimeoutSecs};
constexpr std::chrono::seconds kLoginStateTimeout{kLoginStateTimeoutSecs};

// Card1.PreReadAuthMethod as the agent spells it. A method this module does
// not know asks for a secret before reading, like an MRZ: no key on such a card
// signs or decrypts through this module (certEntryFrom decides what does).
LibreSCRS::Agent::Wire::PreReadAuth preReadAuthFromToken(const std::string& token) noexcept
{
    using LibreSCRS::Agent::Wire::PreReadAuth;
    if (token == "None")
        return PreReadAuth::None;
    if (token == "Can")
        return PreReadAuth::Can;
    return PreReadAuth::Mrz;
}

// The ObjectManager GetManagedObjects return type.
using ManagedObjects = std::map<sdbus::ObjectPath, std::map<std::string, std::map<std::string, sdbus::Variant>>>;

// CertFieldGroups + CertResultEntry (the Certificates1.Result tuple) live in
// CertResultWire.h — one definition shared with the test fake.

// What the module takes from one key record.
struct KeyRecordFacts
{
    LibreSCRS::Agent::KeyIdentityBytes identity{};
    bool activationPending = false;
    bool activatable = false;
    bool canDecipher = false;
    bool canSignPss = false;
    bool canDerive = false;
    bool alwaysAuthenticate = false;
};

// The D-Bus type of every entry a key record may carry. An entry of another
// type makes the record malformed, as a field of the wrong type makes the
// socket codec refuse its frame; an entry this module does not know is a newer
// agent's addition and is not read.
constexpr std::pair<std::string_view, std::string_view> kKeyRecordTypes[] = {
    {"key_identity", "ay"},
    {"label", "s"},
    {"key_type", "s"},
    {"key_bits", "u"},
    {"can_sign", "b"},
    {"can_decipher", "b"},
    {"can_derive", "b"},
    {"can_sign_pss", "b"},
    {"always_authenticate", "b"},
    {"protection", "s"},
    {"pin_id", "s"},
    {"activation_pending", "b"},
    {"activatable", "b"},
    {"activation_guidance_key", "s"},
    {"activation_guidance_fallback", "s"},
    {"card_id", "ay"},
};

template <typename T>
T recordEntry(const KeyRecordWire& record, const char* key, T absent = {})
{
    const auto it = record.find(key);
    return it == record.end() ? absent : it->second.get<T>();
}

// One key record, by the rules the socket codec and the Qt client
// (KeyRecords.h) hold the same record to; nothing when it is malformed, which
// refuses the whole listing. Malformed: an entry of the wrong type, an identity
// that is not 32 bytes, or a pin_id that is not present exactly when a known
// protection is "pin". A protection token this module does not know reads as
// unknown, and the PIN it names is not judged.
std::optional<KeyRecordFacts> keyRecordFacts(const KeyRecordWire& record)
{
    for (const auto& [key, type] : kKeyRecordTypes) {
        const auto it = record.find(std::string{key});
        if (it == record.end())
            continue;
        const char* actual = it->second.peekValueType();
        if (actual == nullptr || std::string_view{actual} != type)
            return std::nullopt;
    }
    const auto identity =
        LibreSCRS::Agent::keyIdentityFrom(recordEntry<std::vector<std::uint8_t>>(record, "key_identity"));
    if (!identity)
        return std::nullopt;
    if (const auto protection =
            LibreSCRS::Agent::keyProtectionFromToken(recordEntry<std::string>(record, "protection"))) {
        if ((*protection == LibreSCRS::Agent::KeyProtectionKind::Pin) != record.contains("pin_id"))
            return std::nullopt;
    }
    return KeyRecordFacts{.identity = *identity,
                          .activationPending = recordEntry<bool>(record, "activation_pending"),
                          .activatable = recordEntry<bool>(record, "activatable"),
                          .canDecipher = recordEntry<bool>(record, "can_decipher"),
                          .canSignPss = recordEntry<bool>(record, "can_sign_pss"),
                          .canDerive = recordEntry<bool>(record, "can_derive"),
                          .alwaysAuthenticate = recordEntry<bool>(record, "always_authenticate")};
}

// A card's listing as the transport-neutral certificates certEntryFrom()
// judges; nothing when the listing is malformed, which refuses it whole, as the
// socket codec refuses the frame. A certificate offers a key only beside a
// pairing that offers one ("proven", "cardDeclared") and only when the listing
// has that key's record: the record is where what the key may do lives.
// Malformed besides a bad key record: a certificate naming a key that is not
// 32 bytes, or naming one beside a known pairing that offers none. A pairing
// token this module does not know offers no key, and the key it names is
// dropped.
std::optional<std::vector<NeutralCert>> neutralCertsFrom(const std::vector<CertResultEntry>& entries,
                                                         const std::vector<KeyRecordWire>& keys)
{
    std::map<LibreSCRS::Agent::KeyIdentityBytes, KeyRecordFacts> records;
    for (const auto& record : keys) {
        const auto facts = keyRecordFacts(record);
        if (!facts)
            return std::nullopt;
        records.emplace(facts->identity, *facts);
    }

    std::vector<NeutralCert> out;
    out.reserve(entries.size());
    for (const auto& e : entries) {
        std::optional<LibreSCRS::Agent::KeyIdentityBytes> named;
        if (const auto& raw = e.get<13>(); !raw.empty()) {
            named = LibreSCRS::Agent::keyIdentityFrom(raw);
            if (!named)
                return std::nullopt;
        }
        if (const auto pairing = LibreSCRS::Agent::certPairingFromToken(e.get<12>())) {
            if (named && !LibreSCRS::Agent::offersKey(*pairing))
                return std::nullopt;
        } else {
            named.reset();
        }

        NeutralCert cert;
        cert.certId = e.get<0>();
        cert.signingCapable = e.get<1>();
        cert.keyUsageBits = e.get<3>();
        cert.keyId = e.get<8>();
        cert.keyType = LibreSCRS::Agent::keyTypeFromToken(e.get<9>());
        cert.keyBits = e.get<10>();
        if (named) {
            if (const auto it = records.find(*named); it != records.end()) {
                cert.key = NeutralKey{.identity = it->second.identity,
                                      .activationPending = it->second.activationPending,
                                      .activatable = it->second.activatable,
                                      .canDecipher = it->second.canDecipher,
                                      .canSignPss = it->second.canSignPss,
                                      .canDerive = it->second.canDerive,
                                      .alwaysAuthenticate = it->second.alwaysAuthenticate};
            }
        }
        const auto& fields = e.get<2>();
        if (auto sg = fields.find("subject"); sg != fields.end()) {
            if (auto cn = sg->second.find("cn"); cn != sg->second.end())
                cert.subjectCn = cn->second.get<2>().get<std::string>();
        }
        out.push_back(std::move(cert));
    }
    return out;
}

} // namespace

Status mapErrorName(const std::string& errorName) noexcept
{
    // Error-name strings come from the shared wire table (common/AgentErrorNames.h),
    // the same one the agent producer raises — no hand-duplicated literals here.
    namespace W = LibreLinux::AgentWire;
    if (errorName == W::kErrUserNotLoggedIn)
        return Status::UserNotLoggedIn;
    if (errorName == W::kErrNotAuthorized)
        return Status::NotAuthorized;
    if (errorName == W::kErrAuthFailed)
        return Status::AuthFailed;
    if (errorName == W::kErrCancelled)
        return Status::Cancelled;
    if (errorName == W::kErrKeyNotFound)
        return Status::KeyNotFound;
    if (errorName == W::kErrUnknownCard)
        return Status::UnknownCard;
    if (errorName == W::kErrNotSupported)
        return Status::NotSupported;
    if (errorName == W::kErrRateLimited)
        return Status::RateLimited;
    if (errorName == W::kErrCommunication)
        return Status::Communication;
    if (errorName == W::kErrInvalidRequest)
        return Status::InvalidInput;
    return Status::GeneralError;
}

struct DBusAgentClient::Impl
{
    std::unique_ptr<sdbus::IConnection> conn;
    std::unique_ptr<sdbus::IProxy> rootProxy; // GetManagedObjects + ObjectManager signals
    bool ok = false;

    // The connection's descriptor and which socket it was when taken, kept for
    // a forked child: the bus library answers nothing about a connection in a
    // process that did not open it, so the child cannot ask.
    int busFd = -1;
    dev_t busFdDevice{};
    ino_t busFdInode{};

    std::mutex cacheMtx;
    AgentSnapshot cached;
    std::atomic<bool> dirty{true}; // first snapshot() always enumerates

    // Listings can overlap: a slot query asks again while an older listing
    // still waits on a card. Each takes a number when it starts, and what it
    // found is kept only if no listing started after it has been kept, so the
    // older one ending last does not undo the newer one.
    std::atomic<std::uint64_t> listingsStarted{0};
    std::uint64_t cachedListing = 0;  // under cacheMtx
    std::uint64_t offeredListing = 0; // under offeredMtx

    // Cards whose last read ended in a way asking again would repeat
    // (CertificateRead::settled), kept until the next ObjectManager signal.
    // Another card's failed read re-enumerates; it must not re-read these,
    // or a CAN window the holder cancelled comes back on every slot query.
    // A read started before a signal is not recorded after it (generation).
    std::mutex settledMtx;
    std::set<std::string> settledCards;
    std::uint64_t generation = 0;

    // Public-key cache keyed by the key's identity, the argument every such
    // call names. A key's public half is immutable, so once fetched it is
    // served from here (ssh/NSS read CKA_MODULUS / CKA_PUBLIC_EXPONENT or
    // CKA_EC_POINT repeatedly). Only successful fetches are cached; an error
    // is retried on the next call.
    std::mutex pubKeyMtx;
    std::map<LibreSCRS::Agent::KeyIdentityBytes, LibreSCRS::Agent::Operations::CertPublicKey> pubKeyCache;

    // The keys the certificates of the last listing offer, rebuilt from the
    // newest listing the agent answered. A key not among them is one no certificate
    // offers: the client answers KeyNotFound without asking the agent, as the
    // socket client does.
    std::mutex offeredMtx;
    std::set<LibreSCRS::Agent::KeyIdentityBytes> offeredKeys;

    Impl()
    {
        try {
            // sdbus-c++ keeps one process-lifetime connection behind every
            // Variant and creates it on first use. Create it now: the module
            // registers its exit handler once this client exists, and exit
            // handlers run in reverse, so only what exists by then is still
            // there while the module shuts down at exit.
            (void)sdbus::Variant{};
            conn = sdbus::createSessionBusConnection();
            rememberBusDescriptor();
            rootProxy = sdbus::createProxy(*conn, sdbus::ServiceName{kServiceName}, sdbus::ObjectPath{kRootPath});

            // Live slot updates: any reader/card add or remove on the
            // agent's ObjectManager invalidates the cache so the next snapshot()
            // re-enumerates -> C_GetSlotList reflects current CKF_TOKEN_PRESENT.
            rootProxy->uponSignal(sdbus::SignalName{"InterfacesAdded"})
                .onInterface(sdbus::InterfaceName{kObjectManagerIface})
                .call([this](const sdbus::ObjectPath&,
                             const std::map<std::string, std::map<std::string, sdbus::Variant>>&) {
                    forgetSettled();
                    dirty.store(true, std::memory_order_release);
                });
            rootProxy->uponSignal(sdbus::SignalName{"InterfacesRemoved"})
                .onInterface(sdbus::InterfaceName{kObjectManagerIface})
                .call([this](const sdbus::ObjectPath&, const std::vector<std::string>&) {
                    forgetSettled();
                    dirty.store(true, std::memory_order_release);
                    // Hygiene: a card-remove invalidates the cached public
                    // keys too. Public data, so no leak, but a removed card's key
                    // must not be served from the cache after the card is gone.
                    std::lock_guard lk(pubKeyMtx);
                    pubKeyCache.clear();
                });

            conn->enterEventLoopAsync();
            ok = true;
        } catch (...) {
            ok = false;
        }
    }

    ~Impl()
    {
        if (conn)
            conn->leaveEventLoop();
    }

    // Not knowing the descriptor costs a forked child its early close and
    // nothing else, so a failure here does not fail the connection.
    void rememberBusDescriptor() noexcept
    {
        try {
            const int fd = conn->getEventLoopPollData().fd;
            struct stat st{};
            if (fd >= 0 && ::fstat(fd, &st) == 0) {
                busFd = fd;
                busFdDevice = st.st_dev;
                busFdInode = st.st_ino;
            }
        } catch (...) {
            busFd = -1;
        }
    }

    // Map a thrown sdbus::Error into a Status; a non-D-Bus failure is treated
    // as a lost connection (device removed).
    static Status statusFromException()
    {
        try {
            throw;
        } catch (const sdbus::Error& e) {
            const std::string name = e.getName();
            if (name.rfind("org.librescrs.Agent.Error.", 0) == 0)
                return mapErrorName(name);
            // Service unknown / no reply / disconnected -> the agent is gone.
            if (name == "org.freedesktop.DBus.Error.ServiceUnknown" || name == "org.freedesktop.DBus.Error.NoReply" ||
                name == "org.freedesktop.DBus.Error.Disconnected" ||
                name == "org.freedesktop.DBus.Error.NameHasNoOwner")
                return Status::DeviceRemoved;
            return Status::GeneralError;
        } catch (...) {
            return Status::DeviceRemoved;
        }
    }

    [[nodiscard]] bool offers(const LibreSCRS::Agent::KeyIdentityBytes& key)
    {
        const std::lock_guard lk(offeredMtx);
        return offeredKeys.contains(key);
    }

    // The answer for a key the last listing does not offer: KeyNotFound while
    // the agent is on the bus, DeviceRemoved when nobody owns its name, as the
    // socket client tells the two apart by whether it can connect. Asks the
    // bus daemon, never the agent.
    [[nodiscard]] Status notOffered() noexcept
    {
        try {
            auto daemon = sdbus::createProxy(*conn, sdbus::ServiceName{"org.freedesktop.DBus"},
                                             sdbus::ObjectPath{"/org/freedesktop/DBus"});
            bool owned = false;
            daemon->callMethod("NameHasOwner")
                .onInterface(sdbus::InterfaceName{"org.freedesktop.DBus"})
                .withTimeout(kLoginStateTimeout)
                .withArguments(std::string{kServiceName})
                .storeResultsTo(owned);
            return owned ? Status::KeyNotFound : Status::DeviceRemoved;
        } catch (...) {
            return Status::DeviceRemoved;
        }
    }

    void forgetSettled()
    {
        const std::lock_guard lk(settledMtx);
        settledCards.clear();
        ++generation;
    }
    [[nodiscard]] std::uint64_t currentGeneration()
    {
        const std::lock_guard lk(settledMtx);
        return generation;
    }
    [[nodiscard]] bool isSettled(const std::string& card)
    {
        const std::lock_guard lk(settledMtx);
        return settledCards.contains(card);
    }
    void settle(const std::string& card, std::uint64_t readGeneration)
    {
        const std::lock_guard lk(settledMtx);
        if (readGeneration == generation)
            settledCards.insert(card);
    }

    enum class ReadOutcome {
        Read,     // the certificates are in out
        Settled,  // no certificates, and asking again would end the same way
        AskAgain, // failed on the way to the card; the snapshot is not kept
    };

    // Drive a per-card ReadCertificates operation and collect its
    // certificates once it has finished.
    ReadOutcome readCerts(const sdbus::ObjectPath& cardPath, std::vector<CertResultEntry>& out,
                          std::vector<KeyRecordWire>& keys)
    {
        try {
            auto read = readCertificates(*conn, cardPath);
            if (read.ok()) {
                out = std::move(read.certificates);
                keys = std::move(read.keys);
                return ReadOutcome::Read;
            }
            return read.settled() ? ReadOutcome::Settled : ReadOutcome::AskAgain;
        } catch (const sdbus::Error& e) {
            return refusalSettles(e.getName()) ? ReadOutcome::Settled : ReadOutcome::AskAgain;
        } catch (...) {
            return ReadOutcome::AskAgain;
        }
    }
};

DBusAgentClient::DBusAgentClient() : m_impl(std::make_unique<Impl>()) {}
DBusAgentClient::~DBusAgentClient() = default;

void DBusAgentClient::closeInheritedTransport() noexcept
{
    // fstat(2), close(2) and two stores: nothing that waits, nothing of the
    // bus library's, whose locks a thread that stayed in the parent may hold.
    // The connection is the parent's and stays open there. The number is
    // closed only while it still names the socket it named when it was taken:
    // the library closes it on its own when the bus goes away, and the
    // application may have been handed the same number since.
    Impl& impl = *m_impl;
    struct stat now{};
    if (impl.busFd >= 0 && ::fstat(impl.busFd, &now) == 0 && now.st_dev == impl.busFdDevice &&
        now.st_ino == impl.busFdInode)
        (void)::close(impl.busFd);
    impl.busFd = -1;
    impl.ok = false;
}

bool DBusAgentClient::connected() const noexcept
{
    return m_impl && m_impl->ok;
}

AgentSnapshot DBusAgentClient::snapshot()
{
    if (!connected())
        return {};

    // Serve the cache unless an ObjectManager signal (or the first call) marked
    // it dirty. This keeps C_GetSlotList cheap while still reflecting live
    // reader/card changes.
    if (!m_impl->dirty.exchange(false, std::memory_order_acq_rel)) {
        std::lock_guard lk(m_impl->cacheMtx);
        return m_impl->cached;
    }

    bool complete = false;
    const auto listing = ++m_impl->listingsStarted;
    AgentSnapshot snap = enumerate(listing, complete);
    {
        std::lock_guard lk(m_impl->cacheMtx);
        // A newer listing has been kept: it answers, and it alone decides
        // whether to ask again.
        if (listing < m_impl->cachedListing)
            return m_impl->cached;
        m_impl->cached = snap;
        m_impl->cachedListing = listing;
    }
    // A snapshot that failed on the way anywhere -- the agent restarting, a
    // read that timed out or was refused as busy -- is served this once and
    // asked for again next time, not kept until a reader or card happens to
    // change. A read that ended for good does not make it incomplete.
    if (!complete)
        m_impl->dirty.store(true, std::memory_order_release);
    return snap;
}

AgentSnapshot DBusAgentClient::enumerate(std::uint64_t listingNumber, bool& complete)
{
    AgentSnapshot snap;
    complete = false;
    if (!connected())
        return snap;

    const auto readGeneration = m_impl->currentGeneration();
    ManagedObjects managed;
    try {
        m_impl->rootProxy->callMethod("GetManagedObjects")
            .onInterface(sdbus::InterfaceName{kObjectManagerIface})
            .storeResultsTo(managed);
    } catch (...) {
        return snap; // agent gone -> empty snapshot (no slots)
    }
    complete = true;
    // This listing replaces what the last one said about every key.
    std::set<LibreSCRS::Agent::KeyIdentityBytes> offered;

    // First pass: collect readers (one slot each) and their card path / pre-read.
    for (const auto& [path, ifaces] : managed) {
        auto rit = ifaces.find(kReaderIface);
        if (rit == ifaces.end())
            continue;

        ReaderState reader;
        reader.readerPath = path;

        const auto& props = rit->second;
        if (auto hc = props.find("HasCard"); hc != props.end())
            reader.hasCard = hc->second.get<bool>();
        // Reader1.Name: display only (slot description, token label fallback).
        try {
            if (auto n = props.find("Name"); n != props.end())
                reader.readerName = n->second.get<std::string>();
        } catch (...) {
        }

        sdbus::ObjectPath cardPath;
        bool haveCardPath = false;
        if (auto c = props.find("Card"); c != props.end()) {
            cardPath = c->second.get<sdbus::ObjectPath>();
            haveCardPath = !std::string{cardPath}.empty();
        }

        if (reader.hasCard && haveCardPath) {
            // PreReadAuthMethod names the secret the card asks for before it is
            // read. It says whether the agent runs keys on that card, never what
            // a key does: certEntryFrom() takes that from the key's record.
            // Resolution says whether it means anything yet: absent (an agent
            // that predates it) is resolved.
            std::string preRead = "None";
            bool resolving = false;
            try {
                auto cardIt = managed.find(cardPath);
                if (cardIt != managed.end()) {
                    auto ci = cardIt->second.find(kCardIface);
                    if (ci != cardIt->second.end()) {
                        if (auto p = ci->second.find("PreReadAuthMethod"); p != ci->second.end())
                            preRead = p->second.get<std::string>();
                        if (auto r = ci->second.find("Resolution"); r != ci->second.end())
                            resolving = r->second.get<std::string>() == "resolving";
                    }
                }
            } catch (...) {
            }
            const auto preAuth = preReadAuthFromToken(preRead);

            std::vector<CertResultEntry> certs;
            std::vector<KeyRecordWire> keys;
            const std::string card{cardPath};
            // A card the agent is still resolving is not read: the agent would
            // refuse the read, and that refusal must not settle the card. It is
            // asked about again on the next snapshot, which this one being
            // incomplete makes happen even though no ObjectManager signal marks
            // the end of a resolution.
            const auto outcome = resolving                 ? Impl::ReadOutcome::AskAgain
                                 : m_impl->isSettled(card) ? Impl::ReadOutcome::Settled
                                                           : m_impl->readCerts(cardPath, certs, keys);
            if (outcome == Impl::ReadOutcome::AskAgain) {
                complete = false;
            } else if (outcome == Impl::ReadOutcome::Settled) {
                m_impl->settle(card, readGeneration);
            } else if (const auto listing = neutralCertsFrom(certs, keys)) {
                for (const auto& cert : *listing) {
                    if (cert.key)
                        offered.insert(cert.key->identity);
                    // A certificate that makes no pair is still listed, as
                    // the socket transport lists it.
                    if (auto entry = certEntryFrom(cert, preAuth))
                        reader.certs.push_back(std::move(*entry));
                    else
                        reader.certsWithoutKey.push_back(certObjectFrom(cert));
                }
            } else {
                // A listing the socket transport would refuse is refused
                // whole here too, and asked for again.
                complete = false;
            }
            // What a loader shows for the token, and what tells two of them
            // apart: the same derivation the socket transport uses.
            reader.tokenLabel = tokenLabelFor(reader.certs, reader.readerName);
            reader.tokenSerial = tokenSerialFor(std::string{cardPath});
        }

        snap.readers.push_back(std::move(reader));
    }

    {
        const std::lock_guard lk(m_impl->offeredMtx);
        if (listingNumber > m_impl->offeredListing) {
            m_impl->offeredKeys = std::move(offered);
            m_impl->offeredListing = listingNumber;
        }
    }
    return snap;
}

namespace {

// One Pkcs11_1 proxy per call: the manager path hosts the interface.
std::unique_ptr<sdbus::IProxy> pkcs11Proxy(sdbus::IConnection& conn)
{
    return sdbus::createProxy(conn, sdbus::ServiceName{kServiceName}, sdbus::ObjectPath{kRootPath});
}

// A raw call names its key by identity, as the bus spells it: `ay`.
std::vector<std::uint8_t> identityArgument(const LibreSCRS::Agent::KeyIdentityBytes& key)
{
    return {key.begin(), key.end()};
}

} // namespace

BytesResult DBusAgentClient::certDer(const std::string& reader, const std::string& certId)
{
    BytesResult r;
    if (!connected()) {
        r.status = Status::DeviceRemoved;
        return r;
    }
    try {
        auto proxy = pkcs11Proxy(*m_impl->conn);
        std::vector<std::uint8_t> der;
        proxy->callMethod("CertDer")
            .onInterface(sdbus::InterfaceName{kPkcs11Iface})
            .withTimeout(kPublicDataTimeout)
            .withArguments(sdbus::ObjectPath{reader}, certId)
            .storeResultsTo(der);
        r.status = Status::Ok;
        r.bytes = std::move(der);
    } catch (...) {
        r.status = Impl::statusFromException();
    }
    return r;
}

PublicKeyResult DBusAgentClient::publicKey(const std::string& reader, const LibreSCRS::Agent::KeyIdentityBytes& key,
                                           LibreSCRS::Agent::KeyType keyType)
{
    using LibreSCRS::Agent::KeyType;
    namespace Ops = LibreSCRS::Agent::Operations;
    if (!connected()) {
        return std::unexpected(Status::DeviceRemoved);
    }
    // A key the last listing does not offer: answered here, without asking
    // the agent -- unless there is no agent at all.
    if (!m_impl->offers(key)) {
        return std::unexpected(m_impl->notOffered());
    }

    // Serve a cached success without another round-trip. The cache holds the
    // key the agent served; a request for another family is answered as an
    // uncached one would be.
    {
        std::lock_guard lk(m_impl->pubKeyMtx);
        if (auto it = m_impl->pubKeyCache.find(key); it != m_impl->pubKeyCache.end()) {
            const KeyType cached = std::holds_alternative<Ops::EcPublicKey>(it->second) ? KeyType::Ec : KeyType::Rsa;
            if (cached != keyType) {
                return std::unexpected(Status::NotSupported);
            }
            return it->second;
        }
    }

    Ops::CertPublicKey publicHalf;
    try {
        auto proxy = pkcs11Proxy(*m_impl->conn);
        if (keyType == KeyType::Rsa) {
            Ops::RsaPublicKey rsa;
            proxy->callMethod("PublicKey")
                .onInterface(sdbus::InterfaceName{kPkcs11Iface})
                .withTimeout(kPublicDataTimeout)
                .withArguments(sdbus::ObjectPath{reader}, identityArgument(key))
                .storeResultsTo(rsa.modulus, rsa.exponent);
            publicHalf = std::move(rsa);
        } else if (keyType == KeyType::Ec) {
            Ops::EcPublicKey ec;
            proxy->callMethod("EcPublicKey")
                .onInterface(sdbus::InterfaceName{kPkcs11Iface})
                .withTimeout(kPublicDataTimeout)
                .withArguments(sdbus::ObjectPath{reader}, identityArgument(key))
                .storeResultsTo(ec.crv, ec.x, ec.y);
            publicHalf = std::move(ec);
        } else {
            // No wire method serves an Other key, and none is modelled.
            return std::unexpected(Status::NotSupported);
        }
    } catch (...) {
        return std::unexpected(Impl::statusFromException()); // do NOT cache errors
    }

    {
        std::lock_guard lk(m_impl->pubKeyMtx);
        m_impl->pubKeyCache[key] = publicHalf;
    }
    return publicHalf;
}

LoginResult DBusAgentClient::login(const std::string& reader)
{
    LoginResult r;
    if (!connected()) {
        r.status = Status::DeviceRemoved;
        return r;
    }
    try {
        auto proxy = pkcs11Proxy(*m_impl->conn);
        const auto idle = callInteractive<std::uint32_t>(*proxy, sdbus::InterfaceName{kPkcs11Iface}, "Login",
                                                         kInteractiveTimeout, sdbus::ObjectPath{reader});
        r.status = Status::Ok;
        r.idleTimeoutSecs = idle;
    } catch (...) {
        r.status = Impl::statusFromException();
    }
    return r;
}

std::optional<bool> DBusAgentClient::loginActive(const std::string& reader)
{
    if (!connected())
        return std::nullopt;
    try {
        auto proxy = pkcs11Proxy(*m_impl->conn);
        bool active = false;
        proxy->callMethod("LoginState")
            .onInterface(sdbus::InterfaceName{kPkcs11Iface})
            .withTimeout(kLoginStateTimeout)
            .withArguments(sdbus::ObjectPath{reader})
            .storeResultsTo(active);
        return active;
    } catch (...) {
        // No agent, an agent from before this method (UnknownMethod), or no
        // answer in time: the module keeps what it knew.
        return std::nullopt;
    }
}

Status DBusAgentClient::logout(const std::string& reader)
{
    if (!connected())
        return Status::DeviceRemoved;
    try {
        auto proxy = pkcs11Proxy(*m_impl->conn);
        proxy->callMethod("Logout")
            .onInterface(sdbus::InterfaceName{kPkcs11Iface})
            .withArguments(sdbus::ObjectPath{reader});
        return Status::Ok;
    } catch (...) {
        return Impl::statusFromException();
    }
}

BytesResult DBusAgentClient::signRaw(const std::string& reader, const LibreSCRS::Agent::KeyIdentityBytes& key,
                                     LibreSCRS::Agent::Mechanism mechanism, std::span<const std::uint8_t> input)
{
    BytesResult r;
    // Only a signing mechanism of this wire is sent as a signature. The token
    // alone does not decide it: RsaPkcs1Decrypt spells the same "rsa-pkcs" as
    // RsaPkcs1Sign, and a mechanism with no token has nothing to send.
    const std::string token{LibreSCRS::Agent::mechanismToken(mechanism)};
    if (token.empty() || LibreSCRS::Agent::signMechanismFromToken(token) != mechanism) {
        r.status = Status::NotSupported;
        return r;
    }
    if (!connected()) {
        r.status = Status::DeviceRemoved;
        return r;
    }
    // A key the last listing does not offer: answered here, without asking
    // the agent -- unless there is no agent at all.
    if (!m_impl->offers(key)) {
        r.status = m_impl->notOffered();
        return r;
    }
    try {
        // The input (DigestInfo, raw message or digest) and the returned
        // signature pass straight through and are NEVER logged.
        auto proxy = pkcs11Proxy(*m_impl->conn);
        auto sig = callInteractive<std::vector<std::uint8_t>>(
            *proxy, sdbus::InterfaceName{kPkcs11Iface}, "SignRaw", kInteractiveTimeout, sdbus::ObjectPath{reader},
            identityArgument(key), token, std::vector<std::uint8_t>{input.begin(), input.end()});
        r.status = Status::Ok;
        r.bytes = std::move(sig);
    } catch (...) {
        r.status = Impl::statusFromException();
    }
    return r;
}

BytesResult DBusAgentClient::decrypt(const std::string& reader, const LibreSCRS::Agent::KeyIdentityBytes& key,
                                     std::span<const std::uint8_t> ciphertext)
{
    BytesResult r;
    if (!connected()) {
        r.status = Status::DeviceRemoved;
        return r;
    }
    // A key the last listing does not offer: answered here, without asking
    // the agent -- unless there is no agent at all.
    if (!m_impl->offers(key)) {
        r.status = m_impl->notOffered();
        return r;
    }
    try {
        auto proxy = pkcs11Proxy(*m_impl->conn);
        // The plaintext is moved, never copied: nothing is left in this frame
        // for the caller to miss when it wipes r.bytes.
        auto plain = callInteractive<std::vector<std::uint8_t>>(
            *proxy, sdbus::InterfaceName{kPkcs11Iface}, "Decrypt", kInteractiveTimeout, sdbus::ObjectPath{reader},
            identityArgument(key),
            std::string{LibreSCRS::Agent::mechanismToken(LibreSCRS::Agent::Mechanism::RsaPkcs1Decrypt)},
            std::vector<std::uint8_t>{ciphertext.begin(), ciphertext.end()});
        r.status = Status::Ok;
        r.bytes = std::move(plain);
    } catch (...) {
        r.status = Impl::statusFromException();
    }
    return r;
}

BytesResult DBusAgentClient::derive(const std::string& reader, const LibreSCRS::Agent::KeyIdentityBytes& key,
                                    std::span<const std::uint8_t> peerPoint)
{
    BytesResult r;
    if (!connected()) {
        r.status = Status::DeviceRemoved;
        return r;
    }
    // A key the last listing does not offer: answered here, without asking
    // the agent -- unless there is no agent at all.
    if (!m_impl->offers(key)) {
        r.status = m_impl->notOffered();
        return r;
    }
    try {
        // The peer's point is public; the secret Z the agent answers is moved
        // into the result, never copied, and the caller wipes it.
        auto proxy = pkcs11Proxy(*m_impl->conn);
        auto z = callInteractive<std::vector<std::uint8_t>>(
            *proxy, sdbus::InterfaceName{kPkcs11Iface}, "Derive", kInteractiveTimeout, sdbus::ObjectPath{reader},
            identityArgument(key), std::vector<std::uint8_t>{peerPoint.begin(), peerPoint.end()});
        r.status = Status::Ok;
        r.bytes = std::move(z);
    } catch (...) {
        r.status = Impl::statusFromException();
    }
    return r;
}

} // namespace LibreSCRS::Pkcs11Agent
