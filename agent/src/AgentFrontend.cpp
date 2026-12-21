// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include "AgentFrontend.h"
#include "AgentInterfaceNames.h" // LibreLinux::AgentWire::kRootPath
#include "AgentObjectPath.h"     // agentObjectPath / objectIdFromPath (ObjectId <-> wire path)
#include "AuthMethodName.h"      // authMethodName (PreReadAuthMethod -> wire string)
#include <LibreSCRS/Agent/AgentCore.h>
#include <LibreSCRS/Logging.h>
#include "dbus/CardObject.h"
#include "dbus/ManagerObject.h"
#include "dbus/ReaderObject.h"
#include <LibreSCRS/Agent/wire/ReaderInterface.h> // readerInterfaceToken (Reader1.Interface)
#include <sdbus-c++/Types.h>
#include <chrono>
#include <functional>
#include <mutex>
#include <utility>

namespace LibreSCRS::Agent {

AgentFrontend::AgentFrontend(BusExporter& transport, std::shared_ptr<sdbus::IConnection> connection, AgentCore& core,
                             std::string version, LibreSCRS::Plugin::CardPluginService* pluginService)
    : m_transport(transport), m_connection(std::move(connection)), m_core(core), m_version(std::move(version)),
      // Every launched operation co-owns the bus connection its channel is
      // exported on, so one abandoned past this frontend's teardown still emits
      // and unregisters on a live connection.
      m_launcher(core, Operations::OperationSeams::production(core, pluginService), m_connection)
{
    // Root: Manager1 + Config1 + Pkcs11_1 + ObjectManager on one path. Children
    // the frontend materialises under this path are picked up by sdbus-c++'s
    // ObjectManager natively. The Pkcs11_1 surface forwards to the AgentCore-owned
    // broker.
    m_manager = std::make_unique<ManagerObject>(*m_connection, sdbus::ObjectPath{LibreLinux::AgentWire::kRootPath},
                                                m_version, m_core.configStore(), m_core.authorizer(),
                                                m_core.rateLimiter(), &m_core.pkcs11());

    // Register the materialization callbacks on the transport: each typed presence
    // delta forwarded here CREATES / DESTROYS the real exported sdbus object.
    m_transport.setMaterializer(BusExporter::Materializer{
        .onReader = [this](const ReaderState& reader) { materializeReader(reader); },
        .onCard = [this](const CardState& card) { materializeCard(card); },
        .onWithdraw = [this](ObjectId id) { withdrawObject(id); },
        .onUpdate = [this](ObjectId reader, const PropertyDelta& delta) { updateReaderProperties(reader, delta); },
        .onRelabel = [this](const ReaderState& reader) { relabelReader(reader); },
    });
}

AgentFrontend::~AgentFrontend()
{
    // Sever the materialization registration FIRST so a late presence delta (should
    // one somehow reach the still-wired transport) cannot materialise into a
    // half-destroyed frontend. The monitor is already stopped by teardown order, so
    // no delta actually fires here; this makes the no-fire invariant explicit. The
    // transport [layer 2] outlives this frontend, so the call is well-defined.
    m_transport.clearMaterializer();
}

Pkcs11Broker* AgentFrontend::pkcs11() noexcept
{
    return &m_core.pkcs11();
}

void AgentFrontend::onCardRemovedForLease(ObjectId cardKey)
{
    m_core.pkcs11().onCardRemoved(cardKey);
}

void AgentFrontend::emitConfigChanged(const std::string& key) noexcept
{
    if (m_manager) {
        m_manager->emitConfigChanged(key);
    }
}

void AgentFrontend::emitQuiesced(QuiesceReason reason) noexcept
{
    if (m_manager) {
        m_manager->emitQuiesced(reason);
    }
}

void AgentFrontend::emitResumed(QuiesceReason reason) noexcept
{
    if (m_manager) {
        m_manager->emitResumed(reason);
    }
}

CardOperationDeps AgentFrontend::buildDepsForCard(const std::string& cardPath, const std::string& readerName) const
{
    CardOperationDeps deps;
    deps.cardKey = cardPath;
    deps.readerName = readerName;
    // const_cast: buildDepsForCard is const (it only ASSEMBLES the deps bundle),
    // but the callback it builds here needs to call the non-const
    // applyCardTypeUpdate() when it eventually fires -- see
    // makeCardTypeResolvedCallback's doc comment for why capturing `this` is
    // safe despite running on a foreign thread at an arbitrary later time.
    deps.onCardTypeResolved = const_cast<AgentFrontend*>(this)->makeCardTypeResolvedCallback(cardPath);
    return deps;
}

void AgentFrontend::scheduleCardResolve(const std::string& cardPath, const std::string& readerPath,
                                        const std::string& readerName)
{
    if (!m_transport.hasLoopPoster()) {
        // No loop wired: the worker-resolved values could not be marshaled back to
        // the CardObject. This is the bus-less unit-test path (and a worker hop
        // would throw there anyway, since enqueueOnReaderWorker requires the
        // production bus ctor); materializeCard creates the card synchronously,
        // already resolved, instead. Production wires the poster before the
        // monitor starts, so a real card is always resolved on the worker.
        return;
    }
    // Obtain the loop-post sink HERE (on the enqueueing thread) and VALUE-CAPTURE it
    // into the worker continuation, which runs ON THE WORKER THREAD and touches only
    // the probe + the captured sink -- never the transport (nor any concrete backend
    // pointer) off the loop thread. The sink shared-owns its backing poster, so a
    // worker stuck in the probe that is abandoned (detached, NOT joined) and resumes
    // AFTER this frontend is freed still posts into live (leaked) memory. `this` is
    // captured only to build the loop-thread continuation (never dereferenced on the
    // worker), which the stopped loop discards without running.
    auto sink = m_transport.loopPostSink();
    const bool queued = CardResolutionPolicy::probeOnWorker(
        m_core.operationManager(), objectIdFromPath(readerPath), readerName,
        [this, sink, cardPath, readerPath, readerName](CardProbe probe) {
            // loopPostSink() always hands out a valid callable (it guards its own
            // captured poster internally), so the sink is called unconditionally.
            sink(std::chrono::microseconds{0}, [this, cardPath, readerPath, readerName, probe = std::move(probe)] {
                applyCardResolution(cardPath, readerPath, readerName, probe);
            });
        });
    if (queued) {
        return; // the worker will probe + marshal the result
    }
    // Backpressure: the reader's worker queue is momentarily at its cap. Do NOT
    // drop the resolve — reschedule it on the loop thread after a short delay so it
    // retries once the backlog drains.
    rescheduleCardResolve(cardPath, readerPath, readerName, m_resolution.budget().firstDelay);
}

void AgentFrontend::rescheduleCardResolve(const std::string& cardPath, const std::string& readerPath,
                                          const std::string& readerName, std::chrono::milliseconds delay)
{
    // postAfter hops onto the loop thread itself, so this is safe to call from the
    // monitor thread (materializeCard's scheduleCardResolve) and from a prior
    // loop-thread retry alike. Re-run only if the card is still pending (a withdraw
    // may have dropped it while we waited).
    m_transport.postAfter(delay, [this, cardPath, readerPath, readerName] {
        bool stillPending = false;
        {
            std::lock_guard lock(m_cardsMutex);
            stillPending = m_pendingCards.contains(cardPath);
        }
        if (stillPending) {
            scheduleCardResolve(cardPath, readerPath, readerName);
        }
    });
}

void AgentFrontend::applyCardResolution(const std::string& cardPath, const std::string& readerPath,
                                        const std::string& readerName, const CardProbe& probe)
{
    // Event-loop thread (posted by the worker via the loop poster). The card has
    // been on the bus since materializeCard, resolving; this ends that with the
    // held-session capability union + pre-read auth, in one PropertiesChanged.
    enum class Action { Drop, Retry, Claim };
    Action action = Action::Drop;
    std::chrono::milliseconds retryDelay{0};
    std::string atrHex;
    // Co-owned, as in applyCardTypeUpdate: a concurrent monitor-thread withdraw
    // then drops only the map's owner while the update below runs.
    std::shared_ptr<CardObject> card;
    {
        std::lock_guard lock(m_cardsMutex);
        auto it = m_pendingCards.find(cardPath);
        if (it == m_pendingCards.end()) {
            action = Action::Drop; // removed while resolving (or already claimed)
        } else if (const auto wait = m_resolution.retryAfter(probe, it->second.attempts)) {
            // The probe could not open the card and the budget allows another
            // try. The card stays pending, and resolving on the bus.
            action = Action::Retry;
            retryDelay = *wait;
        } else {
            // Claim: the resolution of this insertion ends here, whatever the
            // probe learned (a spent budget ends it with nothing).
            action = Action::Claim;
            atrHex = it->second.atrHex;
            m_pendingCards.erase(it);
            if (auto cardIt = m_cards.find(cardPath); cardIt != m_cards.end()) {
                card = cardIt->second;
            }
        }
    }
    if (action == Action::Drop) {
        return;
    }
    if (action == Action::Retry) {
        rescheduleCardResolve(cardPath, readerPath, readerName, retryDelay);
        return;
    }
    if (!card) {
        return; // never exported: nothing to resolve
    }
    // applyResolution emits PropertiesChanged (sd-bus lock), so it runs OUTSIDE
    // m_cardsMutex, on this loop thread like every method the card serves.
    card->applyResolution(probe.capabilities, std::string{authMethodName(probe.preReadAuth)}, probe.cardType);
    card.reset();
    log::infof("resolved card {}", cardPath);

    // Power hold: the policy's verdict over the exporter's presence roster (the
    // same lookup the prompt dialog uses). pcsc-lite writes the interface into
    // the reader name, so only the contact slot of a dual-interface unit is
    // held. The held reader keeps the probe's session parked with no secrets
    // while no operation uses it, so the same single-chip card's contactless
    // twin stops flapping. Released by AgentService's card-removed hook.
    if (CardResolutionPolicy::holdsReader(probe, m_transport.presenceRoster(), cardPath, atrHex,
                                          HoldRule::DualInterfaceContactSlot)) {
        m_core.operationManager().setReaderHold(objectIdFromPath(readerPath), true);
        log::infof("reader {}: holding the contact interface to quiet its contactless twin", readerName);
    }

    // Read the identity in the background so the first client request finds it
    // cached. The agent runs it only once the reader's queue is idle, and it
    // never prompts, so a card that needs a pre-read secret is not asked for.
    if (CardResolutionPolicy::prefetchesIdentity(probe)) {
        m_launcher.prefetch(
            ReaderCard{.readerId = objectIdFromPath(readerPath), .readerName = readerName, .cardKey = cardPath},
            Operations::OperationLauncher::PrefetchIdentity{.onCardType = makeCardTypeResolvedCallback(cardPath)});
    }
}

void AgentFrontend::materializeReader(const ReaderState& reader)
{
    const std::string readerPath = agentObjectPath("reader", reader.id);
    auto readerObj = std::make_unique<ReaderObject>(
        *m_connection, sdbus::ObjectPath{readerPath}, reader.name, reader.hasCard,
        sdbus::ObjectPath{reader.card.valid() ? agentObjectPath("card", reader.card) : "/"}, reader.model,
        Wire::readerInterfaceToken(reader.iface));
    // The ReaderObject is constructed (registerAdaptor, sd-bus lock) OUTSIDE
    // m_readersMutex; only the map mutation is guarded.
    {
        const std::lock_guard guard(m_readersMutex);
        m_readers.emplace(readerPath, std::move(readerObj));
    }
    log::infof("exported reader {}", readerPath);
}

void AgentFrontend::materializeCard(const CardState& card)
{
    const std::string cardPath = agentObjectPath("card", card.id);
    const std::string readerPath = agentObjectPath("reader", card.reader);

    // Look up the reader's human name via the live ReaderObject.
    std::string readerName;
    {
        const std::lock_guard guard(m_readersMutex);
        if (auto rIt = m_readers.find(readerPath); rIt != m_readers.end() && rIt->second) {
            readerName = rIt->second->name();
        }
    }

    auto deps = buildDepsForCard(cardPath, readerName);
    deps.atrHex = card.atrHex;

    if (!m_transport.hasLoopPoster()) {
        // Bus-less unit-test path (no loop poster / no production worker bus):
        // create + export the card synchronously, already resolved, from
        // whatever capability + pre-read-auth the typed CardState carries
        // (PresenceModel's ATR-only resolution). A worker hop would throw here,
        // and there is no loop to marshal a deferred result back onto.
        deps.preReadAuth = std::string{authMethodName(card.preReadAuth)};
        deps.cardType = card.cardType;
        auto cardObj = std::make_shared<CardObject>(*m_connection, sdbus::ObjectPath{cardPath}, card.capabilities,
                                                    sdbus::ObjectPath{readerPath}, m_core, m_launcher, std::move(deps));
        {
            std::lock_guard lock(m_cardsMutex);
            m_cards.insert_or_assign(cardPath, std::move(cardObj));
        }
        log::infof("exported card {}", cardPath);
        return;
    }

    // Publish at presence: the authoritative capabilities AND PreReadAuthMethod
    // both need the per-reader worker-HELD session (the sole CardSession
    // opener) -- the AID-probe families (eMRTD / health / pkcs15 / opensc /
    // eu-vrc) ship empty ATR tables, so PresenceModel's ATR-only values mean
    // nothing for them. Export the Card1 object NOW as resolving, with nothing
    // known (Capabilities 0, so every method refuses), and resolve caps +
    // pre-read auth on the worker; applyCardResolution then publishes them in
    // one PropertiesChanged on the loop thread. A client must follow that
    // signal (or Resolution), not judge the card from the InterfacesAdded
    // snapshot. The pending entry marks "resolution in progress".
    deps.resolving = true;
    auto cardObj = std::make_shared<CardObject>(*m_connection, sdbus::ObjectPath{cardPath}, 0U,
                                                sdbus::ObjectPath{readerPath}, m_core, m_launcher, std::move(deps));
    {
        std::lock_guard lock(m_cardsMutex);
        m_pendingCards.insert_or_assign(cardPath, PendingCard{readerPath, readerName, {}, card.atrHex});
        m_cards.insert_or_assign(cardPath, std::move(cardObj));
    }
    log::infof("exported card {} (resolving)", cardPath);
    scheduleCardResolve(cardPath, readerPath, readerName);
}

std::function<void(const std::string&)> AgentFrontend::makeCardTypeResolvedCallback(const std::string& cardPath)
{
    // Value-captured now (on whichever thread builds this card's deps), so the
    // callback itself never dereferences the transport off the loop thread —
    // the same worker->loop marshal discipline as scheduleCardResolve.
    auto sink = m_transport.loopPostSink();
    return [this, sink, cardPath](const std::string& cardType) {
        sink(std::chrono::microseconds{0}, [this, cardPath, cardType] { applyCardTypeUpdate(cardPath, cardType); });
    };
}

void AgentFrontend::applyCardTypeUpdate(const std::string& cardPath, const std::string& cardType)
{
    // Event-loop thread. Re-resolve the card by its STRING path (never a stashed
    // pointer) under m_cardsMutex AND copy the co-owning shared_ptr out while the
    // lock is held. That copy is a genuine LIFETIME guarantee, not merely the
    // pre-lookup claim-by-key check applyCardResolution does: withdrawObject runs
    // on the MONITOR thread and, for a card removal, this card branch does NOT
    // drain the reader's in-flight ops (unlike the reader branch's
    // removeReader) — so a ReadIdentity/GetPhoto that snapshotted just before
    // removal can still resolve this cardType and post here AFTER the withdraw
    // has erased the map entry. Holding only a raw pointer across the unlock (the
    // former shape) let that concurrent withdraw's map-erase + last-ref drop free
    // the object between the lookup and the updateCardType() call below —
    // dereferencing freed memory. Co-owning the share means the withdraw drops
    // only the map's owner; THIS scope keeps the object alive across the whole
    // update. A card withdrawn BEFORE this runs is simply not found (nothing to
    // update). NOTE: updateReaderProperties can safely hold only a raw pointer
    // because materialize/update/withdraw of readers are serialised on the
    // MONITOR thread by MonitorBridge::m_stateMutex; the card property update is
    // NOT — it originates on a per-reader WORKER thread and marshals here onto the
    // loop thread, racing the monitor-thread withdraw — hence the co-ownership.
    std::shared_ptr<CardObject> card;
    {
        const std::lock_guard lock(m_cardsMutex);
        if (auto it = m_cards.find(cardPath); it != m_cards.end()) {
            card = it->second; // co-own: refcount now >= 2 (map + this copy)
        }
    }
    if (!card) {
        return; // withdrawn (or never claimed) — nothing to update
    }
    // updateCardType emits PropertiesChanged (sd-bus lock), so it is called
    // OUTSIDE m_cardsMutex to preserve the bus/agent lock order. The co-owned
    // `card` keeps the object alive across the whole call; should a concurrent
    // withdrawObject drop the map's owner meanwhile, THIS scope holds the last
    // ref and runs ~CardObject (bus unexport) on return — still outside the lock.
    card->updateCardType(cardType);
}

void AgentFrontend::updateReaderProperties(ObjectId reader, const PropertyDelta& delta)
{
    // A reader's HasCard/Card flipping on card insert/remove: push the typed
    // presence delta onto the live ReaderObject, which emits a minimal
    // PropertiesChanged for whatever actually moved.
    const std::string readerPath = agentObjectPath("reader", reader);
    ReaderObject* readerObj = nullptr;
    {
        const std::lock_guard guard(m_readersMutex);
        auto it = m_readers.find(readerPath);
        if (it == m_readers.end() || !it->second) {
            return;
        }
        readerObj = it->second.get();
    }
    // updateCardPresence emits PropertiesChanged (sd-bus lock), so it is called
    // OUTSIDE m_readersMutex. The pointer stays valid because materialize/update/
    // withdraw are SERIALISED by MonitorBridge::m_stateMutex (the registry
    // observers only ever fire under it — whether on the monitor thread or, for a
    // card seated at start-up, on the main thread), so no concurrent erase can run
    // here.
    readerObj->updateCardPresence(delta.hasCard,
                                  sdbus::ObjectPath{delta.card.valid() ? agentObjectPath("card", delta.card) : "/"});
}

void AgentFrontend::relabelReader(const ReaderState& reader)
{
    // Same serialisation and lock discipline as updateReaderProperties: the
    // registry fires this under MonitorBridge::m_stateMutex, and the
    // PropertiesChanged emission stays outside m_readersMutex.
    ReaderObject* readerObj = nullptr;
    {
        const std::lock_guard guard(m_readersMutex);
        auto it = m_readers.find(agentObjectPath("reader", reader.id));
        if (it == m_readers.end() || !it->second) {
            return;
        }
        readerObj = it->second.get();
    }
    readerObj->updateLabel(reader.model, Wire::readerInterfaceToken(reader.iface));
}

void AgentFrontend::withdrawObject(ObjectId id)
{
    // The ObjectId is a single per-process counter, so a reader path and a card
    // path for the same id never coexist — at most one of the two maps holds it.
    // Probe m_readers first with the reader path, then the card maps with the
    // card path. Whichever map holds it: destructor unregisters from the bus.
    const std::string readerPath = agentObjectPath("reader", id);
    std::unique_ptr<ReaderObject> dyingReader;
    {
        const std::lock_guard guard(m_readersMutex);
        if (auto readerIt = m_readers.find(readerPath); readerIt != m_readers.end()) {
            dyingReader = std::move(readerIt->second);
            m_readers.erase(readerIt);
        }
    }
    if (dyingReader) {
        // Drain any in-flight / queued ops bound to this reader BEFORE the
        // ReaderObject destructs. Queued ops finish with errorCode CardRemoved;
        // the worker thread for the reader stops + is released so the next insert
        // spins a fresh worker. removeReader + ~ReaderObject (unregisterAdaptor
        // takes the sd-bus lock) run OUTSIDE m_readersMutex; the map entry is
        // already gone, so a concurrent read sees no reader.
        m_core.operationManager().removeReader(id);
        dyingReader.reset();
        log::infof("unexported reader {}", readerPath);
        return;
    }
    const std::string cardPath = agentObjectPath("card", id);
    // An exported card may still be resolving (in m_pendingCards as well as
    // m_cards) or resolved (in m_cards only). Handle both under m_cardsMutex
    // (mutually exclusive with the loop-thread applyCardResolution claim):
    //   * Pending: erase from m_pendingCards so a resolve that lands later finds
    //     nothing and is dropped (applyCardResolution's pending check).
    //   * Exported: move the co-owning share out, erase the map entry, then drop
    //     the share OUTSIDE the lock. ~CardObject emits InterfacesRemoved and runs
    //     unregisterAdaptor (bus lock), which we keep off the m_cardsMutex
    //     critical section. Dropping the share here frees the object ONLY if no
    //     other owner exists: a concurrent loop-thread applyCardTypeUpdate or
    //     applyCardResolution that copied the share keeps it alive until its
    //     update completes and then runs ~CardObject itself, so this
    //     monitor-thread erase never pulls the object out from under it.
    std::shared_ptr<CardObject> dyingCard;
    bool wasCard = false;
    {
        std::lock_guard lock(m_cardsMutex);
        if (auto pit = m_pendingCards.find(cardPath); pit != m_pendingCards.end()) {
            m_pendingCards.erase(pit);
            wasCard = true;
        }
        if (auto it = m_cards.find(cardPath); it != m_cards.end()) {
            dyingCard = std::move(it->second);
            m_cards.erase(it);
            wasCard = true;
        }
    }
    if (dyingCard) {
        dyingCard.reset(); // drop this owner off-lock; last ref runs ~CardObject
    }
    if (wasCard) {
        log::infof("unexported card {}", cardPath);
    }
}

} // namespace LibreSCRS::Agent
