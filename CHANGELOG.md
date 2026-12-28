# LibreLinux Changelog

Notable user-visible changes per release. Format follows
[Keep a Changelog](https://keepachangelog.com/) loosely.

## [Unreleased] — 5.0.0

### Added

- **A refused B-LT or B-LTA signature says why.** `Operation1.Finished` ends
  with `RevocationUnavailable` (22) when the signer's certificate is revoked or
  its status could not be obtained, `TsaRevocationUnavailable` (23) when the
  same holds for the time-stamping service, and `ChainIncomplete` (14) when no
  Trusted List that could be loaded names the signer's issuer, instead of
  `SigningEngineError`.

- **The PIN prompt names a qualified electronic signature.** A signature with
  a key whose certificate is qualified for electronic signatures reads
  "Qualified electronic signature" (Serbian Cyrillic and Latin translated)
  instead of the generic token operation.

- **A card's identity is read in the background once it is shown.** When a
  card that carries identity data and needs no secret before reading (no CAN,
  no MRZ) appears, the agent reads it once the reader is idle, so the first
  request for it is answered from the cache. It never prompts; a request that
  arrives while it runs waits for at most that one read.
- **Sleep, screen lock and switching users end card access the way they do on
  macOS.** The agent follows systemd-logind: before the machine sleeps, and when
  your session stops being the active one, it forgets cached CANs and MRZs,
  closes every reader's session and ends every PKCS#11 login; when the screen
  locks, it ends the PKCS#11 logins, so the next signature asks for the PIN
  again.
- **The agent tells its clients when card access stops and when it resumes.**
  The root object sends `Manager1.Quiesced(reason)` for each of the above and
  `Manager1.Resumed(reason)` when that reason ends: the wake, the screen
  unlocking (the session's `LockedHint` going false) and your session becoming
  the active one again. `Resumed` follows only a `Quiesced` that was sent.
  Clients treat the agent as unavailable until every reason has ended, so an
  operation in flight when the screen locks now fails as it does on macOS.
  A screen locker that never sets `LockedHint` sends no end, and clients wait
  for their next retry.

- **`Reader1.Model` and `Reader1.Interface`:** a reader's short model name and
  which interface of a dual-interface unit it is (`contact`, `contactless` or
  `unknown`). Every client shows the same label without parsing the PC/SC name,
  and a `PropertiesChanged` follows when another reader plugged in beside it
  changes the label.

- **`Pkcs11_1.LoginState`:** whether a PKCS#11 client's login on the card in a
  reader still holds, asked without extending it. The PKCS#11 module asks it
  (with a two-second deadline) so that Firefox sees a login the agent has ended
  as one, and asks for the PIN again instead of failing the TLS handshake.

- **RSA-PSS signatures through the PKCS#11 module.** The PKCS#11 module
  offers `CKM_RSA_PKCS_PSS` for exactly the keys whose record in the card's
  certificate listing says the agent signs RSASSA-PSS with them
  (`can_sign_pss`), which is what a TLS 1.3 client such as Firefox signs with.
  `Pkcs11_1.SignRaw` takes the mechanisms `rsa-pss-sha256`, `rsa-pss-sha384`
  and `rsa-pss-sha512`.

- **The agent and the PKCS#11 module name keys by their identity on D-Bus.**
  A key's identity is the SHA-256 of its canonical SubjectPublicKeyInfo, 32
  bytes.
  - `Operation.Certificates1.Result` and `GetResult` answer each
    certificate's pairing and the identity of the key it offers
    (`a(sba{sa{s(ssv)}}uasasubaysubsay)`, an empty `ay` naming no key), and a
    second argument, `keys aa{sv}`: one record per key of the card.
  - `Pkcs11_1.PublicKey`, `EcPublicKey`, `SignRaw`, `Decrypt` and `Derive`
    take `ay keyIdentity`; any other length than 32 bytes is
    `Error.InvalidRequest`, before the card is read. `CertDer` keeps its
    `certId`.
  - `Credentials1.ActivateSigningKey` takes `ay keyIdentity`, and the
    `activateKey` option of `Credentials1.ManagePin` is a key identity (`ay`)
    that must be one of the keys the addressed PIN protects; the former
    boolean is `Error.InvalidRequest`. A PIN record names the keys it protects
    (`protects aay`) and the PIN that unblocks it (`unblocked_by`), and a PIN
    operation's result can carry the state the PIN is left in
    (`pin_state_after`).
  - The PKCS#11 module reads the key records: it asks for a key by its
    identity, caches public keys by it, and refuses to sign with a key that
    waits for an activation the agent cannot give it, before any PIN is asked
    for. A listing that breaks the records' rules is refused whole and asked
    for again, as the socket transport refuses it.
  - The prompters answer `ShowNotice`, behind the same caller check as every
    other method.

- **The PIN prompt names the PIN, the key and the card, and a notice appears
  when no PIN can help.** The agent speaks version 3 of the prompter protocol:
  every PIN request says what it is for and carries the role, identity and
  label of the secret it asks for, the card and key it concerns, the attempts
  left, and for an unblock the PIN it unblocks and what the unblock costs. The
  agent refuses a prompter that speaks an older version.
  - The KDE prompter composes the heading from the purpose and the PIN's role,
    in place of the bare "Enter PIN", and names the secret, the key, the card,
    the reader and the attempts left; it warns in the same dialog when one
    attempt is left. A change, activation or unblock says that it changes the
    card permanently, an unblock names the PIN it restores, and a PIN
    activation says whether the key is activated with it. A request without a
    purpose the prompter knows, or one that does not fit the form, is answered
    `error` and opens no window.
  - The change form can offer an explicit choice to keep the existing PIN; only
    that choice answers `ok_no_new`, and only to a request that allowed it.
  - `ShowNotice` shows a notice, a dialog with no entry field, when the PIN is
    blocked, must be changed first or is still in its transport state, or the
    key is not active: one sentence per case and per way of recovering a
    blocked PIN, and the card's own guidance.
  - The new texts are translated into Serbian, Cyrillic and Latin.
  - The headless test prompter answers only a request for the user PIN it is
    configured for, and cancels every other request and every notice.

- **Every release carries a source tarball this project built.** Not the
  archive GitHub generates for a tag, which omits every submodule tree and
  whose bytes are not ours to assert: the published tarball is a function of
  the commit — every member carries the commit's own timestamp, owner `0/0` and
  a mode no umask can widen — so anyone who rebuilds it gets the same bytes
  back, up to the gzip implementation, and can check them against the signed
  `SHA256SUMS`. It is named so that one file can serve as the `.orig` for
  `dpkg-source`.

- **The Arch recipe builds the signed release tag.** Its one source is this
  repository's git tag, and makepkg refuses it unless the tag is signed by the
  LibreSCRS release key the recipe names — the key in `KEYS`. There is no
  checksum left to fill in after the release.

- **Every release is checksummed, signed and accounted for.** Beside the
  packages and the source tarball it carries `SHA256SUMS`, a cosign bundle for
  every file, a build provenance attestation, and `sbom.cdx.json`, a CycloneDX
  bill of materials naming what the agent binary bundles: the agent core it
  links statically and the QCBOR codec compiled into it, each by commit.

- **The agent and the prompter ship as distribution packages.** `deb` for
  Debian 13 and Ubuntu 26.04 LTS, `rpm` for Fedora 43 and 44 and openSUSE
  Tumbleweed, each built in that distribution's own container and installed
  and checked in a clean one before it is published. The agent's files that
  have to land in root-owned system directories span a systemd unit
  (`librescrs-agent.service`), D-Bus service
  activation files, a D-Bus session policy, the D-Bus interface definitions, a
  polkit action and a p11-kit module registration — so no bundle format can
  deliver it, and a distribution package is the only shape it can take.

  **The prompter is a hard dependency, not a suggestion.** An agent with no
  prompter installs, activates over D-Bus, enumerates a card and then fails on
  the first PIN, because the interface it calls has no implementation. The only
  prompter today is built on KF6, so a GNOME or XFCE machine installs KF6::I18n
  and KF6::CoreAddons along with it. That is why Ubuntu 26.04 LTS is the Ubuntu
  target: 24.04 LTS has no KF6 at all.

  **Nothing enables anything.** The unit is D-Bus activated, so the first call
  starts it whether or not it is enabled. Neither packaging system writes a
  preset or a wants symlink of ours, and no maintainer script is hand-written —
  which is also why none of them can touch `~/.config/librescrs` on removal.
  Configuration, cached data, a symlink from your own `systemctl --user enable`
  and an NSS profile entry you added yourself all survive uninstallation, on
  purpose.


First public release of the Linux host for the LibreSCRS smart-card
ecosystem. It ships two components: the per-user **LibreSCRS Agent**
and its secure PIN/CAN entry prompter, plus a client PKCS#11 module.

### Added

- **The agent proxy is the only registered PKCS#11 provider.** The middleware
  no longer registers a PKCS#11 module of its own, so one card offers one
  provider and one PIN-entry model. If a host still carries a hand-made
  registration of the direct module — installed from a published archive,
  following instructions that release shipped — no package manager will remove
  it. Remove it by hand:

  ```
  rm ~/.config/pkcs11/modules/librescrs.module
  ```

- **Per-user smart-card agent (`librescrs-agent`).** A headless,
  Qt-free D-Bus session service that is the single owner of the card
  and its secrets. It claims `org.librescrs.Agent` on the session bus
  and exposes the live reader/card tree over the standard D-Bus
  `ObjectManager` interface, so desktop clients see readers appearing
  and cards being inserted or removed in real time.
- **Card reading.** Identity, photo and certificate reads for Serbian
  eID, vehicle and health cards, plus generic ICAO eMRTD and PKCS#15
  tokens. Card credentials (CAN / MRZ / PIN) are collected through the
  prompter as each card requires them.
- **AdES signing.** Baseline profiles from B-B through B-T
  (timestamped), B-LT and B-LTA (long-term / archival validation
  material), with the signing PIN gathered securely by the prompter.
- **PKCS#11 client module (`librescrs-pkcs11-agent`).** Standard
  PKCS#11 applications reach the card through this module, which
  forwards operations to the agent rather than touching the card
  directly. It performs no cryptography itself: it offers a raw RSA
  sign / decrypt surface with per-operation re-authorization, and
  supports cards that compute the digest on-card.
- **Card PIN and key management.** The agent exposes a session-bus
  surface for listing a card's credentials with their state and
  changing a card PIN, with the required PIN(s) collected securely
  through the prompter and each request gated through **polkit** just
  like signing. The same surface additionally exposes PIN unblocking
  and signing-key activation for cards and plugins that support them;
  on the hardware supported in this release those requests return an
  "unsupported" result.
- **Secure entry prompter (`librescrs-pinentry-kde`).** A separate
  KDE-styled component for PIN / CAN / MRZ entry and PIN changes (with a
  dedicated current / new / confirm dialog), kept isolated from the
  headless agent and called over a private session-bus interface.
- **Security hardening.** Client authorization is gated through
  **polkit**; when polkit is unreachable, a built-in fallback keeps
  polkit's default-allow decision for the operational actions (sign,
  PKCS#11 login, configuration, credential management — the PIN
  remains the consent gate) and fails closed on the trust-elevation
  tier and on unknown actions.
  Secrets travel between components as **sealed in-memory buffers**
  and are never written to disk or logs. The daemon runs under a
  **strict systemd sandbox**, and outbound network access
  (timestamping, trusted lists, revocation) is filtered by an
  SSRF guard backed by a best-effort egress allowlist. The agent
  rate-limits signing and card-use requests to cap abuse under the
  default-allow posture.
- **Country-signing trust anchors.** The agent installs the CSCA
  certificates an electronic passport's signature is checked against,
  from signed ICAO master lists a person supplies. It takes both shapes
  a reader can arrive with: one published master list, or the directory
  export the ICAO Public Key Directory serves, which carries a
  separately signed list for every publishing country — installed in one
  action, with one authorization. The file is handed over as an open
  descriptor, so nothing is read from a path the agent was merely told
  about, and the request is gated through **polkit** on the
  trust-elevation tier, like the trusted lists it sits beside.

  Every list is verified against its own signer and the anchors kept are
  the union of the ones that survived; a list that does not verify is
  refused on its own without costing the rest. A publisher's later list
  must be strictly newer than the one already taken from that publisher,
  so a rollback to withdrawn anchors is refused. What the agent holds is
  readable over the session bus — how many anchors, how many issuing
  countries, and whether every publisher behind them was established —
  and is deliberately silent where a collection has no single answer to
  give.
- **Client-facing error contract.** Every operation reports a stable,
  documented phase / status / error-code over D-Bus, with both an
  i18n message key and a fallback string, and a recovery path for
  clients that miss the completion signal.
- **Arch Linux packaging.** Release-shaped split packages
  `librescrs-agent` and `librescrs-pinentry-kde`, wiring the systemd
  user service, D-Bus service files, polkit actions and the PKCS#11
  module.

### Changed

- **The PKCS#11 module lists every certificate on the card.** A certificate
  whose key the module cannot serve -- a CA certificate, which offers no key,
  one the agent could not match to a key, an RSA-PSS key, a key of no known
  size -- used to be left out. It is now a `CKO_CERTIFICATE` on its own, with
  no private key, and it does not name the token. Two certificates of one key
  give one key pair, which may do what either certificate lets it. An
  application that signs through NSS now finds the issuing CA certificate on
  the token, so the signature's CMS carries the signer's certificate and its
  CA's where it carried the signer's alone.
- **The PKCS#11 module takes a key's rules from the key itself.** Whether the
  agent derives with a key (ECDH) and whether the card asks for the PIN before
  every use of it now come from the agent's record of the key, not from the
  entry of the certificate that names it, so two certificates of one key can
  no longer disagree about them.
- **A card is on the bus as soon as it is present.** The agent exports its
  `Card1` object the moment the card is inserted, with the new property
  `Resolution = "resolving"`, while it is still finding out which plugin
  serves the card: `Capabilities` is 0 and `PreReadAuthMethod` and `CardType`
  are `""`, meaning nothing yet. When that ends, one `PropertiesChanged`
  carries the card's `Capabilities`, `PreReadAuthMethod`, `CardType` (when
  known) and `Resolution = "resolved"`. Until then every `Card1` and
  `Credentials1` method is refused at entry with
  `Error.UnsupportedOnThisCard` and the message "the card is still being
  resolved". A client must follow `PropertiesChanged` or `Resolution` instead
  of judging the card from its `InterfacesAdded` snapshot. A card removed
  while it resolves leaves the bus at once. Earlier releases exported a card
  only once it was resolved.
  - A client from an earlier release shows such a card as unknown for as
    long as it resolves, up to a few seconds.
  - A PKCS#11 module from an earlier release takes the refused read as a
    card without certificates and keeps that until a reader or card changes.
    This release's module does not read a card that is still being resolved:
    its slot shows no key, and the next slot query asks again.

- **A certificate whose key on the card does not match it is no longer
  offered for signing.** The agent still lists it, with `pairing`
  `keyMismatch` as the reason, and the PKCS#11 module shows it without a
  private key: a signature made with the card's key would not verify against
  that certificate. Earlier releases offered such a certificate for signing.

- The PKCS#11 module reports each key's own `CKA_ID`, its type (RSA or EC)
  and size, offers EC keys with `CKM_ECDSA` and `CKM_ECDH1_DERIVE`, and holds
  derived secret keys as session objects. The agent's `Certificates1` result
  gained four trailing members (`ay keyId, s keyType, u keyBits, b canDerive`);
  `Pkcs11_1.SignRaw`/`Decrypt` take a mechanism; `Pkcs11_1.EcPublicKey` and
  `Pkcs11_1.Derive` are new; input refused before any PIN prompt is
  `Error.InvalidRequest`.

- **A PIN is managed and a key is used the same on both reader interfaces.**
  Over a contactless reader the agent now lists the state of a PIN and unblocks
  it, activates a transport PIN and a key, and offers those steps before a
  signature, as it does over a contact reader. The unblock is offered only for a
  PIN that is blocked and that its unblocking code can still unblock.

- **An RSA key offers the same mechanisms however its card is read.** The
  PKCS#11 module offers `CKM_RSA_PKCS` and `CKM_SHA256_RSA_PKCS` for every RSA
  key that signs, and decryption for one whose record says the card deciphers
  with it (`can_decipher`) and whose certificate allows it by its key usage,
  also on a card that asks for its CAN.

- **A prompt is waited for 15 minutes (it was 10)**, longer than the longest
  chain of dialogs one request can ask, which is now 12 minutes.

- The PKCS#11 module reports `CKA_ALWAYS_AUTHENTICATE` per key from the
  card; the agent's `Certificates1` result carries the card's per-operation
  consent rule as a trailing boolean.

- **Dual-interface readers: the contact slot is kept powered while a card
  sits in it.** A dual-interface card in the contact slot of a reader such as
  the OMNIKEY 5422 couples weakly to the reader's contactless coupler, so the
  contactless slot reported it as an endless insert/remove flap (reader LED
  never at rest, a full card probe per flap). The agent now keeps that contact
  slot's one session open while a card it serves is present. After 45 s idle
  the session is emptied of every secret — what the card plugins held for it,
  the cached PACE secrets, the secure channel — and kept only to hold the card
  powered; the next operation reuses it. No second connection is opened on a
  reader, so nothing lives longer in memory than it did. A card no plugin
  serves is not held.
  Consequence: a PC/SC client that asks for EXCLUSIVE access to that contact
  slot (GnuPG's scdaemon does by default) is refused while the card is
  present; SHARED clients, including OpenSC tools, are unaffected. On such a
  slot, and for cards whose PIN state is not bound to a secure channel, the
  card's own verified state now survives the 45 s idle window, so within a
  PKCS#11 login a signature after a longer pause no longer re-prompts before
  the login's own idle limit; that on-card state is visible to any other local
  shared PC/SC client while the card stays powered.

- **The agent signs without a PKCS#11 module.** A signature goes through the
  card plugin on the session the agent already holds for the reader, so the
  agent loads no module and `LIBRESCRS_PKCS11_MODULE` is read by nothing. The
  dogfood guard `e2e/check-dogfood-sign-module.sh` is gone with the module it
  checked; a systemd drop-in that still sets the variable can be deleted.

- **A card no plugin serves is opened once on insertion.** The probe that
  resolves a new card now tells a card it could not open from a card no
  plugin serves; only the first is asked about again, so a card that belongs
  to another application is no longer connected to, probed and released four
  times in a row.

### Fixed

- **The end-to-end sign proof and its prompt helper no longer send a PIN to
  the wrong key.** The sign proof now requires the certificate to be named (a
  full identity or a prefix that picks exactly one) and stops before any sign
  call when the name matches none, several, or a certificate that cannot
  sign, instead of taking the first. The helper that answers PIN prompts for
  these runs now answers by the PIN's identity: one variable per PIN (user,
  signature), each bound to that PIN's identity, and only for a request to
  use or change the PIN. It never sends a PUK. It cancels any other request
  and answers each PIN identity once per run, so a PIN the card rejected is
  not sent again.

- **A PKCS#11 object handle stays with its object, and is never given to
  another.** A handle was the object's place in the card's listing, so the
  same card listed in another order, or another card in the same reader, gave
  a handle an application held to a different object. A handle now names one
  object for as long as its token stays in the reader, across `C_Finalize`
  and `C_Initialize` too; a token that names no serial gets new handles on
  every refresh.

- **Taking a card out closes its PKCS#11 sessions.** Every call on such a
  session answers `CKR_SESSION_HANDLE_INVALID` from then on, as PKCS#11 has
  it for a removed token; so does another card seated in its place. Before, a
  session outlived its card and went on with the next one, so an application
  that keeps a session across a card change now has to open a new one.

- **No `CKA_ID` names two things an application would pair.** A loader such
  as NSS pairs a certificate with a key by `CKA_ID`. Two keys a card gives
  one iD of its own now get one the agent computes from each public key, and
  the PKCS#11 module exposes no two keys under one `CKA_ID`, and no
  certificate without a key under a key's `CKA_ID`.

- **A per-operation PIN confirmation no longer drops the PIN confirmations of
  the login.** `C_Login(CKU_CONTEXT_SPECIFIC)` asked the agent for a new
  lease each time, so signing with the signing key cost the confirmation of
  the user PIN. While the agent still holds the lease it is now kept; the
  agent still asks the PIN for every use of a key whose card requires it.

- **The PKCS#11 module no longer crashes an application when it exits, and
  finds the certificate it is asked for.** Listing certificates or signing with
  `pdfsig` ended in a crash as the application exited, and an application that
  looked a certificate up by its contents could be handed another one, and
  through it the wrong key. A forked child now starts with the module
  uninitialized: until its own `C_Initialize` every call answers
  `CKR_CRYPTOKI_NOT_INITIALIZED`, and it no longer shares the parent's
  connection to the agent.

- **An application that exits during a call to the PKCS#11 module waits for
  it.** If one thread is inside a call to the agent when the application
  exits, the module waits for the calls already under way instead of crashing:
  up to 30 seconds in total, whatever the calls are and however many. A call
  still running after that is left to finish on its own, and from then on
  the module answers as it does after any exit: `CKR_CRYPTOKI_NOT_INITIALIZED`
  from every supported function but `C_Initialize` (`CKR_FUNCTION_FAILED`) and
  `C_GetFunctionList`. The bound is on the module's own wait: an application
  that calls `C_Finalize` itself from an exit handler registered after
  `C_Initialize` waits as `C_Finalize` always has, without the module's 30 s
  bound. No call to the agent starts once the process is exiting: a
  signature, decryption, key agreement, login, or a slot or token query (the
  slot list, slot, token and mechanism information, opening a session) is
  refused with `CKR_CRYPTOKI_NOT_INITIALIZED`. A read of card data fails with
  `CKR_DEVICE_REMOVED` unless the module itself already holds the value: a
  certificate it has read is still served, but a public key is not, even one
  read before, and a search that has to read one fails the same way.
  Known limitation: a child process forked while its parent is exiting must
  leave with `_exit()` or `exec`. On glibc 2.41 and later `exit()` never
  returns in such a child, because the C library's exit lock is inherited
  locked; the module cannot undo that, and its wait at exit makes the window
  as long as that wait.

- **A PKCS#11 object search that cannot read an object fails instead of
  finding nothing.** When the agent or the card cannot be reached while a
  search is comparing a value that has to be read (a certificate's DER or
  names, a public key's modulus or point), `C_FindObjectsInit` returns the
  device or token error of that read (`CKR_DEVICE_ERROR`,
  `CKR_DEVICE_REMOVED`, `CKR_TOKEN_NOT_PRESENT`) and starts no search. An
  object that can never be read still matches nothing and does not stop the
  search.

- **A public key's attributes report an unreachable agent as a device
  error.** `C_GetAttributeValue` for `CKA_MODULUS`, `CKA_PUBLIC_EXPONENT` or
  `CKA_EC_POINT` answered `CKR_ATTRIBUTE_TYPE_INVALID` while the agent or the
  card could not be reached, as if the key had no such attribute. It now
  answers what a certificate's value does: `CKR_DEVICE_ERROR`,
  `CKR_DEVICE_REMOVED`, or `CKR_TOKEN_NOT_PRESENT` for a card the agent no
  longer knows.

- **A client that opens a card's identity while the agent is still reading it
  in the background now sees the data as it arrives.** It receives the groups
  read so far at once and the rest as they are read, instead of an empty screen
  until the whole read has finished.

- **Card access recovers after the system wakes.** The agent now hears that the
  system woke up and tells the core, which takes its card holds back on fresh
  connections; before, a reader's hold opened before sleep stayed dead after
  wake.

- **Prompts keep working after the agent package is upgraded.** A running
  agent whose binary a package upgrade replaced was refused by the prompter,
  so every PIN, CAN and MRZ prompt failed until the next login. The prompter
  now recognises it as the agent installed at the same path.

- **A prompter that was not reachable once is asked again.** If the first
  prompt of an agent's life found the prompter not running (not yet started,
  restarting, or slow to start), the agent decided the prompter was out of date
  and refused every later prompt until it was restarted. Only an answer from
  the prompter about its version is now remembered.

- **Every package depends on polkit.** Without polkitd the agent cannot ask
  whether a client may sign, change a PIN, log in over PKCS#11 or change a trust
  setting, so it refuses all of them; the Arch package only suggested polkit and
  the deb and rpm packages only recommended it.

- **The agent keeps working while a password dialog is open.** Changing a
  trust setting, importing country signing anchors, signing and
  changing a PIN all ask the system's authorization service first, and the
  agent used to wait for that answer: while a polkit password dialog stayed
  open, every other application's request and every progress or result signal
  of an operation already running waited with it. The answer is now awaited
  without holding anything else up.

- **The PKCS#11 module no longer stalls on a card whose certificates the agent
  already read.** The agent answers such a read at once, before the module had
  subscribed to its result, so the module waited 60 seconds -- holding every
  PKCS#11 call in the application -- and then showed the token without
  certificates or keys. It now recovers a finished read from the agent, and a
  read that failed on the way to the card is tried again on the next call
  instead of being kept until a card or reader changes. A read you ended
  yourself -- by closing the CAN window or letting it expire -- is not: the
  window does not come back on every token list until you pull the card. A
  read waiting for the CAN is given as long as the window stays open, and one
  that still runs out is cancelled, so its window closes.

- **Cancelling an operation stops it.** An application's request to cancel a
  read, a signature or a PIN change was accepted and then ignored: the
  operation ran on until its card call or prompt ended, kept the reader busy
  meanwhile, and left its CAN or PIN window open. It now ends at once and its
  window closes. Only the application that started an operation can cancel it.

- **Two cards seated at once now show up as two PKCS#11 tokens.** Every token
  the agent-proxy module reported was labelled "LibreSCRS Token" with an empty
  serial number, so a loader such as Firefox could not tell one from the
  other. The label is now the holder named by the card's signing certificate,
  or the reader's name for a card whose certificate names no holder; the
  serial number is the tail of the card's object path, which the agent mints
  per insertion.

- **A PKCS#11 slot is described by its reader's name**, not by the agent's
  object path for the reader (`/org/librescrs/Agent/reader/3`).
