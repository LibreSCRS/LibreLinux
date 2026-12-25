<!--
SPDX-License-Identifier: LGPL-2.1-or-later
SPDX-FileCopyrightText: 2026 hirashix0
-->

# Manual real-card smoke — the PKCS#11 agent-proxy module

This is the **manual** verification procedure for the agent-proxy PKCS#11
module (`librescrs-pkcs11-agent.so`) against **real cards** and **real
consumers** (Firefox, Thunderbird, OpenSSH, `pkcs11-tool`). The automated suite
(`ctest`) covers the C_* ABI, the security properties and the RPC plumbing
against a fake card backend; this document covers the things that need a
physical reader + a card + a desktop app, and **records the empirical outcomes**
of exercising the module against real hardware.

> **No PINs in this document, ever.** The module advertises
> `CKF_PROTECTED_AUTHENTICATION_PATH`: the **agent prompter** is the only PIN/CAN
> sink, and any PIN an app passes to `C_Login` is ignored and never put on the
> wire. You type the PIN/CAN into the prompter when it appears. A wrong **signing
> PIN** decrements an irreversible on-card counter — if the prompter rejects a
> PIN, **stop** and recheck before retrying (the agent does not retry for you).
> The dialog's heading says what the PIN is for, and the dialog names the PIN
> it takes, the key, the card and the reader, and the attempts left; it warns
> when one attempt is left. When no PIN can help — the PIN is blocked, must be
> changed first or is still in its transport state, or the key is not active —
> the prompter shows a notice with no entry field instead: close it, do not
> look for a PIN to type.

## Architecture recap (what you are testing)

```
app (Firefox / Thunderbird / ssh / pkcs11-tool)
  └─ dlopen(librescrs-pkcs11-agent.so)        ← in-process
       └─ D-Bus (session bus)
            └─ librescrs-agent                  ← the single card owner + policy
                 ├─ prompter (PIN/CAN)          ← CKF_PROTECTED_AUTHENTICATION_PATH
                 └─ PC/SC → card
```

The module holds **no card connection and no secret**; every crypto op runs
on-card inside the agent.

## 0. Prerequisites

- A working dogfood install (see `docs/dogfooding.md`): a **running**
  `librescrs-agent` (`systemctl --user status librescrs-agent`) and a prompter,
  plus PC/SC (`systemctl status pcscd`) and a reader.
- A card. **PKS** (Serbian qualified-signature card, contact, PIN) signs +
  decrypts (DigestInfo `CKM_RSA_PKCS`). **NAM** (ID card over PACE) signs the
  whole message (`CKM_SHA256_RSA_PKCS`) — see §6.

## 1. Install + register the module with p11-kit

A system (package) install drops the files in the right places automatically:

| File | Destination (system install) | Destination (`-DLIBRELINUX_USER_INSTALL=ON`) |
| --- | --- | --- |
| `librescrs-pkcs11-agent.so` | `pkg-config p11-kit-1 --variable p11_module_path` (`/usr/lib/pkcs11`) | `${CMAKE_INSTALL_PREFIX}/lib/pkcs11` |
| `librescrs-agent.module` | `pkg-config p11-kit-1 --variable p11_module_configs` (`/usr/share/p11-kit/modules`) | `${XDG_CONFIG_HOME:-$HOME/.config}/pkcs11/modules` |

p11-kit reads exactly three directories, in ascending precedence:
`/usr/share/p11-kit/modules`, `/etc/pkcs11/modules` and
`$XDG_CONFIG_HOME/pkcs11/modules`. Anywhere else the declaration is installed,
correct and completely inert — the library loads for anyone who names it
directly, and p11-kit never lists it.

For a throwaway VM/container test from a user-prefix build, copy them in:

```bash
sudo install -Dm644 build/pkcs11-module/librescrs-pkcs11-agent.so \
    /usr/lib/pkcs11/librescrs-pkcs11-agent.so
sudo install -Dm644 build/pkcs11-module/librescrs-agent.module \
    /usr/share/p11-kit/modules/librescrs-agent.module
```

Without root — the per-user arrangement `cmake --install` produces on its own:

```bash
install -Dm755 build/pkcs11-module/librescrs-pkcs11-agent.so \
    "$HOME/.local/lib/pkcs11/librescrs-pkcs11-agent.so"
install -Dm644 build/pkcs11-module/librescrs-agent.module \
    "${XDG_CONFIG_HOME:-$HOME/.config}/pkcs11/modules/librescrs-agent.module"
```

A per-user build writes an **absolute** `module:` line, because a bare name is
resolved against p11-kit's own module directory rather than the install prefix.

If this host ever registered the middleware's direct PKCS#11 module by hand —
the published archive's instructions told you to — remove it, or the card
offers two providers with two different PIN-entry models:

```bash
rm ~/.config/pkcs11/modules/librescrs.module
```

## 2. Confirm the module loads + advertises the protected auth path

```bash
# Standalone, no NSS wiring needed:
pkcs11-tool --module /usr/lib/pkcs11/librescrs-pkcs11-agent.so -T
# Through p11-kit's proxy (once the .module is installed):
p11-kit list-modules | grep -A6 librescrs
```

**Expected:** a token is listed; the token flags include **`PIN pad present`**
(that is how `pkcs11-tool` renders `CKF_PROTECTED_AUTHENTICATION_PATH`) and
**`login required`**; the slot reflects the inserted reader. Then:

```bash
pkcs11-tool --module /usr/lib/pkcs11/librescrs-pkcs11-agent.so -O   # objects
```

**Expected:** a `Private Key Object` and a `Certificate Object` per signing cert
on the card.

## 3. Firefox — TLS client-auth (PKS)

NSS auto-discovers p11-kit modules where the distro wires `p11-kit-proxy` into
NSS. Where it does not, register the module:

- GUI: *Settings → Privacy & Security → Security Devices → Load* →
  `/usr/lib/pkcs11/librescrs-pkcs11-agent.so`; **or**
- CLI fallback:
  ```bash
  modutil -dbdir sql:$HOME/.pki/nssdb -add librescrs \
      -libfile /usr/lib/pkcs11/librescrs-pkcs11-agent.so
  ```

Browse to a TLS server that **requests a client certificate** (any mTLS test
endpoint). **Expected:** Firefox offers the card cert; on selection the **agent
prompter** appears once to collect the PIN, naming the key of the certificate
you picked; the handshake completes. Reload /
issue several requests — confirm **no re-prompt storm** (the lease covers
repeated signs within its idle window).

## 4. Thunderbird — S/MIME decrypt (PKS)

Load the same module in Thunderbird (*Settings → Privacy & Security → Security
Devices → Load*, or shared NSS db). Open an S/MIME message **encrypted to the
card cert**. **Expected:** the prompter collects the PIN once; the message body
decrypts (`C_Decrypt(CKM_RSA_PKCS)` → agent `Decrypt`).

## 5. OpenSSH — `PKCS11Provider`

```bash
ssh -I /usr/lib/pkcs11/librescrs-pkcs11-agent.so user@host
# or, persistently, in ~/.ssh/config:
#   PKCS11Provider /usr/lib/pkcs11/librescrs-pkcs11-agent.so
```

**Expected:** the prompter collects the PIN; auth succeeds. Leave the connection
idle past the lease idle-timeout, then trigger another op (e.g. a new session) —
confirm it **re-logins** (re-prompts) rather than hard-failing.

## 6. NAM — an RSA key behind PACE

What a token offers follows from its keys, never from how the card is read: PACE
opens the channel to the card and says nothing of the key. `pkcs11-tool -M` shows
**both** `CKM_RSA_PKCS` (the caller's complete block) and `CKM_SHA256_RSA_PKCS`
(the message, hashed on the way to the card) for every slot with an RSA key that
signs, on a contact and on a contactless reader alike.

Which of the two forms a card takes is known only to the card. A **NAM** (IAS-ECC
SSCD) takes the message: `CKM_SHA256_RSA_PKCS` signs, and `CKM_RSA_PKCS` is
refused by the card, **after** the PIN prompt. Use the message form for it.

`CKA_DECRYPT` follows the key's own record and the certificate's key usage: a key
whose card does not decipher with it, or whose certificate has neither
`keyEncipherment` nor `dataEncipherment`, carries no `CKA_DECRYPT`, and
`C_DecryptInit` refuses it before any PIN.

As always, the agent prompter is the only PIN sink
(`CKF_PROTECTED_AUTHENTICATION_PATH`): never feed a placeholder PIN through the
module — a wrong signing PIN risks an irreversible NAM lockout.

## 7. RSA-PSS — the mechanism list, a signature, and TLS 1.3

The module offers `CKM_RSA_PKCS_PSS` on a token that holds an RSA key the agent
signs RSASSA-PSS with. Which keys those are is the agent's answer, taken from
the last read of the card, however that card is read. The input is always a
**digest the caller computed**; the combined mechanisms that hash the message
(`CKM_SHA256_RSA_PKCS_PSS` and its siblings) are not offered.

**The mechanism list.** With a card whose key signs RSA-PSS in the reader:

```bash
pkcs11-tool --module /usr/lib/pkcs11/librescrs-pkcs11-agent.so -M
```

**Expected:** `RSA-PKCS-PSS` is listed for that slot, with `sign` and `hw`, next
to `RSA-PKCS`; it is absent for a slot whose card has no such key. Run the
command ten times, taking the card out and putting it back in between: the
line must be there **every** time. A line that comes and goes means the module
took "the agent does not know yet" for an answer.

**A signature, checked strictly.** Sign a SHA-256 digest and verify it with
`openssl`, pinning the salt length to the digest's:

```bash
M=/usr/lib/pkcs11/librescrs-pkcs11-agent.so
pkcs11-tool --module "$M" --read-object --type cert --id <id> -o cert.der
openssl x509 -inform DER -in cert.der -pubkey -noout > pub.pem
printf 'pkcs11-smoke' > msg.bin
openssl dgst -sha256 -binary msg.bin > digest.bin

pkcs11-tool --module "$M" --login --sign --id <id> \
    -m RSA-PKCS-PSS --hash-algorithm SHA256 --mgf MGF1-SHA256 --salt-len -1 \
    -i digest.bin -o sig.bin

openssl pkeyutl -verify -pubin -inkey pub.pem -in digest.bin -sigfile sig.bin \
    -pkeyopt digest:sha256 -pkeyopt rsa_padding_mode:pss \
    -pkeyopt rsa_pss_saltlen:digest -pkeyopt rsa_mgf1_md:sha256
```

`--salt-len -1` is `pkcs11-tool`'s spelling of "as long as the digest". The
token has a protected authentication path, so `--login` makes `pkcs11-tool`
log in without asking for a PIN itself: the **agent prompter** asks, once.
**Expected:** `Signature Verified Successfully`. Then the control that shows
the check reads the salt: the same `openssl` command with `rsa_pss_saltlen:0`
must **fail**. Repeat with `SHA384` / `MGF1-SHA384` and `SHA512` /
`MGF1-SHA512` (a digest of the matching hash, and the matching `digest:` and
`rsa_mgf1_md:` each time).

The module takes exactly those three parameter sets. Anything else — another
hash, a salt of another length, an MGF over a different hash — is refused with
`CKR_MECHANISM_PARAM_INVALID` before the agent is asked and before any PIN
prompt; try `--salt-len 0` to see it.

**Firefox over TLS 1.3.** TLS 1.3 has no PKCS#1 v1.5 client signature, so a
client certificate with an RSA key is usable there only through RSA-PSS. Start
a test server that insists on TLS 1.3 and asks for a client certificate, and
watch **its** output:

```bash
openssl s_server -accept 4433 -tls1_3 -naccept 1 -Verify 1 \
    -cert server.pem -key server.key -CAfile issuer.pem
```

`issuer.pem` is the issuer of the card's certificate. There is no `-www`: the
evidence is what the server prints about the handshake, and the page never has
to load. Open `https://localhost:4433/` in Firefox with the module loaded (the
Firefox section above) and pick the card's certificate. **Expected:** the
prompter asks for the PIN once, the handshake completes, and the server prints
the client certificate and a line `Peer signature type: rsa_pss_rsae_sha256`
(or `…_sha384` / `…_sha512`). Read it on the **server's** output: the client's own
output has a line of the same shape that describes the server's signature. If
Firefox never offers the card's certificate for this server while it does for
a TLS 1.2 one, the token is not offering `RSA-PKCS-PSS`: go back to the
mechanism list. A green `pkcs11-tool` run above does not stand in for this
step; NSS reads the token its own way.

**Result:** ___ (mechanism listed 10/10; three hashes verified, zero-salt
control rejected; Firefox TLS 1.3 signature type) — date, card.

## 8. Recorded HW-empirical items (fill in on a real run)

Two questions could not be answered from the man pages / fake-agent suite and
must be settled on hardware. **Record the verified answers in the knowledge-repo
close-out note** (and, if they change behaviour, get owner sign-off):

1. **Lease vs PIN persistence.** Does **one** prompter PIN-verify at `C_Login`
   cover **many** subsequent `SignRaw`/`Decrypt` ops within the held agent
   session (i.e. the card keeps the VERIFY state for the channel lifetime), or
   does each card op re-require the PIN (forcing the lease to cache the PIN to
   avoid a prompt storm)?
   - **Why it matters:** if the card drops VERIFY per op, the current "Login =
     consent, lease = grant, never cache the PIN" model would re-prompt on every
     sign. The design explicitly does **not** cache PINs, so a per-op-VERIFY card
     needs an owner decision (accept the re-prompts vs add bounded PIN caching).
   - **How to test:** in §3 (Firefox) or §5 (ssh), do several signs inside the
     idle window and count prompter appearances. **One** prompt = lease model is
     correct as-is. **Per-op** prompts = escalate to owner.
   - **Result:** ___ (one prompt covers N signs / re-prompts per op) — date, card.

2. **CAN-prompt-on-enumerate (NAM).** Does cert **enumeration** of a NAM card
   (`C_GetSlotList`/`FindObjects`, e.g. when Firefox lists devices) trigger a
   **CAN** prompt — because reading the cert needs the PACE channel — and is
   that acceptable / cached for the session?
   - **Why it matters:** an enumerate-time CAN prompt on every device-list scan
     would be a poor UX; if the agent caches the PACE channel per card, the CAN
     is asked once.
   - **How to test:** insert a NAM card, open Firefox *Security Devices* (or run
     `pkcs11-tool -O`) twice; observe whether the CAN prompt appears each time.
   - **Result:** ___ (no prompt / once-cached / every enumerate) — date, card.

Also record, while you are on hardware:

- which `SC_ALGORITHM_RSA_PAD_*` decipher flag the PKS card accepted for
  `C_Decrypt` (relevant to the LM decipher seam);
- whether NSS auto-discovered the module on your distro or needed `modutil`.
