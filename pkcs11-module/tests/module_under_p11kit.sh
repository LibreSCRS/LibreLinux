#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# SPDX-FileCopyrightText: 2026 hirashix0
#
# The module the way a p11-kit application meets it: through the declaration
# this build ships and through p11-kit's proxy module, in processes whose global
# scope already holds another exporter of C_GetFunctionList (libp11-kit itself).
# A module that cannot initialize there is dropped without a word (the
# declaration says critical: no), so what is asserted is the token.
#
# Args: $1 FakeAgentMain  $2 module  $3 the built librescrs-agent.module  $4 p11-kit's proxy module
set -euo pipefail

FAKE_AGENT="$1"
MODULE="$2"
DECLARATION="$3"
PROXY="${4:-}"

# p11-kit reads no user declarations at all for root (measured on 0.26.6), and
# the declaration is what this test asserts. As root (a CI container), run the
# whole test again as nobody, on its own isolated bus.
if [[ "$(id -u)" -eq 0 ]]; then
    if ! command -v setpriv >/dev/null 2>&1; then
        echo "running as root without setpriv; p11-kit reads no user declarations for root; skipping" >&2
        exit 77
    fi
    BUS_CONF="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../ci" && pwd)/dbus-session-isolated.conf"
    exec env HOME=/tmp setpriv --reuid=nobody --regid=nobody --clear-groups \
        dbus-run-session --config-file="${BUS_CONF}" -- bash "${BASH_SOURCE[0]}" "$@"
fi

for tool in p11-kit pkcs11-tool; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "${tool} not found; skipping the p11-kit run" >&2
        exit 77
    fi
done
if [[ -z "${PROXY}" || ! -e "${PROXY}" ]]; then
    echo "p11-kit's proxy module not found; skipping the p11-kit run" >&2
    exit 77
fi
# Stock tools cannot dlopen an ASan-instrumented module (ASan must come first).
if command -v ldd >/dev/null 2>&1 && ldd "${MODULE}" 2>/dev/null | grep -qiE 'libasan|libclang_rt\.asan'; then
    echo "module is ASan-instrumented; stock p11-kit tools cannot dlopen it; skipping" >&2
    exit 77
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/lp11-p11kit.XXXXXX")"
OUT="${WORK}/agent.out"
"${FAKE_AGENT}" 1 None >"${OUT}" &
FAKE_PID=$!
cleanup() {
    kill "${FAKE_PID}" 2>/dev/null || true
    wait "${FAKE_PID}" 2>/dev/null || true
    rm -rf "${WORK}"
}
trap cleanup EXIT

ready=0
for _ in $(seq 1 50); do
    if grep -q '^READY$' "${OUT}"; then ready=1; break; fi
    sleep 0.1
done
if [[ "${ready}" -ne 1 ]]; then
    echo "the agent double never reported READY" >&2
    exit 1
fi

# The shipped declaration, pointed at the module this tree built. p11-kit reads
# a user's declarations from here, so the user's real ones stay out of the run.
mkdir -p "${WORK}/config/pkcs11/modules"
sed "s|^module:.*|module: ${MODULE}|" "${DECLARATION}" >"${WORK}/config/pkcs11/modules/librescrs-agent.module"
if ! grep -qx "module: ${MODULE}" "${WORK}/config/pkcs11/modules/librescrs-agent.module"; then
    echo "the declaration has no module: line to point at the built module" >&2
    exit 1
fi
export XDG_CONFIG_HOME="${WORK}/config"
# p11-kit loads the system's other modules too, and one that talks to PC/SC
# would open whatever card is in a reader. Nothing listens here, so it finds
# no reader.
export PCSCLITE_CSOCK_NAME="${WORK}/no-pcscd.comm"

LISTED="$(p11-kit list-modules 2>&1 || true)"
OURS="$(sed -n '/^module: librescrs-agent$/,/^module: /p' <<<"${LISTED}")"
if ! grep -q 'token: FakeReader' <<<"${OURS}"; then
    echo "p11-kit list-modules does not show the module's token:" >&2
    echo "${LISTED}" >&2
    exit 1
fi

VIA_PROXY="$(pkcs11-tool --module "${PROXY}" -L 2>&1 || true)"
if ! grep -q 'FakeReader' <<<"${VIA_PROXY}"; then
    echo "the token is not visible through p11-kit's proxy module:" >&2
    echo "${VIA_PROXY}" >&2
    exit 1
fi
echo "P11KIT-OK"
