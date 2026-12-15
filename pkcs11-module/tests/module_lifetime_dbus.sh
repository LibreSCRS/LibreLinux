#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# SPDX-FileCopyrightText: 2026 hirashix0
#
# Drives the lifetime probe against the real module with the agent double on
# the session bus as the card backend: a loader that calls the module from its
# own exit handler, exits while a call is in flight, forks, finalizes beside a
# child it forked, or counts what the module registers to run at exit. The
# probe is built in this tree, so unlike the pkcs11-tool run this one has no
# reason to skip under a sanitizer.
#
# Args: $1 FakeAgentMain  $2 module  $3 probe  $4.. the probe's mode and its argument
# Env:  LIBRESCRS_PROBE_AGENT_LOG is set here for the probe: the double's stdout
set -euo pipefail

FAKE_AGENT="$1"
MODULE="$2"
PROBE="$3"
shift 3

OUT="$(mktemp "${TMPDIR:-/tmp}/lp11-life.XXXXXX")"
# Where the double says which connections have left the bus (fork-finalize).
export LIBRESCRS_PROBE_AGENT_LOG="${OUT}"

# The double answers a signature late, so the probe can be caught mid-call.
"${FAKE_AGENT}" 1 None 2500 >"${OUT}" &
FAKE_PID=$!
cleanup() {
    # Killed outright: no check here waits for the double to wind down.
    kill -KILL "${FAKE_PID}" 2>/dev/null || true
    wait "${FAKE_PID}" 2>/dev/null || true
    rm -f "${OUT}"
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

rc=0
RESULT="$("${PROBE}" "${MODULE}" "$@")" || rc=$?
echo "${RESULT}"
if [[ "${rc}" -eq 77 ]]; then
    exit 77 # the probe says why on stderr
fi
if [[ "${rc}" -ne 0 ]]; then
    echo "probe $*: exit status ${rc}" >&2
    exit 1
fi
# The status alone is not the verdict: a probe whose late calls never ran exits 0 too.
if ! grep -q '^PROBE-OK$' <<<"${RESULT}"; then
    echo "probe $*: exited 0 without reaching its last check" >&2
    exit 1
fi
