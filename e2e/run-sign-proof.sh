#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# One-command through-the-agent sign proof: builds the client, runs it under the
# HW smoke harness (arms the PIN gate around EXACTLY ONE sign), and — on success
# — cryptographically verifies the detached CAdES artifact with openssl.
#
# Secrets are passed ONLY via env (LIBRESCRS_CAN / LIBRESCRS_TEST_SIGN_PIN),
# never on a command line. The client performs a single sign and never retries.
#
# LIBRESCRS_PROOF_LEVEL pins a signature level; left unset the request carries
# none, and the run proves which level the agent resolves on its own.
#
# The certificate is REQUIRED: a full identity or a unique prefix, as the first
# argument or LIBRESCRS_CERT_ID. A miss or an ambiguous prefix ends the run
# before any sign call. The sign PIN is answered only for the identity named
# in LIBRESCRS_TEST_SIGN_PIN_ID (the card's pin_id of the signing PIN; the
# prompter log shows the identity of a request it refused). To list the
# certificates first, with no PIN:
#   LIBRESCRS_DISCOVER_ONLY=1 LIBRESCRS_CAN=nnnnnn ./run-sign-proof.sh
#
#   Usage: LIBRESCRS_CAN=nnnnnn LIBRESCRS_TEST_SIGN_PIN=nnnnnn \
#          LIBRESCRS_TEST_SIGN_PIN_ID=<pin_id> \
#          ./run-sign-proof.sh <certificate-or-prefix>
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${LIBRESCRS_OUT_DIR:-/tmp/librescrs-e2e}"
ART="${OUT_DIR}/sign-cades.p7s"
DOC="${OUT_DIR}/sign-doc.txt"
export LIBRESCRS_OUT_DIR="$OUT_DIR"

# No certificate is pinned or defaulted here: a default would bake one
# operator's own card into the repository, and "the first one" can be the wrong
# key. The selector reaches the client through LIBRESCRS_CERT_ID.
CERT="${1:-}"
[[ -n "$CERT" ]] && export LIBRESCRS_CERT_ID="$CERT"
if [[ -z "$CERT" && -z "${LIBRESCRS_CERT_ID:-}" \
      && -z "${LIBRESCRS_DISCOVER_ONLY:-}" ]]; then
    echo "run-sign-proof: name the certificate: a full identity or a unique" >&2
    echo "  prefix as the first argument (or LIBRESCRS_CERT_ID);" >&2
    echo "  LIBRESCRS_DISCOVER_ONLY=1 lists them without a PIN." >&2
    exit 2
fi

"${HERE}/build.sh" || { echo "BUILD FAILED" >&2; exit 1; }

rm -f "$ART"
"${HERE}/run-hw-smoke.sh" "${HERE}/sign-proof"
RC=$?
echo "=== client RC=$RC ==="

if [[ $RC -eq 0 && -s "$ART" ]]; then
    echo "=== openssl cms -verify (detached CAdES over the document; chain check skipped) ==="
    VRC=0
    openssl cms -verify -noverify -binary -inform DER -in "$ART" \
        -content "$DOC" -out /dev/null || VRC=$?
    echo "=== openssl verify RC=$VRC ==="
    if [[ $VRC -ne 0 ]]; then
        echo "=== VERIFY FAILED — the artifact is not a valid signature over the document ===" >&2
        exit 1
    fi
else
    echo "=== NO artifact — sign did not succeed; nothing to verify ==="
fi
exit $RC
