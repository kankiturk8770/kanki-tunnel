#!/usr/bin/env bash
# sign.sh <file> <trusted comment>: signs <file> as <file>.minisig with the secret key in MINISIGN_SECRET_KEY (made
# with `minisign -G -W`), and checks it with the public key the servers have (KT_PUBKEY in install.sh). CI only.
set -euo pipefail

[[ $# -eq 2 ]] || { echo "usage: sign.sh <file> <trusted comment>" >&2; exit 2; }
if [[ -z "${MINISIGN_SECRET_KEY:-}" ]]; then
  echo "::error::the secret MINISIGN_SECRET_KEY (a key made with: minisign -G -W) is not set in this repository"
  exit 1
fi
pub="$(grep '^KT_PUBKEY=' "$(dirname "$0")/../install.sh" | grep -oE 'RW[A-Za-z0-9+/]{54}')"
[[ -n "$pub" ]] || { echo "::error::install.sh holds no KT_PUBKEY"; exit 1; }
key="$(mktemp)"
trap 'rm -f "$key"' EXIT
# the key file as minisign writes it (a secret saved without its comment line gets one)
if [[ "$MINISIGN_SECRET_KEY" == "untrusted comment:"* ]]; then
  printf '%s\n' "$MINISIGN_SECRET_KEY" >"$key"
else
  printf 'untrusted comment: minisign secret key\n%s\n' "$MINISIGN_SECRET_KEY" >"$key"
fi
minisign -S -s "$key" -m "$1" -x "$1.minisig" -t "$2" </dev/null
if ! minisign -V -P "$pub" -m "$1" -x "$1.minisig"; then
  echo "::error::MINISIGN_SECRET_KEY is not the other half of KT_PUBKEY in install.sh"
  exit 1
fi
