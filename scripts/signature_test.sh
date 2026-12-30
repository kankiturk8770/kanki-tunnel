#!/usr/bin/env bash
# The installer's check of a signature, against real signatures of minisign made with a key of this moment, what it
# keeps to go back to, and what it says on a CPU without a release.
# usage: scripts/signature_test.sh   (needs minisign and openssl 3)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
for k in own other; do
  minisign -G -W -s "$T/$k.key" -p "$T/$k.pub" >/dev/null
done

# the installer's functions without its last line (which runs a command)
sed '$d' "$HERE/../install.sh" >"$T/lib.sh"
[[ "$(tail -n1 "$HERE/../install.sh")" == 'main "$@"' ]] || { echo "install.sh does not end with main"; exit 1; }

head -c 300000 /dev/urandom >"$T/prog"
sign() { minisign -S -s "$T/$1.key" -m "$2" -x "$3" -t "$4" >/dev/null </dev/null; }
sign own "$T/prog" "$T/good" "kanki-tunnel 4.3.2"
sign own "$T/prog" "$T/elsewhere" "kanki-panel 4.6.1"
sign other "$T/prog" "$T/stranger" "kanki-tunnel 4.3.2"
minisign -S -l -s "$T/own.key" -m "$T/prog" -x "$T/legacy" -t "kanki-tunnel 4.3.2" >/dev/null </dev/null
cp "$T/prog" "$T/changed"
printf 'x' >>"$T/changed"
sed '3s/4\.3\.2/9.9.9/' "$T/good" >"$T/forged"
# the id of the own key on a signature of the other one
python3 - "$T" <<'PY'
import base64, sys
t = sys.argv[1]
own = base64.b64decode(open(f"{t}/good").read().splitlines()[1])
lines = open(f"{t}/stranger").read().splitlines()
raw = base64.b64decode(lines[1])
lines[1] = base64.b64encode(raw[:2] + own[2:10] + raw[10:]).decode()
open(f"{t}/masked", "w").write("\n".join(lines) + "\n")
PY
: >"$T/empty"
echo "<html>not found</html>" >"$T/junk"

fails=0
# try <what> <yes|no> <installed version> <file> <signature>
try() {
  local what="$1" want="$2" have="$3" file="$4" sig="$5" got=no
  printf '#!/bin/sh\necho kanki-tunnel %s\n' "$have" >"$T/installed"
  chmod +x "$T/installed"
  if (
    export KT_PUBKEY
    KT_PUBKEY="$(tail -n1 "$T/own.pub")"
    # shellcheck source=/dev/null
    source "$T/lib.sh"
    export BIN="$T/installed"
    check_signature "$file" "$sig"
  ) >"$T/out" 2>&1; then
    got=yes
  fi
  if [[ "$got" == "$want" ]]; then
    echo "ok    $what$(grep -F '[x]' "$T/out" | sed 's/^\[x\]/: /')"
  else
    echo "WRONG $what (taken: $got)"
    cat "$T/out"
    fails=$((fails + 1))
  fi
}
try "a signed program" yes 4.3.1 "$T/prog" "$T/good"
try "the same version again" yes 4.3.2 "$T/prog" "$T/good"
try "an older release put up again" no 4.3.10 "$T/prog" "$T/good"
try "a program with one byte more" no 4.3.1 "$T/changed" "$T/good"
try "a version written over" no 4.3.1 "$T/prog" "$T/forged"
try "another key" no 4.3.1 "$T/prog" "$T/stranger"
try "another key under this one's number" no 4.3.1 "$T/prog" "$T/masked"
try "the signature of another program" no 4.3.1 "$T/prog" "$T/elsewhere"
try "a signature of the old kind" no 4.3.1 "$T/prog" "$T/legacy"
try "an empty signature" no 4.3.1 "$T/prog" "$T/empty"
try "a page instead of a signature" no 4.3.1 "$T/prog" "$T/junk"

# what stays to go back to: the program before the present one, also after the present one was installed twice
for v in 4.3.1 4.3.2; do
  printf '#!/bin/sh\necho kanki-tunnel %s\n' "$v" >"$T/v$v"
done
cat >"$T/place.sh" <<'SH'
source "$1/lib.sh"
BIN="$1/bin" PREV="$1/bin.prev" KT_BIN="$2"
place_program
SH
for v in 4.3.1 4.3.2 4.3.2; do
  bash "$T/place.sh" "$T" "$T/v$v" >/dev/null
done
if cmp -s "$T/bin" "$T/v4.3.2" && cmp -s "$T/bin.prev" "$T/v4.3.1"; then
  echo "ok    an update to the same version keeps the way back"
else
  echo "WRONG an update to the same version keeps the way back"
  fails=$((fails + 1))
fi

# a CPU without a release: said before anything is downloaded; a program of one's own goes in all the same
cat >"$T/cpu.sh" <<'SH'
source "$1/lib.sh"
CPU="$2"
uname() { echo "$CPU"; }
curl() { echo "a download was tried" >&2; return 22; }
BIN="$1/arm" PREV="$1/arm.prev" KT_BIN="$3"
place_program
SH
for cpu in aarch64 arm64; do
  if bash "$T/cpu.sh" "$T" "$cpu" "" >"$T/out" 2>&1 || [[ -e "$T/arm" ]] \
    || ! grep -q "only for amd64, this machine is ${cpu}.*KT_BIN=" "$T/out" || grep -q "download" "$T/out"; then
    echo "WRONG ${cpu} without KT_BIN"
    cat "$T/out"
    fails=$((fails + 1))
  else
    echo "ok    ${cpu} without KT_BIN$(sed -n 's/^\[x\]/:/p' "$T/out")"
  fi
  if bash "$T/cpu.sh" "$T" "$cpu" "$T/v4.3.2" >"$T/out" 2>&1 && cmp -s "$T/arm" "$T/v4.3.2"; then
    echo "ok    ${cpu} with KT_BIN"
  else
    echo "WRONG ${cpu} with KT_BIN"
    cat "$T/out"
    fails=$((fails + 1))
  fi
  rm -f "$T/arm"
done
exit "$((fails > 0))"
