#!/usr/bin/env bash
#
# Kanki tunnel installer (run as root).
#
#   install.sh controller --public-url https://HOST:7443 [--listen 0.0.0.0:7443]
#       the controller: the panel and the agents talk to it (one per installation)
#   install.sh agent --url https://HOST:7443 --pin SHA256 --join kt1.ID.TOKEN
#       an agent: runs this server's tunnels (Iran entry, foreign exit, or the panel host)
#   install.sh update      replace the program (the previous one is kept) and restart what runs
#   install.sh rollback    go back to the previous program
#   install.sh uninstall   take the tunnels down and remove the services (the data stays)
#
# The program comes from the GitHub release (KT_REPO, tag KT_TAG) and is checked against its
# sha256 file and its signature (KT_PUBKEY, a minisign public key: a release of your own needs your own).
# KT_BIN=/path/to/kanki-tunnel installs a program built or copied by hand instead (the only way on arm64: the
# releases are for amd64).
# GH_TOKEN is needed only while the repository is private.
set -euo pipefail

KT_REPO="${KT_REPO:-kankiturk8770/kanki-tunnel}"
KT_TAG="${KT_TAG:-latest}"
KT_BIN="${KT_BIN:-}"
# the key every release is signed with (the secret half is a secret of the repository); the panel and its server
# agents hold the same one (kanki-panel: src/core/release.rs, TUNNEL_KEY)
KT_PUBKEY="${KT_PUBKEY:-RWSqUgWyTT9NUrzBUToxRNh1fkFZIj7o2m/63LT9JwKxjgrn4gMok9BJ}"
GH_TOKEN="${GH_TOKEN:-}"

BIN=/usr/local/bin/kanki-tunnel
PREV="${BIN}.prev"
ETC=/etc/kanki-tunnel
LIB=/var/lib/kanki-tunnel
CTL_DIR="${LIB}/controller"
CTL_ENV="${ETC}/controller.env"
SVC_USER=kanki-tunnel
UNIT_DIR=/etc/systemd/system
CTL_UNIT=kanki-tunnel-controller.service
AGENT_UNIT=kanki-tunnel-agent.service
CONNECT_TIMEOUT=20
DOWNLOAD_TIMEOUT=300

# URL patterns (in a variable: inside [[ =~ ]] a backslash in a bracket is a plain character, so "\]" closed the
# bracket early and every address was refused). "]" first in a bracket is a literal "]".
HTTPS_HOST_PORT='^https://[]A-Za-z0-9.:[-]+:[0-9]{1,5}$'
IP_PORT='^[]0-9A-Fa-f.:[]+:[0-9]{1,5}$'
info() { printf '[*] %s\n' "$*"; }
ok() { printf '[ok] %s\n' "$*"; }
die() {
  printf '[x] %s\n' "$*" >&2
  exit 1
}


# Kernel network settings for the cores (one file, written whole on every install/update):
#   UDP (WireGuard, AmneziaWG, Hysteria2): a deeper receive queue and bigger socket buffers, so a burst of
#   packets waits instead of being dropped; conntrack sized for many users (the isolation rules track every
#   VPN connection); TCP (Xray, tunnels): fq + BBR when the kernel has it.
tune_net(){
  local f=/etc/sysctl.d/99-kanki.conf tmp
  tmp="$(mktemp)"
  local k
  # built into some kernels, a module in others: load it only when its settings are not there yet
  [ -e /proc/sys/net/netfilter/nf_conntrack_max ] || modprobe nf_conntrack \
    || die "the nf_conntrack kernel module is missing (the firewall rules need it)"
  grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control || modprobe tcp_bbr \
    || info "no BBR module: TCP keeps its default congestion control"
  printf '%s\n' \
    net.ipv4.ip_forward=1 \
    net.core.netdev_max_backlog=16384 \
    net.core.rmem_default=1048576 \
    net.core.wmem_default=1048576 \
    net.core.rmem_max=16777216 \
    net.core.wmem_max=16777216 \
    net.ipv4.udp_rmem_min=16384 \
    net.ipv4.udp_wmem_min=16384 \
    net.netfilter.nf_conntrack_max=1048576 > "$tmp"
  # only what this kernel takes (no IPv6, no fq or no BBR is not an error): each one is tried first.
  # slow_start_after_idle: a tunnel's TCP link that was quiet for a moment keeps its speed. mtu_probing: a TCP
  # connection whose route drops "packet too big" finds the size that passes instead of hanging. notsent_lowat: a short
  # backlog of unsent data (the panel's cores on the same machine need it, and share this file)
  for k in net.ipv6.conf.all.forwarding=1 net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr \
    net.ipv4.tcp_slow_start_after_idle=0 net.ipv4.tcp_mtu_probing=1 \
    net.ipv4.tcp_notsent_lowat=131072; do
    if sysctl -q -w "$k" >/dev/null; then
      echo "$k" >> "$tmp"
    else
      info "this kernel does not take $k: left out"
    fi
  done
  install -m 644 "$tmp" "$f"
  rm -f "$tmp"
  sysctl -q -p "$f" || die "the network settings in $f were not applied"
}

TMP="$(mktemp -d)"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

need_root() {
  [[ $EUID -eq 0 ]] || die "run as root"
  command -v systemctl >/dev/null || die "systemd is required"
}

# the CPU the releases are built for (only amd64); KT_BIN installs a program built for another one and never asks
arch() {
  local cpu
  cpu="$(uname -m)"
  case "$cpu" in
    x86_64 | amd64) echo amd64 ;;
    aarch64 | arm64)
      die "the ready-made releases are only for amd64, this machine is ${cpu}: build it from source (cargo build --release --locked) and run this again with KT_BIN=/path/to/kanki-tunnel"
      ;;
    *) die "unsupported CPU: ${cpu}" ;;
  esac
}

# download <asset> <dest>: a public release URL, or the API (private repositories, GH_TOKEN)
download() {
  local asset="$1" dest="$2"
  if [[ -z "$GH_TOKEN" ]]; then
    curl -fsSL --proto '=https' --connect-timeout "$CONNECT_TIMEOUT" --max-time "$DOWNLOAD_TIMEOUT" \
      -o "$dest" "https://github.com/${KT_REPO}/releases/download/${KT_TAG}/${asset}"
    return
  fi
  local meta="$TMP/release.json" id
  curl -fsSL --proto '=https' --connect-timeout "$CONNECT_TIMEOUT" --max-time "$DOWNLOAD_TIMEOUT" \
    -H "Authorization: Bearer ${GH_TOKEN}" -H 'Accept: application/vnd.github+json' \
    -o "$meta" "https://api.github.com/repos/${KT_REPO}/releases/tags/${KT_TAG}"
  id="$(python3 -I -c 'import json,sys
r=json.load(open(sys.argv[1]))
print(next((str(a["id"]) for a in r.get("assets",[]) if a.get("name")==sys.argv[2]),""))' "$meta" "$asset")"
  [[ -n "$id" ]] || die "release ${KT_TAG} has no ${asset}"
  curl -fsSL --proto '=https' --connect-timeout "$CONNECT_TIMEOUT" --max-time "$DOWNLOAD_TIMEOUT" \
    -H "Authorization: Bearer ${GH_TOKEN}" -H 'Accept: application/octet-stream' \
    -o "$dest" "https://api.github.com/repos/${KT_REPO}/releases/assets/${id}"
}

# verify_signature <file> <file.minisig>: the check of minisign with openssl (version 3, as every system has that runs
# the program): the signature of the file (BLAKE2b-512, then Ed25519) and the one of its trusted comment, both by
# KT_PUBKEY. Prints the trusted comment ("kanki-tunnel 4.3.2"); fails without a word on stdout.
verify_signature() {
  local file="$1" msig="$2" w="$TMP/sig" comment
  mkdir -p "$w"
  printf '%s' "$KT_PUBKEY" | base64 -d >"$w/pub" || return 1
  sed -n 2p "$msig" | base64 -d >"$w/sig" || return 1
  sed -n 4p "$msig" | base64 -d >"$w/global" || return 1
  comment="$(sed -n '3s/^trusted comment: //p' "$msig")"
  [[ "$(stat -c %s "$w/pub")" == 42 && "$(head -c 2 "$w/pub")" == Ed ]] || return 1
  [[ "$(stat -c %s "$w/sig")" == 74 && "$(head -c 2 "$w/sig")" == ED ]] || return 1
  [[ "$(stat -c %s "$w/global")" == 64 && -n "$comment" ]] || return 1
  # the number of the key, in both
  cmp -s <(tail -c +3 "$w/pub" | head -c 8) <(tail -c +3 "$w/sig" | head -c 8) || return 1
  # an Ed25519 key as openssl reads it (SubjectPublicKeyInfo)
  { printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'; tail -c 32 "$w/pub"; } >"$w/key"
  tail -c 64 "$w/sig" >"$w/sig64"
  openssl dgst -blake2b512 -binary "$file" >"$w/hash" || return 1
  { cat "$w/sig64"; printf '%s' "$comment"; } >"$w/signed"
  openssl pkeyutl -verify -pubin -keyform DER -inkey "$w/key" -rawin -in "$w/hash" -sigfile "$w/sig64" >&2 || return 1
  openssl pkeyutl -verify -pubin -keyform DER -inkey "$w/key" -rawin -in "$w/signed" -sigfile "$w/global" >&2 || return 1
  printf '%s\n' "$comment"
}

# older <a> <b>: version a comes before version b
older() {
  [[ "$1" != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" == "$1" ]]
}

# check_signature <file> <file.minisig>: signed by KT_PUBKEY as kanki-tunnel, and not an old release put up again
check_signature() {
  local comment version have
  command -v openssl >/dev/null || die "openssl is missing (it checks the program's signature): apt-get install openssl"
  comment="$(verify_signature "$1" "$2")" || die "bad signature: the download is refused"
  [[ "$comment" =~ ^kanki-tunnel\ ([0-9]+\.[0-9]+\.[0-9]+)( |$) ]] || die "the signature is not one of a kanki-tunnel release"
  version="${BASH_REMATCH[1]}"
  if [[ -x "$BIN" ]] && have="$("$BIN" version)"; then
    have="${have#kanki-tunnel }"
    if older "$version" "$have"; then
      die "the release (${version}) is older than the program here (${have}): not installed (rollback goes back one)"
    fi
  fi
}

# fetch_program <dest>: a checked program at <dest>
fetch_program() {
  local dest="$1"
  if [[ -n "$KT_BIN" ]]; then
    [[ -f "$KT_BIN" ]] || die "KT_BIN=${KT_BIN} is not a file"
    install -m 0755 "$KT_BIN" "$dest"
  else
    local cpu name
    cpu="$(arch)" || exit 1
    name="kanki-tunnel-linux-${cpu}"
    info "downloading ${name} (${KT_REPO} ${KT_TAG})"
    download "$name" "$TMP/$name" || die "download failed (a private repository needs GH_TOKEN)"
    download "${name}.sha256" "$TMP/${name}.sha256" || die "the checksum file could not be downloaded"
    (cd "$TMP" && sha256sum -c --status "${name}.sha256") || die "checksum mismatch: the download is refused"
    download "${name}.minisig" "$TMP/${name}.minisig" || die "the signature could not be downloaded"
    check_signature "$TMP/$name" "$TMP/${name}.minisig"
    install -m 0755 "$TMP/$name" "$dest"
  fi
  "$dest" version >/dev/null || die "the new program does not run on this machine"
}

# put the program in place; the one before it stays as .prev (rollback), also when this one is installed once more
place_program() {
  local new="${BIN}.new"
  fetch_program "$new"
  if [[ -f "$BIN" ]] && ! cmp -s "$BIN" "$new"; then
    cp -p "$BIN" "$PREV"
  fi
  mv -f "$new" "$BIN"
  ok "$("$BIN" version)"
}

restart_running() {
  local u
  for u in "$CTL_UNIT" "$AGENT_UNIT"; do
    if systemctl is-enabled --quiet "$u"; then
      systemctl restart "$u"
      ok "restarted ${u}"
    fi
  done
}

# Restart with escalating backoff and a start limit (never down for long, never a crash loop)
RESTART_POLICY='Restart=on-failure
RestartSec=2
RestartSteps=10
RestartMaxDelaySec=60
LimitNOFILE=1048576'

write_controller_unit() {
  cat >"$TMP/$CTL_UNIT" <<EOF
[Unit]
Description=Kanki tunnel controller
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=600
StartLimitBurst=30

[Service]
User=${SVC_USER}
Group=${SVC_USER}
ExecStart=${BIN} controller
${RESTART_POLICY}
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ReadWritePaths=${CTL_DIR}

[Install]
WantedBy=multi-user.target
EOF
  install -m 0644 "$TMP/$CTL_UNIT" "$UNIT_DIR/$CTL_UNIT"
}

# The agent is the data plane: it binds tunnel ports, opens raw sockets (faketcp), sets up AmneziaWG
# and GRE/IPIP interfaces, installs the AmneziaWG tools when missing and manages its own ufw rules,
# so it runs as root; it still gets no access to /home and a private /tmp.
write_agent_unit() {
  cat >"$TMP/$AGENT_UNIT" <<EOF
[Unit]
Description=Kanki tunnel agent
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=600
StartLimitBurst=30

[Service]
ExecStart=${BIN} agent
${RESTART_POLICY}
UMask=0077
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
  install -m 0644 "$TMP/$AGENT_UNIT" "$UNIT_DIR/$AGENT_UNIT"
}

flag() {
  local name="$1"
  shift
  while [[ $# -gt 0 ]]; do
    if [[ "$1" == "$name" ]]; then
      [[ $# -ge 2 && "$2" != --* ]] || die "${name} needs a value"
      printf '%s' "$2"
      return
    fi
    shift
  done
}

cmd_controller() {
  local public listen key
  public="$(flag --public-url "$@")"
  listen="$(flag --listen "$@")"
  listen="${listen:-0.0.0.0:7443}"
  [[ "$public" =~ $HTTPS_HOST_PORT ]] || die "--public-url https://HOST:PORT is required"
  [[ "$listen" =~ $IP_PORT ]] || die "--listen must be ip:port"
  need_root
  place_program
  if ! id -u "$SVC_USER" >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$SVC_USER"
  fi
  install -d -m 0755 -o root -g root "$ETC"
  install -d -m 0755 -o root -g root "$LIB"
  install -d -m 0700 -o "$SVC_USER" -g "$SVC_USER" "$CTL_DIR"
  if [[ -f "$CTL_ENV" ]]; then
    info "${CTL_ENV} exists: the API key is kept"
    key="$(sed -n 's/^KT_API_KEY=//p' "$CTL_ENV")"
  else
    key="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  fi
  [[ ${#key} -ge 32 ]] || die "${CTL_ENV} holds no usable KT_API_KEY"
  local env_tmp
  env_tmp="$(mktemp "${ETC}/.controller.env.XXXXXX")"
  printf 'KT_LISTEN=%s\nKT_PUBLIC_URL=%s\nKT_API_KEY=%s\n' "$listen" "$public" "$key" >"$env_tmp"
  chown "$SVC_USER:$SVC_USER" "$env_tmp"
  chmod 0600 "$env_tmp"
  sync -f "$env_tmp"
  mv -f "$env_tmp" "$CTL_ENV"
  write_controller_unit
  systemctl daemon-reload
  systemctl enable "$CTL_UNIT" >/dev/null
  systemctl restart "$CTL_UNIT"
  systemctl is-active --quiet "$CTL_UNIT" || die "the controller did not start: journalctl -u ${CTL_UNIT}"
  local pin
  pin="$(runuser -u "$SVC_USER" -- "$BIN" pin)"
  ok "controller running on ${listen}"
  echo
  echo "  URL:      ${public}"
  echo "  pin:      ${pin}"
  echo "  API key:  in ${CTL_ENV} (KT_API_KEY=...; show it with: sudo grep KT_API_KEY ${CTL_ENV})"
  echo "  panel:    Tunnels > ... > Tunnel controller: this URL, the API key and the pin"
  echo "  firewall: open the controller's port (${listen##*:}/tcp) for the panel and the agents"
}

cmd_agent() {
  local url pin join
  url="$(flag --url "$@")"
  pin="$(flag --pin "$@")"
  join="$(flag --join "$@")"
  [[ "$url" =~ $HTTPS_HOST_PORT ]] || die "--url https://HOST:PORT is required"
  [[ "$pin" =~ ^[0-9A-Fa-f:]{64,95}$ ]] || die "--pin (the controller's sha256 pin) is required"
  [[ "$join" =~ ^kt1\.[a-z0-9][a-z0-9-]{0,31}\.[A-Za-z0-9_-]{32}$ ]] || die "--join (a join token from the panel) is required"
  need_root
  place_program
  install -d -m 0755 -o root -g root "$ETC"
  install -d -m 0755 -o root -g root "$LIB"
  "$BIN" enroll --url "$url" --pin "$pin" --join "$join"
  tune_net
  write_agent_unit
  systemctl daemon-reload
  systemctl enable "$AGENT_UNIT" >/dev/null
  systemctl restart "$AGENT_UNIT"
  systemctl is-active --quiet "$AGENT_UNIT" || die "the agent did not start: journalctl -u ${AGENT_UNIT}"
  ok "agent running"
}

# /etc/kanki-tunnel and /var/lib/kanki-tunnel are shared by the agent (root) and the controller (its own user):
# 0755, the secrets inside stay 0600. Agents before 4.0.1 made them 0700 and locked the controller out.
shared_dirs() {
  local d
  for d in "$ETC" "$LIB"; do
    if [[ -d "$d" ]]; then
      chown root:root "$d"
      chmod 0755 "$d"
    fi
  done
}

cmd_update() {
  need_root
  [[ -f "$BIN" ]] || die "nothing is installed yet"
  place_program
  shared_dirs
  # a server set up by an older release gets the settings of this one too (the controller alone needs none)
  if [[ -f "${UNIT_DIR}/${AGENT_UNIT}" ]]; then
    tune_net
  fi
  restart_running
}

cmd_rollback() {
  need_root
  [[ -f "$PREV" ]] || die "there is no previous program to go back to"
  cp -p "$BIN" "${BIN}.rolled-back"
  mv -f "$PREV" "$BIN"
  ok "back to $("$BIN" version)"
  shared_dirs
  restart_running
}

cmd_uninstall() {
  need_root
  local u
  if systemctl is-enabled --quiet "$AGENT_UNIT"; then
    systemctl disable --now "$AGENT_UNIT"
    "$BIN" down
  fi
  if systemctl is-enabled --quiet "$CTL_UNIT"; then
    systemctl disable --now "$CTL_UNIT"
  fi
  for u in "$CTL_UNIT" "$AGENT_UNIT"; do
    rm -f "${UNIT_DIR:?}/${u}"
  done
  systemctl daemon-reload
  rm -f "$BIN" "$PREV" "${BIN}.rolled-back"
  ok "removed; settings and data stay in ${ETC} and ${LIB}"
}

main() {
  local cmd="${1:-}"
  [[ $# -gt 0 ]] && shift
  case "$cmd" in
    controller) cmd_controller "$@" ;;
    agent) cmd_agent "$@" ;;
    update) cmd_update ;;
    rollback) cmd_rollback ;;
    uninstall) cmd_uninstall ;;
    *) sed -n '3,16p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
  esac
}

main "$@"
