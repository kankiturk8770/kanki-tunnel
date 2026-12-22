# STATE

## 4.2.0 — a changed tunnel comes back at once
- `Running::stop` returns when the tunnel's own port is really free (`link::Held`/`Gone`/`Bag::close`: whoever holds the socket, a pump or QUIC's driver, has let go). A tunnel whose settings changed sometimes found its own port taken and stood still for 3 s.
- `h2`: the HTTP/2 connections of a stopped tunnel end with it (`serve_h2` watches its listener). They stayed, and the other end hung its new links on them: a changed h2 tunnel was away for up to 20 s.
- `meter.rs` only measures what it can (pings through the kernel tunnels); the echoes of the KANKI-UP and Hysteria2 tunnels removed in 4.0 are gone. CI: `cargo audit`.

## 4.1.1 — the one minute of a restart (100 % loss) no longer makes a tunnel «bad» for ten minutes (`quality::without_a_cut`).

## 4.1.0 — tunnels that heal and do not stall
- `scripts/tunnels_live.py` + `.github/workflows/live.yml`: every transport for real between two servers made of network namespaces (60 ms, loss, a cut line, restarts, crashes, a controller that is away, strangers, nine idle tunnels) and, part `mixed`, with the last release on one end. The release waits for it.
- Links: `HELLO` (which run of the other end this is) and `BYE` (it stops). Whichever end stops says goodbye, so the other drops its links at once: a restart of a UDP tunnel took 20–37 s, now a few. An end that does not know the two frames ignores them.
- h2 without Nagle; 4 MB socket buffers for the datagram transports; window scale in the fake TCP handshake (13 → 65 Mbit/s on the test line), answered only when it was offered, and `sys::loose_windows` (conntrack no longer drops a burst past the window and with it the link); replay window 2048; quiet links get no traffic.
- `awg`/`fwd`: rules are written whole (`iptables-restore`), looked after every 15 s (`Manager::tend`) and put back when an interface or a rule is gone; nothing is left behind on delete; GRE comes up in any order of the two ends.
- Agent: firewall re-synced when it changed (`fw::stamp`), closes only what it opened, a repeated fault is logged once in a while.
- Controller: `door.rs` limits and times out connections per address; a port scan no longer fills the log.

## 4.0.1 — the agent no longer makes /etc/kanki-tunnel and /var/lib/kanki-tunnel 0700 (util::shared_dir); `install.sh update|rollback` resets them to 0755 so a controller on the same server can read its settings again.

## 4.0.0 — standalone tunnel service (replaces the old BackPack-based repo)
- One Rust crate (lib + bin `kanki-tunnel`): `tunnel/` (engine + transports, moved from kanki-panel), `controller/` (db, service, specs, quality, http), `agent`, `fw`, `run`, `api` (shared contract), `tls` (pinned self-signed), `util`, `sys`.
- Controller: axum over rustls, SQLite (WAL, FK, busy_timeout, `user_version` migrations), admin Bearer key with per-IP lockout, agent HMAC signatures with ±60 s window + nonce cache, one-time join tokens (only sha256 stored).
- Agent: enroll → `/etc/kanki-tunnel/agent.json` (0600); sync every 5 s with bounded jittered backoff; specs cached for controller outages; ufw rules tracked in `/var/lib/kanki-tunnel/fw.json` (`want`/`opened`).
- Transports kept: tcp (multi-link, absorbs tcpmux), wss, kcp, hq, h2, game, faketcp, awg, fwd. Removed: ws, quic, dual, cdn, kup, hy2 tunnels.
- `install.sh` (controller / agent / update / rollback / uninstall) with sha256 (+ optional minisign) checks and hardened systemd units; CI in `.github/workflows/build.yml` publishes `kanki-tunnel-linux-amd64` on main.
- Next (panel side): replace kanki-panel `src/tunnel` with an API client (TUNNEL_API_URL/KEY/PIN) and add `kanki-panel tunnel-export`; kanki-node's firewall guard must keep `want` from `/var/lib/kanki-tunnel/fw.json` open.
