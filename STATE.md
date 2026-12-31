# STATE

## 4.3.5 — forged syncs are locked out, and a dead HTTP/2 connection is known before it is used again
- `controller/http.rs` (`agent_auth`): an unknown agent or a wrong signature counts like a wrong admin key (`count_fail`), and a locked address gets 429 before SQLite is asked; a wrong clock is answered first and never counts. The log of refused syncs goes through `Seldom`. It is one lock per address for all doors: an agent that was deleted but still runs locks its own server out of `/v1/enroll` too, for the rest of the 10 minutes.
- A sync writes `seen_*` only when the address or the version changed or the row is 60 s old (`SEEN_EVERY`, judged by the row itself: nothing to clean up). What the API shows comes from `live` (`Ctl::heard`), and `Ctl::save_seen` writes it down when the controller stops.
- `Tunnel::needs`: an AmneziaWG interface binds its port on **both** ends, wrapped or not; the panel's `servers/ports.rs` (`tunnel_needs`) says the same (panel 4.6.6). `service::self_clash` is the part of `clash` within one tunnel, and `free_port` passes over the tunnel's own ports.
- `h2ws.rs`: PING every 12 s, dead after 5 s more: under `DEAD_TCP_MS`, checked at compile time. A stream that broke with its connection (`ends_conn`) takes it out of the pool at once; CANCEL, NO_ERROR and REFUSED_STREAM do not.
- `kfwd.rs`: the pings and route measurements after a round stop as soon as a newer list is wanted (`unless_newer`). `users.rs`: flow numbers run 1..`USER_FLOWS` and round, never one that is still in use.

## 4.3.4 — the firewall's state is ahead of ufw, and every SSH port is known
- `fw.rs` (`sync_in`): without the lock of its state (`fw.json.lock`) ufw is told nothing and `fw.json` stays as it is; the round is «left» and `Again` comes back. `want` is on disk before the first ufw command (the panel's guard reads it there), and every opened port is noted in `opened` at once: an agent stopped half way left a port open that it later took for the owner's. A state that could not be written is «left» too.
- `ssh_ports` finds what the panel's `fw/ssh.rs` finds: `sshd_config` and `sshd_config.d/*` (`Port=`, `ListenAddress host:port`), `sshd -T`, and the socket units (`ssh.socket`). Until now only `Port <n>` in `sshd_config`. The same failure of the two programs is logged once.
- `install.sh` on arm64 says before any download that the releases are for amd64 and that `KT_BIN=` installs one built from source; it ended in «download failed (a private repository needs GH_TOKEN)». `signature_test.sh` tests both ways.

## 4.3.3 — the exit of a kernel tunnel starts nothing towards the entry
- `awg` (`ENTRY_ISOLATION`): on the entry only answers and ping come in from the tunnel interface, in INPUT and in FORWARD; everything else is dropped. Until now the exit reached every open port of the entry server and the networks behind it. `kfwd` (GRE): INPUT was closed since 3.85, FORWARD is too now. The exit's side stays as it was.
- The new rules restart an `awg` interface once, when its server is updated. Live: `one_way` in `tunnels_live.py` (part `kernel`).
- Nothing that fails for a moment stays: `fw.rs` says «left» also when ufw did not answer or did not take a rule, and `Again` asks once more after 5 s, then ever less often up to 10 min (a new tunnel's port stayed closed until the next change). `kfwd::peer_of`: a name that does not resolve now keeps its last address (the running tunnel was taken down). `State::clear_err`: «port N is busy» goes once the port is bound.
- `agent.rs` (`body`): the controller's answers are read up to `MAX_ANSWER` (8 MiB). `install.sh update` to the version that is there already keeps `.prev`: a rollback after it went nowhere.

## 4.3.2 — signed releases, and a wrong clock is called a wrong clock
- `agent.rs` (`refusal`): a 401 over the time (`api::CLOCK_ERROR`, more than ±60 s) says that the clocks differ and what to do; it read «the controller does not know this agent any more», which sent people to enroll again.
- Releases are signed: `scripts/sign.sh` (secret `MINISIGN_SECRET_KEY`, trusted comment `kanki-tunnel <version>`), and without a signature nothing is published. `install.sh` checks it with openssl (`KT_PUBKEY`) and refuses an older release; the panel and its server agents do the same with `TUNNEL_KEY` (panel 4.6.1). A new key goes into both repositories, the panel first. The CI job `signature` tests the check with real signatures and that the secret is the other half of the key.
- `controller/http.rs`: wrong join tokens and wrong admin keys are counted by one function (`count_fail`, `locked_out`). `/v1/enroll` had its own count: after the first 10-minute lock an address was never locked again, and the table had no limit.

## 4.3.1 — whole packets inside a wrapped link, a firewall that closes nothing in doubt
- `awg`: the default MTU of a wrapped link is 1500: the datagram lane takes it in the same two pieces as 1280, and a user's full WireGuard packet is no longer cut in front of the link (three packets on the line).
- `fw.rs`: the state has a lock (`fw.json.lock`) and a last good copy (`.bak`); the node's state is read under the node's own lock, without waiting. A state that does not read closes no port; `sync` says so and is called again (`agent`, `run`).
- `install.sh`: the shared `99-kanki.conf` keeps `tcp_notsent_lowat`.

## 4.3.0 — VPN packets on the datagram lane, no ping behind downloads
- `dgram.rs`: UDP packets of 1100–2048 bytes (WireGuard, AmneziaWG, Hysteria2) go in 2–3 pieces on the datagram lane instead of the ordered stream; agreed with a version in `DGOK`, an older end gets them on the stream as before. A full lane drops, it never spills onto the stream. Every packet goes once (`Port::pair`); a second copy only with `dup` on `game`.
- `outbox.rs`: three queues per link, control before UDP before TCP data (256 frames, 4 MB at most). `users.rs` never waits for a link; `exit_udp.rs`: the exit's socket of a UDP flow belongs to the tunnel, so a flow that moves to another link keeps its source port. `links.rs`: flows choose their link by rendezvous hashing, only those of a lost link move. New mux frame `SLOT` (13): a link that comes back replaces its dead predecessor at once.
- `kcp.rs`: one KCP setting for kcp/game/faketcp (window 512, `resend` 3; congestion control stays off, with it a 3 % line carried 0.4 Mbit/s). `peers.rs`: one client table for the three relays (cap for clients that never answered, a new link from the same address starts fresh).
- `game.rs`/`game_code.rs`: no DSCP mark, KCP is never starved by the lane, few repairs for lone packets, loss counted without phantom losses and answered with repairs within 0.6 s (reports every 200 ms). `faketcp` (`ft_wire.rs`, `ft_rules.rs`): its segments skip conntrack (raw table, with ACCEPT rules of their own), the ack never goes back. `h2`: UDP links have connections of their own. TCP links: `TCP_NOTSENT_LOWAT`, and segments of 1360 at most (`link::SEGMENT`), for routes that drop bigger packets without a word.
- `awg`: default MTU 1360 (wrapped 1280, since 4.3.1 1500), TCP MSS clamped both ways, loose `rp_filter` for `src_routes`. `kfwd`: GRE MTU from the measured route (1420 until known), `local` address, jumps moved in one step. Both: an `iptables` that could not be asked is no reason to rebuild anything. The state of both ends in `/v1/routes` has the interface's `mtu` (0 = no limit of its own): the panel fits its users' configs to it.
- A changed name no longer restarts a tunnel. `sys::bind_port`: a port given back only now is bound within ms (a program started at that moment still held it, and a user port stood still for 5 s). A relay that stops enters no client any more (`peers.rs`: a late one kept the port of a stopped `kcp`/`game`/`faketcp` tunnel for good). `install.sh update` applies the network settings too (+ `tcp_slow_start_after_idle`, `tcp_mtu_probing`). `tunnels_live.py`: 160/1350/1452 B packets, clean and with 3 % loss, idle and during downloads, and a route of 1420; the downloads beside the UDP have a fixed window (the tunnels of the kernel carry it as it is).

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
- `install.sh` (controller / agent / update / rollback / uninstall) with sha256 and minisign checks and hardened systemd units; CI in `.github/workflows/build.yml` publishes `kanki-tunnel-linux-amd64` on main.
- Next (panel side): replace kanki-panel `src/tunnel` with an API client (TUNNEL_API_URL/KEY/PIN) and add `kanki-panel tunnel-export`; kanki-node's firewall guard must keep `want` from `/var/lib/kanki-tunnel/fw.json` open.
