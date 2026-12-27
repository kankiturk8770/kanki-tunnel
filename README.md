# kanki-tunnel

Kanki's tunnel service: one program with three roles.

| role | runs on | what it does |
|---|---|---|
| `controller` | one server (usually the panel host) | stores agents and tunnels (SQLite), serves the admin API to the panel and the signed sync API to agents, over TLS with a pinned self-signed certificate |
| `agent` | every server that carries a tunnel end (Iran entry, foreign exit, the panel host) | enrolls once with a join token, then syncs its tunnel specs every few seconds, runs the engine and opens its own firewall ports |
| `run` | anywhere | runs tunnels from a specs file, without a controller (SIGHUP reloads) |

Transports: `tcp`, `wss`, `kcp`, `hq`, `h2`, `game`, `faketcp`; plus AmneziaWG (`awg`) and kernel forwards (`fwd`, GRE/IPIP/plain NAT).

## Install

```bash
# controller (prints the URL, pin and where the API key is)
install.sh controller --public-url https://HOST:7443
# each tunnel server: the panel shows the join token
install.sh agent --url https://HOST:7443 --pin <sha256> --join kt1.<id>.<token>
install.sh update | rollback | uninstall
```

Downloads are checked against the release's sha256 file and its minisign signature, and an older release is refused. The public key is in `install.sh` (`KT_PUBKEY`) and in the panel (`TUNNEL_KEY`), the secret one is the repository secret `MINISIGN_SECRET_KEY`: without it nothing is published. `KT_BIN=/path` installs a local build.

The controller runs as the unprivileged `kanki-tunnel` user (state in `/var/lib/kanki-tunnel/controller`, settings in `/etc/kanki-tunnel/controller.env`, 0600). The agent runs as root because it owns the data plane (raw sockets, AmneziaWG, GRE/IPIP, ufw); its identity is `/etc/kanki-tunnel/agent.json` (0600) and its last specs are cached in `/var/lib/kanki-tunnel/specs.json`, so tunnels keep running while the controller is unreachable.

## API (v1)

Admin (`Authorization: Bearer KT_API_KEY`; 10 failures from one IP lock it out for 10 minutes):

- `GET /v1/health`
- `GET|POST /v1/agents`, `GET|PATCH|DELETE /v1/agents/:key`, `POST /v1/agents/:key/join` (new one-time join token)
- `GET|POST /v1/tunnels`, `GET|PUT|DELETE /v1/tunnels/:id` (secrets are never returned)
- `GET /v1/routes` (live status and quality per tunnel), `GET /v1/paths`

Agents: `POST /v1/enroll` (join token, once) and `POST /v1/agent/sync`, signed with HMAC-SHA256 (`x-kanki-agent`, `x-kanki-ts`, `x-kanki-nonce`, `x-kanki-sig`; ±60 s, nonces are not accepted twice).

## Firewall contract

`/var/lib/kanki-tunnel/fw.json` holds `want` (the ports this machine's tunnels need) and `opened` (the ufw rules the agent added). The agent never touches SSH ports and never closes a rule the Kanki node needs (`/var/lib/kanki/fw.json`); the node's firewall guard keeps every port in `want` open.

## Development

```bash
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
sudo -E cargo test tunnel::ft_ -- --ignored --test-threads 1
shellcheck install.sh
# every transport for real, on a throwaway machine only (see the file's first lines)
sudo KANKI_LIVE_TEST=1 PART=udp python3 scripts/tunnels_live.py target/release/kanki-tunnel
```

A release on `main` waits for the live test: every transport between two servers made of network namespaces (delay, loss, a
cut line, restarts, crashes), and once more with the last release on one end, since servers are updated one after the other.
