#!/usr/bin/env python3
"""Every tunnel transport, for real, on a throwaway machine (never on a server that carries users).

Three network namespaces make the road: a user, an entry (as in Iran) and an exit (abroad), with a line of
60 ms and packet loss between the two servers and a closed firewall on both. The controller and the two agents
run from this repository's own program as systemd services. Each transport is made over the API, carries TCP and
UDP (small packets, WireGuard-sized packets, big downloads), survives a restart of each end, a controller that
is away and a cut line, and must leave nothing behind when it is deleted.

usage: sudo KANKI_LIVE_TEST=1 [PART=stream|udp|kernel|whole|mixed] [ONLY=text] [OLD=<program of the last release>]
       python3 scripts/tunnels_live.py <kanki-tunnel program>
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shlex
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

ROOT = Path("/srv/kt-live")
BIN = "/usr/local/bin/kanki-tunnel-live"
BIN_OLD = "/usr/local/bin/kanki-tunnel-live-old"
KEY = "live" * 10
US, IR, EX = "kt-us", "kt-ir", "kt-ex"
IR_USER, IR_NET, EX_NET = "172.31.1.2", "172.31.2.1", "172.31.2.2"
CTL = f"https://{EX_NET}:7443"
TCP_PORT, UDP_PORT = 5001, 5002
DELAY_MS = 30
# a game's packet; Hysteria2 and WireGuard full of data, as the VPN cores send them
SMALL, QUIC_PACKET, WG_PACKET = 160, 1350, 1452
SIZES = (SMALL, QUIC_PACKET, WG_PACKET)
LOSS = 3
# how much each of the two downloads beside the UDP has under way: together one and a half times what the line holds, so
# it is always full. With windows of their own choice they put 95 to 230 ms of queue in front of the tunnels of the
# kernel, which carry the users' TCP as it is, and that was the measure of the day and not of the tunnel
WINDOW = 1_000_000
BLOCK = hashlib.sha256(b"kanki").digest() * 2048

passed: list[str] = []
failed: list[str] = []
rows: list[dict[str, Any]] = []


# ---------------------------------------------------------------- small helpers
def run(args: list[str], timeout: int = 60, ok: bool = True) -> str:
    p = subprocess.run(args, text=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, check=False)
    if ok and p.returncode != 0:
        raise RuntimeError(f"{' '.join(args)}: {p.stdout[-1500:]}")
    return p.stdout


def ns(name: str, args: list[str], timeout: int = 60, ok: bool = True) -> str:
    return run(["ip", "netns", "exec", name, *args], timeout, ok)


def check(name: str, good: bool, info: str = "") -> bool:
    (passed if good else failed).append(name)
    print(("  ok   " if good else "  FAIL ") + name + (f"  ({info})" if info else ""), flush=True)
    return good


def wait(test: Callable[[], Any], secs: float, every: float = 0.5) -> tuple[Any, float]:
    t0 = time.monotonic()
    while True:
        v = test()
        took = time.monotonic() - t0
        if v or took > secs:
            return v, took
        time.sleep(every)


# ---------------------------------------------------------------- the far service and the user (run in a namespace)
def recv_exact(c: socket.socket, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        b = c.recv(min(65536, n - len(out)))
        if not b:
            break
        out += b
    return bytes(out)


def pattern(n: int) -> bytes:
    return (BLOCK * (n // len(BLOCK) + 1))[:n]


def serve() -> None:
    """TCP: 'G<u32>' gives that many bytes, 'P<u32>' takes them and answers their SHA-256. UDP: an echo."""

    def one(c: socket.socket) -> None:
        with c:
            c.settimeout(60)
            try:
                h = recv_exact(c, 5)
                if len(h) < 5:
                    return
                n = struct.unpack(">I", h[1:])[0]
                if h[:1] == b"G":
                    # piece by piece: made whole, the gigabyte of `mix_job` kept the echo below waiting for 0.5-1 s,
                    # and that was measured as the tunnel's delay
                    for at in range(0, n, len(BLOCK)):
                        c.sendall(BLOCK[: n - at])
                else:
                    d = hashlib.sha256()
                    left = n
                    while left:
                        b = c.recv(min(65536, left))
                        if not b:
                            return
                        d.update(b)
                        left -= len(b)
                    c.sendall(d.digest())
            except OSError:
                return

    def udp() -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        s.bind(("0.0.0.0", UDP_PORT))
        while True:
            try:
                b, a = s.recvfrom(65535)
                s.sendto(b, a)
            except OSError:
                continue

    threading.Thread(target=udp, daemon=True).start()
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("0.0.0.0", TCP_PORT))
    ls.listen(512)
    while True:
        c, _ = ls.accept()
        threading.Thread(target=one, args=(c,), daemon=True).start()


def tcp_job(host: str, port: int, kind: str, size: int, secs: float) -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=min(secs, 10)) as c:
            c.settimeout(secs)
            c.sendall(kind.encode() + struct.pack(">I", size))
            if kind == "G":
                d, got = hashlib.sha256(), 0
                while got < size:
                    b = c.recv(65536)
                    if not b:
                        break
                    d.update(b)
                    got += len(b)
                good = got == size and d.digest() == hashlib.sha256(pattern(size)).digest()
            else:
                data = pattern(size)
                c.sendall(data)
                good = recv_exact(c, 32) == hashlib.sha256(data).digest()
        t = time.monotonic() - t0
        return {"ok": good, "secs": round(t, 2), "mbit": round(size * 8 / t / 1e6, 1)}
    except OSError as e:
        return {"ok": False, "error": str(e), "secs": round(time.monotonic() - t0, 2), "mbit": 0}


def udp_job(host: str, port: int, count: int, size: int, gap_ms: float) -> dict[str, Any]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((host, port))
    got: dict[int, float] = {}
    stop = threading.Event()

    def rx() -> None:
        s.settimeout(0.3)
        while not stop.is_set():
            try:
                b = s.recv(65535)
            except OSError:
                continue
            if len(b) == size:
                i, t = struct.unpack(">Id", b[:12])
                got.setdefault(i, (time.monotonic() - t) * 1000)

    th = threading.Thread(target=rx)
    th.start()
    nxt = time.monotonic()
    for i in range(count):
        try:
            s.send(struct.pack(">Id", i, time.monotonic()).ljust(size, b"k"))
        except OSError:
            pass
        nxt += gap_ms / 1000
        time.sleep(max(0.0, nxt - time.monotonic()))
    time.sleep(1.5)
    stop.set()
    th.join()
    v = sorted(got.values())
    if not v:
        return {"loss": 100.0, "ping": None}
    order = [got[k] for k in sorted(got)]
    jit = statistics.fmean([abs(a - b) for a, b in zip(order, order[1:])]) if len(order) > 1 else 0.0
    return {"loss": round(100 * (1 - len(got) / count), 1), "ping": round(statistics.median(v)), "p99": round(v[int(len(v) * 0.99) - 1]), "jit": round(jit, 1)}


def many_job(host: str, port: int, conns: int) -> dict[str, Any]:
    out: list[bool] = []

    def one() -> None:
        out.append(bool(tcp_job(host, port, "G", 65536, 30)["ok"]))

    t0 = time.monotonic()
    ts = [threading.Thread(target=one) for _ in range(conns)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return {"ok": all(out), "good": sum(out), "secs": round(time.monotonic() - t0, 2)}


def mix_job(host: str, tcp: int, udp: int, count: int, downloads: int) -> dict[str, Any]:
    """`count` UDP packets of each size, 10 ms apart, while `downloads` other users take what the line gives"""
    stop = threading.Event()
    got = [0]

    def load() -> None:
        while not stop.is_set():
            try:
                with socket.socket() as c:
                    c.settimeout(10)
                    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_WINDOW_CLAMP, WINDOW)
                    c.connect((host, tcp))
                    c.settimeout(5)
                    c.sendall(b"G" + struct.pack(">I", 1 << 30))
                    while not stop.is_set():
                        b = c.recv(65536)
                        if not b:
                            break
                        got[0] += len(b)
            except OSError:
                time.sleep(0.2)

    udps: dict[str, Any] = {}

    def measure(size: int) -> None:
        udps[str(size)] = udp_job(host, udp, count, size, 10)

    ts = [threading.Thread(target=load) for _ in range(downloads)]
    for t in ts:
        t.start()
    if downloads:
        time.sleep(2)
    ms = [threading.Thread(target=measure, args=(n,)) for n in SIZES]
    t0, before = time.monotonic(), got[0]
    for t in ms:
        t.start()
    for t in ms:
        t.join()
    mbit = round((got[0] - before) * 8 / (time.monotonic() - t0) / 1e6, 1)
    stop.set()
    for t in ts:
        t.join()
    return {"udp": udps, "mbit": mbit}


def helper(args: list[Any], timeout: int = 180) -> dict[str, Any]:
    """One of the jobs above as the user"""
    out = ns(US, [sys.executable, "-I", str(Path(__file__).resolve()), "--job", json.dumps(args)], timeout)
    r: dict[str, Any] = json.loads(out.strip().splitlines()[-1])
    return r


JOBS: dict[str, Callable[..., dict[str, Any]]] = {"tcp": tcp_job, "udp": udp_job, "many": many_job, "mix": mix_job}


# ---------------------------------------------------------------- the machine
def line(loss: float, rate: str = "200mbit") -> None:
    """Delay, loss and speed of the line between the two servers, both ways"""
    for n, dev in ((IR, "wan"), (EX, "wan")):
        ns(n, ["tc", "qdisc", "replace", "dev", dev, "root", "netem", "limit", "20000", "delay", f"{DELAY_MS}ms", "loss", f"{loss}%", "rate", rate])


def narrow(size: int | None) -> None:
    """A route that drops every packet bigger than `size` without a word to the sender, both ways (None: a whole one)"""
    for n in (IR, EX):
        ns(n, ["iptables", "-t", "raw", "-F", "PREROUTING"])
        if size:
            ns(n, ["iptables", "-t", "raw", "-A", "PREROUTING", "-i", "wan", "-m", "length", "--length", f"{size + 1}:65535", "-j", "DROP"])


def cut(on: bool) -> None:
    ns(IR, ["ip", "link", "set", "wan", "down" if on else "up"])


def network() -> None:
    for n in (US, IR, EX):
        run(["ip", "netns", "add", n])
        ns(n, ["ip", "link", "set", "lo", "up"])
    run(["ip", "link", "add", "u0", "netns", US, "type", "veth", "peer", "name", "lan", "netns", IR])
    run(["ip", "link", "add", "wan", "netns", IR, "type", "veth", "peer", "name", "wan", "netns", EX])
    for n, dev, ip in ((US, "u0", "172.31.1.1"), (IR, "lan", IR_USER), (IR, "wan", IR_NET), (EX, "wan", EX_NET)):
        ns(n, ["ip", "addr", "add", f"{ip}/24", "dev", dev])
        ns(n, ["ip", "link", "set", dev, "up"])
        # real packets, not 64 KB ones: a loss then takes one packet as on a real line
        ns(n, ["ethtool", "-K", dev, "tso", "off", "gso", "off", "gro", "off"])
    ns(US, ["ip", "route", "add", "default", "via", IR_USER])
    run(["modprobe", "tcp_bbr"])
    for n in (IR, EX):
        # as install.sh sets a server
        for k in ("tcp_congestion_control=bbr", "tcp_slow_start_after_idle=0", "tcp_mtu_probing=1"):
            ns(n, ["sysctl", "-q", "-w", f"net.ipv4.{k}"])
        # the firewall of a server, as ufw makes it: closed, invalid packets dropped, answers let in
        for r in (["-P", "FORWARD", "DROP"], ["-A", "INPUT", "-i", "lo", "-j", "ACCEPT"], ["-A", "INPUT", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"],
                  ["-A", "INPUT", "-m", "conntrack", "--ctstate", "INVALID", "-j", "DROP"], ["-A", "INPUT", "-p", "icmp", "-j", "ACCEPT"], ["-N", "WANT"], ["-A", "INPUT", "-j", "WANT"],
                  ["-P", "INPUT", "DROP"]):
            ns(n, ["iptables", *r])
    ns(EX, ["iptables", "-A", "INPUT", "-p", "tcp", "--dport", "7443", "-j", "ACCEPT"])
    # the exit's own service is open to the world, as a VPN core is (the kernel's NAT forward comes from outside)
    ns(EX, ["iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(TCP_PORT), "-j", "ACCEPT"])
    ns(EX, ["iptables", "-A", "INPUT", "-p", "udp", "--dport", str(UDP_PORT), "-j", "ACCEPT"])
    line(0)


def unit(name: str, where: str, args: list[str], program: str = BIN) -> str:
    """A service in a namespace with its own /etc and /var of the tunnel (and of AmneziaWG)"""
    base = ROOT / where
    binds = []
    for d in ("/etc/kanki-tunnel", "/var/lib/kanki-tunnel", "/etc/amnezia/amneziawg"):
        p = base / d.strip("/").replace("/", "_")
        p.mkdir(parents=True, exist_ok=True)
        Path(d).mkdir(parents=True, exist_ok=True)
        binds += ["-p", f"BindPaths={p}:{d}"]
    env = ["--setenv=KT_LISTEN=0.0.0.0:7443", f"--setenv=KT_API_KEY={KEY}", f"--setenv=KT_PUBLIC_URL={CTL}"]
    run(["systemd-run", "--quiet", "--collect", f"--unit={name}", "-p", f"NetworkNamespacePath=/run/netns/{where}", "-p", "CPUAccounting=yes", "-p", "MemoryAccounting=yes",
         "-p", "LimitNOFILE=1048576", "-p", "PrivateTmp=yes", *binds, *env, program, *args])
    return name


class Api:
    def call(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        # the controller lives in the exit's namespace: curl there, with the key on stdin
        args = ["ip", "netns", "exec", EX, "curl", "-sk", "-m", "20", "-X", method, "-w", "\n%{http_code}", "-H", "@-", f"{CTL}{path}"]
        if body is not None:
            args += ["-H", "content-type: application/json", "--data", json.dumps(body)]
        p = subprocess.run(args, input=f"Authorization: Bearer {KEY}\n", text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30, check=False)
        text, _, code = p.stdout.rpartition("\n")
        try:
            return int(code), json.loads(text) if text.strip() else None
        except ValueError:
            return 0, p.stdout

    def must(self, method: str, path: str, body: Any = None) -> Any:
        code, v = self.call(method, path, body)
        if code not in (200, 201):
            raise RuntimeError(f"{method} {path}: {code} {v}")
        return v


api = Api()
AGENTS = {IR: "kt-agent-ir", EX: "kt-agent-ex"}


def open_ports() -> None:
    """Opens in each firewall what the agent says it needs (as ufw does on a server)"""
    for n in AGENTS:
        f = ROOT / n / "var_lib_kanki-tunnel" / "fw.json"
        want = json.loads(f.read_text(encoding="utf8"))["want"] if f.exists() else []
        ns(n, ["iptables", "-F", "WANT"])
        for r in want:
            port, proto = r.split("/")
            ns(n, ["iptables", "-A", "WANT", "-p", proto, "--dport", port, "-j", "ACCEPT"])


def usage(n: str) -> tuple[float, float]:
    """(CPU seconds, MB of memory) of an agent and what it started"""
    out = run(["systemctl", "show", "-p", "CPUUsageNSec", "-p", "MemoryCurrent", AGENTS[n]])
    m = dict(x.split("=", 1) for x in out.strip().splitlines())
    pid = run(["systemctl", "show", "-p", "MainPID", "--value", AGENTS[n]]).strip()
    rss = re.search(r"VmRSS:\s+(\d+)", Path(f"/proc/{pid}/status").read_text(encoding="utf8"))
    return int(m["CPUUsageNSec"]) / 1e9, int(rss.group(1)) / 1024 if rss else 0.0


def cpu() -> float:
    return sum(usage(n)[0] for n in AGENTS)


def start_agent(n: str, program: str = BIN) -> None:
    unit(AGENTS[n], n, ["agent"], program)


def install(program: str) -> None:
    shutil.copy(program, BIN)
    os.chmod(BIN, 0o755)
    unit("kt-controller", EX, ["controller"])
    up, _ = wait(lambda: api.call("GET", "/v1/health")[0] == 200, 20)
    if not check("the controller answers", bool(up)):
        raise SystemExit(1)
    for n, aid, addr in ((IR, "ir", IR_NET), (EX, "ex", EX_NET)):
        j = api.must("POST", "/v1/agents", {"id": aid, "name": aid, "addr": addr})
        args = j["command"].split()[1:]
        unit(f"{AGENTS[n]}-enroll", n, args)
        f = ROOT / n / "etc_kanki-tunnel" / "agent.json"
        ok, _ = wait(f.exists, 20)
        if not check(f"agent {aid} enrolls", bool(ok)):
            raise SystemExit(1)
        start_agent(n)
    ok, _ = wait(lambda: all(a["online"] for a in api.must("GET", "/v1/agents")), 30)
    if not check("both agents are online", bool(ok)):
        raise SystemExit(1)


# ---------------------------------------------------------------- the tunnels
def link(transport: str, mode: str = "reverse", **more: Any) -> dict[str, Any]:
    return {"transport": transport, "mode": mode, "tcp": [f"6001:{TCP_PORT}"], "udp": [f"6002:{UDP_PORT}"], **more}


AWG = {"port": 51999, "fwd_tcp": [f"6001:{TCP_PORT}"], "fwd_udp": [f"6002:{UDP_PORT}"], "nat_exit": True, "keepalive": 25}

CASES: list[tuple[str, dict[str, Any]]] = [
    ("tcp reverse, 4 links", link("tcp", conns=4)),
    ("tcp direct", link("tcp", "direct", conns=2)),
    ("wss reverse, spoofed name, cut hello", link("wss", conns=4, sni="www.samsung.com,www.apple.com", path="/ws", frag=True)),
    ("wss direct", link("wss", "direct", conns=2, sni="www.samsung.com")),
    ("h2 reverse, cut hello", link("h2", conns=2, sni="www.samsung.com", path="/api", frag=True)),
    ("h2 direct", link("h2", "direct", conns=2, sni="www.samsung.com")),
    ("kcp reverse", link("kcp", conns=2)),
    ("kcp direct", link("kcp", "direct", conns=2)),
    ("hq reverse", link("hq", conns=2, sni="www.samsung.com")),
    ("hq direct", link("hq", "direct", conns=2, sni="www.samsung.com")),
    ("game reverse, FEC 8:3", link("game", conns=2)),
    ("game direct, FEC auto", link("game", "direct", conns=2, fec="auto")),
    ("game reverse, sent twice", link("game", conns=1, fec="off", dup=True)),
    ("faketcp reverse", link("faketcp", conns=2)),
    ("faketcp direct", link("faketcp", "direct", conns=2)),
    ("awg direct", {"kind": "awg", "mode": "direct", "awg": {**AWG, "profile": "classic"}}),
    ("awg reverse, heavy", {"kind": "awg", "mode": "reverse", "awg": {**AWG, "profile": "heavy"}}),
    ("awg direct, mimic", {"kind": "awg", "mode": "direct", "awg": {**AWG, "profile": "mimic"}}),
    ("awg inside hq", {"kind": "awg", "mode": "reverse", "transport": "hq", "conns": 1, "awg": {**AWG, "wrap": True, "lockdown": True}}),
    ("nat", {"kind": "fwd", "mode": "direct", "fwd": {"mode": "nat"}, "tcp": [f"6001:{TCP_PORT}"], "udp": [f"6002:{UDP_PORT}"]}),
    ("gre", {"kind": "fwd", "mode": "direct", "fwd": {"mode": "gre"}, "tcp": [f"6001:{TCP_PORT}"], "udp": [f"6002:{UDP_PORT}"]}),
]

# what sends or repairs a lost UDP packet: TCP inside, and the game transport's own repairs or second copy
REPAIRED = ("tcp", "wss", "h2", "game")
# what carries UDP inside TCP: a lost segment holds everything behind it
ORDERED = ("tcp", "wss", "h2")


def pieces(name: str, size: int) -> int:
    """How many packets one UDP packet of the user is on the line between the servers"""
    whole = size + 28
    if name.startswith("awg") and not name.startswith("awg inside"):
        return 2 if whole > 1360 else 1
    if name == "gre":
        return 2 if whole > 1476 else 1
    if name == "nat":
        return 1
    return 2 if size > 1000 else 1


def expected_loss(name: str, size: int, loss: float) -> float:
    """How much of a user's UDP is lost there and back, of 1, on a line that loses `loss` percent each way"""
    p, n = loss / 100, 2 * pieces(name, size)
    if name.endswith("FEC auto"):
        # nothing is repaired until both ends know of the loss (three reports, 0.2 s apart: a seventh of the job);
        # then there is one repair for each group, here the five packets that leave together, and two losses in a group
        # are one too many
        two = p * (1 - (1 - p) ** 5)
        return (1 - (1 - p) ** n) / 7 + 1 - (1 - two) ** n
    return 0.01 if name.startswith(REPAIRED) else 1 - (1 - p) ** n


def udp_checks(what: str, name: str, got: dict[str, Any], count: int, loss: float, p99: float) -> None:
    """UDP of every size: no more lost than the line itself takes from it there and back (four standard deviations of
    room for chance, and a little for the first packets), and the slowest one in a hundred still in time"""
    for size in SIZES:
        g = got[str(size)]
        gone = expected_loss(name, size, loss)
        limit = 100 * (gone + 4 * math.sqrt(gone * (1 - gone) / count)) + 1
        good = g["loss"] <= limit and g["ping"] is not None and g["p99"] <= p99
        check(f"{name}: {size} B packets {what}", good, f"{json.dumps(g)}, may be {limit:.1f}% and {p99:.0f} ms")


def carries() -> bool:
    return bool(helper(["tcp", IR_USER, 6001, "G", 20000, 4])["ok"])


def both(secs: float) -> tuple[bool, float]:
    """TCP and UDP through the tunnel, within `secs`"""
    ok, took = wait(carries, secs, 0.3)
    if ok:
        ok, more = wait(lambda: helper(["udp", IR_USER, 6002, 20, 200, 10])["loss"] < 50, 15, 0.3)
        took += more
    return bool(ok), took


def leftovers(tid: str) -> str:
    out = []
    for n in AGENTS:
        rules = "".join(ns(n, ["iptables", "-t", t, "-S"]) for t in ("filter", "nat", "mangle", "raw"))
        out += [f"{n}: {l}" for l in rules.splitlines() if "KFWD" in l or "kanki-faketcp" in l or "kawg" in l]
        out += [f"{n}: {l.strip()}" for l in ns(n, ["ip", "-o", "link"]).splitlines() if re.search(r": (kawg|kfg)", l)]
        ports = ns(n, ["ss", "-H", "-lntu"])
        out += [f"{n}: {' '.join(l.split())}" for l in ports.splitlines() if re.search(r":(6001|6002|20000|51999)\s", l)]
        rules = ns(n, ["ip", "rule"])
        out += [f"{n}: rule {l}" for l in rules.splitlines() if "lookup 200" in l]
        conf = ROOT / n / "etc_amnezia_amneziawg"
        out += [f"{n}: {p.name}" for p in conf.glob("*.conf")]
    return "; ".join(out)


def both_ends(got: dict[str, Any]) -> str:
    """For the table: loss and p99 of the smallest and of the biggest packets"""
    return " / ".join(f"{got[str(n)]['loss']}% {got[str(n)].get('p99', '-')} ms" for n in (SMALL, WG_PACKET))


def one_case(name: str, spec: dict[str, Any], deep: bool) -> None:
    print(f"\n== {name}", flush=True)
    line(0)
    # the user's machine remembers the MTU of the AmneziaWG tunnel before this one, and would cut its packets itself
    for n in (US, IR, EX):
        ns(n, ["ip", "route", "flush", "cache"])
    row: dict[str, Any] = {"name": name}
    rows.append(row)
    code, t = api.call("POST", "/v1/tunnels", {"name": name[:60], "entry": "ir", "exit": "ex", **spec})
    if not check(f"{name}: made", code == 201, "" if code == 201 else str(t)):
        return
    tid = t["id"]

    def state() -> dict[str, Any]:
        return next(r for r in api.must("GET", "/v1/routes") if r["id"] == tid)

    def fw() -> bool:
        open_ports()
        return bool(state()["up"])

    up, took = wait(fw, 60, 1)
    row["up_s"] = round(took, 1)
    s = state()
    ok = check(f"{name}: comes up", bool(up), f"{took:.0f} s" if up else json.dumps({k: s[k] for k in ("entry_status", "exit_status")}))
    if ok:
        good, _ = both(20)
        ok = check(f"{name}: carries TCP and UDP", good)
    if ok:
        # a clean line
        c0 = cpu()
        d = helper(["tcp", IR_USER, 6001, "G", 30_000_000, 90])
        c1 = cpu()
        u = helper(["tcp", IR_USER, 6001, "P", 10_000_000, 60])
        row.update(down=d["mbit"], up=u["mbit"], cpu_ms_mb=round((c1 - c0) * 1000 / 30))
        check(f"{name}: a 30 MB download is whole", d["ok"], f"{d['mbit']} Mbit/s, {row['cpu_ms_mb']} ms CPU per MB")
        check(f"{name}: a 10 MB upload is whole", u["ok"], f"{u['mbit']} Mbit/s")
        m = helper(["many", IR_USER, 6001, 60])
        check(f"{name}: 60 connections at once", m["ok"], f"{m['good']}/60 in {m['secs']} s")
        g = helper(["udp", IR_USER, 6002, 300, SMALL, 10])
        w = helper(["udp", IR_USER, 6002, 200, WG_PACKET, 5])
        row.update(ping=g["ping"], jit=g.get("jit"), wg_loss=w["loss"])
        check(f"{name}: small packets", g["loss"] <= 1 and g["ping"] is not None and g["ping"] <= 2 * DELAY_MS + 8, json.dumps(g))
        check(f"{name}: WireGuard-sized packets", w["loss"] <= 2 and w["ping"] is not None and w["ping"] <= 2 * DELAY_MS + 8, json.dumps(w))
        # a game and a VPN while others download
        ordered = name.startswith(ORDERED)
        b = helper(["mix", IR_USER, 6001, 6002, 600, 2])
        row.update(busy=both_ends(b["udp"]), busy_mbit=b["mbit"])
        udp_checks("during a download", name, b["udp"], 600, 0, 700 if ordered else 200)
        # a bad line
        line(LOSS)
        time.sleep(1)
        d = helper(["tcp", IR_USER, 6001, "G", 8_000_000, 120])
        m = helper(["mix", IR_USER, 6001, 6002, 500, 0])
        row.update(down3=d["mbit"], lossy=both_ends(m["udp"]))
        check(f"{name}: a download over a line that loses {LOSS}%", d["ok"], f"{d['mbit']} Mbit/s")
        udp_checks("over that line", name, m["udp"], 500, LOSS, 700 if ordered else 120)
        if not ordered:
            b = helper(["mix", IR_USER, 6001, 6002, 600, 2])
            row.update(lossy_busy=both_ends(b["udp"]))
            udp_checks("over that line during a download", name, b["udp"], 600, LOSS, 200)
        line(0)
    if ok and deep:
        # each end restarts, the controller is away, the line is cut
        for n in (EX, IR):
            run(["systemctl", "stop", AGENTS[n]])
            start_agent(n)
            good, took = both(60)
            row[f"back_{n[-2:]}"] = round(took, 1)
            check(f"{name}: back after the {'exit' if n == EX else 'entry'} restarts", good and took < 15, f"{took:.0f} s")
        run(["systemctl", "kill", "-s", "KILL", AGENTS[EX]])
        wait(lambda: run(["systemctl", "is-active", AGENTS[EX]], ok=False).strip() != "active", 10, 0.2)
        start_agent(EX)
        good, took = both(60)
        row["back_crash"] = round(took, 1)
        check(f"{name}: back after the exit crashes", good and took < 40, f"{took:.0f} s")
        cut(True)
        time.sleep(45)
        cut(False)
        good, took = both(60)
        row["back_cut"] = round(took, 1)
        check(f"{name}: back after 45 s without a line", good, f"{took:.0f} s")
    if ok:
        q, _ = wait(lambda: state().get("quality"), 100, 2) if deep else (True, 0)
        check(f"{name}: its quality is measured", bool(q)) if deep else None
        wait(lambda: (state()["entry_status"] or {}).get("links"), 20, 1)
        s = state()
        e, x = s["entry_status"], s["exit_status"]
        check(f"{name}: both ends report it", bool(e and x and e["links"] > 0 and e["rx_bytes"] > 0), json.dumps({"entry": e, "exit": x}))
    row["mem_mb"] = [round(usage(n)[1]) for n in AGENTS]
    api.must("DELETE", f"/v1/tunnels/{tid}")
    left, _ = wait(lambda: not leftovers(tid), 30, 1)
    check(f"{name}: leaves nothing behind", bool(left), leftovers(tid) if not left else "")


def one_way() -> None:
    """The far server of a kernel tunnel starts nothing through it: not on the entry server, not on what is behind it"""
    print("\n== the exit reaches nothing behind the entry", flush=True)
    for name in ("awg direct", "gre"):
        t = api.must("POST", "/v1/tunnels", {"name": name, "entry": "ir", "exit": "ex", **dict(CASES)[name]})

        def up() -> bool:
            open_ports()
            return next(bool(r["up"]) for r in api.must("GET", "/v1/routes") if r["id"] == t["id"])

        wait(up, 60, 1)
        ok, _ = both(20)
        if check(f"{name}: carries before the other way is tried", ok):
            links = ns(EX, ["ip", "-o", "-4", "addr"])
            dev, own = re.search(r"\d+: ((?:kawg|kfg)\S+)\s+inet ([\d.]+)", links).groups()
            entry = own.rsplit(".", 1)[0] + ".1"
            # both of these would answer: the firewall of the entry opens the port at its end, the user's machine has none
            ns(IR, ["iptables", "-A", "INPUT", "-p", "tcp", "--dport", "7070", "-j", "ACCEPT", "-m", "comment", "--comment", "one_way"])
            ns(EX, ["ip", "route", "replace", "172.31.1.1/32", "dev", dev])
            if dev.startswith("kawg"):
                # a server that was taken over sends what it likes into the link
                key = ns(EX, ["awg", "show", dev, "peers"]).strip()
                ns(EX, ["awg", "set", dev, "peer", key, "allowed-ips", f"{entry}/32,172.31.1.1/32"])
            kids = [subprocess.Popen(["ip", "netns", "exec", n, sys.executable, "-I", "-m", "http.server", "7070"], cwd="/run/netns",
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for n in (IR, US)]
            try:
                seen, _ = wait(lambda: "7070" in ns(IR, ["ss", "-H", "-lnt"]) and "7070" in ns(US, ["ss", "-H", "-lnt"]), 10)
                # the user's side does reach the port, so a refusal of the exit is the tunnel's own
                probe = "import socket,sys; socket.create_connection((sys.argv[1], 7070), 3)"
                opens = {who: subprocess.run(["ip", "netns", "exec", n, sys.executable, "-I", "-c", probe, host], capture_output=True, timeout=20).returncode == 0
                         for who, n, host in (("user", US, IR_USER), ("exit to entry", EX, entry), ("exit to user", EX, "172.31.1.1"))}
                check(f"{name}: the exit starts nothing towards the entry", bool(seen) and opens == {"user": True, "exit to entry": False, "exit to user": False}, json.dumps(opens))
                check(f"{name}: ping through the link still answers", "1 received" in ns(EX, ["ping", "-c", "1", "-W", "2", entry], ok=False))
            finally:
                for k in kids:
                    k.kill()
                    k.wait()
                ns(IR, ["iptables", "-D", "INPUT", "-p", "tcp", "--dport", "7070", "-j", "ACCEPT", "-m", "comment", "--comment", "one_way"])
                ns(EX, ["ip", "route", "del", "172.31.1.1/32"], ok=False)
        api.must("DELETE", f"/v1/tunnels/{t['id']}")
        left, _ = wait(lambda: not leftovers(t["id"]), 30, 1)
        check(f"{name}: leaves nothing behind", bool(left), leftovers(t["id"]) if not left else "")


def self_healing() -> None:
    """What another program (or a reboot of the firewall) breaks in the kernel is put back by the agent itself"""
    print("\n== kernel tunnels heal by themselves", flush=True)
    for name in ("awg direct", "nat", "gre"):
        spec = dict(CASES)[name]
        t = api.must("POST", "/v1/tunnels", {"name": name, "entry": "ir", "exit": "ex", **spec})

        def up() -> bool:
            open_ports()
            return next(bool(r["up"]) for r in api.must("GET", "/v1/routes") if r["id"] == t["id"])

        wait(up, 60, 1)
        ok, _ = both(20)
        if not check(f"{name}: carries before it is broken", ok):
            api.must("DELETE", f"/v1/tunnels/{t['id']}")
            continue
        if name == "awg direct":
            dev = next(l.split(":")[1].strip() for l in ns(IR, ["ip", "-o", "link"]).splitlines() if ": kawg" in l)
            ns(IR, ["ip", "link", "del", dev])
        else:
            ns(IR, ["iptables", "-t", "nat", "-F", "KFWD-PRE"])
        check(f"{name}: is really broken", not carries())
        ok, took = both(75)
        check(f"{name}: is put back", ok, f"{took:.0f} s")
        api.must("DELETE", f"/v1/tunnels/{t['id']}")
        left, _ = wait(lambda: not leftovers(t["id"]), 30, 1)
        check(f"{name}: leaves nothing behind after healing", bool(left), leftovers(t["id"]) if not left else "")


def narrow_route() -> None:
    """A route of 1420 that says nothing of it (ICMP lost on the way): a tunnel whose packets are bigger comes up, lets
    the ping through and then hangs at the first full packet"""
    print("\n== a narrower route", flush=True)
    narrow(1420)
    # what the agents measured of the whole route is forgotten with them
    for n in AGENTS:
        run(["systemctl", "stop", AGENTS[n]])
        start_agent(n)
    for name in ("awg direct", "gre", "kcp reverse", "hq reverse", "faketcp reverse", "tcp direct"):
        t = api.must("POST", "/v1/tunnels", {"name": name, "entry": "ir", "exit": "ex", **dict(CASES)[name]})

        def whole() -> bool:
            open_ports()
            return bool(helper(["tcp", IR_USER, 6001, "G", 2_000_000, 20])["ok"])

        ok, took = wait(whole, 90, 1)
        check(f"{name}: a download over a route of 1420", bool(ok), f"{took:.0f} s")
        u = helper(["tcp", IR_USER, 6001, "P", 2_000_000, 30])
        check(f"{name}: an upload over it", u["ok"], json.dumps(u))
        # what the panel fits its users' configs to: the MTU of the interface (none for a Kanki link). A new GRE link
        # has it once both ends measured the route
        most = {"awg direct": 1360, "gre": 1396}.get(name, 0)

        def told() -> list[int]:
            r = next(r for r in api.must("GET", "/v1/routes") if r["id"] == t["id"])
            return [(r[end] or {}).get("mtu", 0) for end in ("entry_status", "exit_status")]

        fits, took = wait(lambda: all(0 < m <= most if most else m == 0 for m in told()), 60, 1)
        check(f"{name}: both ends tell the MTU of the link", bool(fits), f"{told()} after {took:.0f} s")
        w = helper(["udp", IR_USER, 6002, 200, WG_PACKET, 5])
        check(f"{name}: WireGuard-sized packets over it", w["loss"] <= 2, json.dumps(w))
        api.must("DELETE", f"/v1/tunnels/{t['id']}")
        wait(lambda: not leftovers(t["id"]), 30, 1)
    narrow(None)


def without_controller() -> None:
    print("\n== the controller is away", flush=True)
    t = api.must("POST", "/v1/tunnels", {"name": "alone", "entry": "ir", "exit": "ex", **link("hq", conns=2)})
    t2 = api.must("POST", "/v1/tunnels", {"name": "alone-nat", "entry": "ir", "exit": "ex", "kind": "fwd", "mode": "direct", "fwd": {"mode": "nat"}, "tcp": [f"6011:{TCP_PORT}"]})
    wait(lambda: (open_ports(), all(r["up"] for r in api.must("GET", "/v1/routes")))[1], 60, 1)
    run(["systemctl", "stop", "kt-controller"])
    ok, _ = both(10)
    check("the tunnels go on without the controller", ok)
    for n in (EX, IR):
        run(["systemctl", "stop", AGENTS[n]])
        start_agent(n)
    ok, took = both(60)
    check("both agents restart without it from what they kept", ok, f"{took:.0f} s")
    check("the kernel tunnel too", bool(wait(lambda: helper(["tcp", IR_USER, 6011, "G", 20000, 4])["ok"], 30)[0]))
    time.sleep(20)
    log = run(["journalctl", "-u", AGENTS[IR], "--since", "-60s", "--no-pager", "-o", "cat"])
    check("a controller that is away does not fill the log", log.count("sync failed") <= 4, f"{log.count('sync failed')} lines in a minute")
    unit("kt-controller", EX, ["controller"])
    ok, took = wait(lambda: api.call("GET", "/v1/health")[0] == 200 and all(a["online"] for a in api.must("GET", "/v1/agents")), 90, 1)
    check("the agents find it again", bool(ok), f"{took:.0f} s")
    for x in (t, t2):
        api.must("DELETE", f"/v1/tunnels/{x['id']}")
    wait(lambda: not leftovers(""), 30, 1)


def strangers() -> None:
    """Scanners at the controller's door: they neither fill its log nor keep the agents out"""
    print("\n== strangers at the controller", flush=True)
    before = len(run(["journalctl", "-u", "kt-controller", "--no-pager", "-o", "cat"]).splitlines())
    code = (
        "import socket,ssl,time\n"
        f"host=('{EX_NET}',7443)\n"
        "c=ssl.create_default_context(); c.check_hostname=False; c.verify_mode=ssl.CERT_NONE\n"
        "keep=[]\n"
        "for b in (b'GET / HTTP/1.1\\r\\n\\r\\n', b'\\x16\\x03\\x01', b'SSH-2.0-x\\r\\n', b'GET http://x y z\\r\\n\\r\\n', b'\\x00'*40):\n"
        "    for _ in range(20):\n"
        "        s=socket.create_connection(host,5); s.sendall(b); s.close()\n"
        "        t=c.wrap_socket(socket.create_connection(host,5)); t.sendall(b); t.close()\n"
        "for _ in range(1100):\n"
        "    try: keep.append(c.wrap_socket(socket.create_connection(host,5)))\n"
        "    except OSError: pass\n"
        "print('open',len(keep),flush=True)\n"
        "time.sleep(60)\n"
    )
    p = subprocess.Popen(["ip", "netns", "exec", IR, sys.executable, "-I", "-c", code], stdout=subprocess.PIPE, text=True)
    first = (p.stdout.readline() if p.stdout else "").strip()
    time.sleep(35)
    a = api.call("GET", "/v1/agents")
    check("the agents stay online while strangers hold connections", a[0] == 200 and all(x["online"] for x in a[1]), f"{first}; {a[0]}")
    p.kill()
    p.wait()
    lines = len(run(["journalctl", "-u", "kt-controller", "--no-pager", "-o", "cat"]).splitlines()) - before
    check("strangers do not fill the controller's log", lines <= 20, f"{lines} lines")
    ok, _ = wait(lambda: api.call("GET", "/v1/agents")[0] == 200, 40, 1)
    check("the controller answers after them", bool(ok))


def idle() -> None:
    """Many tunnels at once, nobody on them: what they cost the server"""
    print("\n== every kind at once, idle", flush=True)
    made = []
    for i, (tr, more) in enumerate((("tcp", {"conns": 4}), ("wss", {"conns": 2}), ("h2", {"conns": 2}), ("kcp", {}), ("hq", {}), ("game", {}), ("faketcp", {}))):
        made.append(api.must("POST", "/v1/tunnels", {"name": tr, "entry": "ir", "exit": "ex", "transport": tr, "tcp": [f"{6100 + i}:{TCP_PORT}"], "udp": [f"{6100 + i}:{UDP_PORT}"], **more})["id"])
    made.append(api.must("POST", "/v1/tunnels", {"name": "awg", "entry": "ir", "exit": "ex", "kind": "awg", "mode": "direct", "awg": {"port": 51990, "fwd_udp": [f"6120:{UDP_PORT}"], "nat_exit": True, "keepalive": 25}})["id"])
    made.append(api.must("POST", "/v1/tunnels", {"name": "gre", "entry": "ir", "exit": "ex", "kind": "fwd", "mode": "direct", "fwd": {"mode": "gre"}, "udp": [f"6121:{UDP_PORT}"]})["id"])
    ok, took = wait(lambda: (open_ports(), all(r["up"] for r in api.must("GET", "/v1/routes")))[1], 90, 1)
    check("nine tunnels are up together", bool(ok), f"{took:.0f} s")
    for i in range(7):
        g = helper(["udp", IR_USER, 6100 + i, 50, 160, 10])
        check(f"UDP through number {i + 1} beside the others", g["loss"] <= 4, json.dumps(g))
    time.sleep(20)
    c0 = {n: usage(n)[0] for n in AGENTS}
    time.sleep(60)
    for n in AGENTS:
        c, mem = usage(n)
        pct = (c - c0[n]) / 60 * 100
        check(f"{'entry' if n == IR else 'exit'}: nine idle tunnels cost little", pct < 6 and mem < 120, f"{pct:.1f}% of one CPU, {mem:.0f} MB")
    for tid in made:
        api.must("DELETE", f"/v1/tunnels/{tid}")
    left, _ = wait(lambda: not leftovers(""), 30, 1)
    check("nothing is left of them", bool(left), leftovers("") if not left else "")


def tidy() -> None:
    """What the last release forgets when a tunnel is deleted must not stand in the way of the next one"""
    for n in AGENTS:
        for t in ("filter", "nat", "mangle", "raw"):
            for l in ns(n, ["iptables", "-t", t, "-S"]).splitlines():
                if l.startswith("-A ") and re.search(r"KFWD|kanki-faketcp|kawg|kfg", l):
                    ns(n, ["iptables", "-t", t, "-D", *shlex.split(l)[1:]], ok=False)
        for l in ns(n, ["ip", "-o", "link"]).splitlines():
            m = re.search(r": ((?:kawg|kfg)[^:@]*)", l)
            if m:
                ns(n, ["ip", "link", "del", m.group(1)], ok=False)


def mixed() -> None:
    """Servers are updated one after the other: while one end still runs the last release, every tunnel keeps working,
    and it is back at once when that end is updated too"""
    old = os.environ.get("OLD", "")
    if not check("the last release is here", bool(old) and Path(old).exists(), old):
        return
    shutil.copy(old, BIN_OLD)
    os.chmod(BIN_OLD, 0o755)
    print(run([BIN_OLD, "version"], ok=False).strip(), "with", run([BIN, "version"], ok=False).strip(), flush=True)
    for n, where in ((IR, "entry"), (EX, "exit")):
        run(["systemctl", "stop", AGENTS[n]])
        start_agent(n, BIN_OLD)
        for name, spec in CASES:
            who = f"{name}, the {where} not updated yet"
            code, t = api.call("POST", "/v1/tunnels", {"name": name[:60], "entry": "ir", "exit": "ex", **spec})
            if not check(f"{who}: made", code == 201, "" if code == 201 else str(t)):
                continue
            tid = t["id"]

            def up() -> bool:
                open_ports()
                return carries()

            ok, took = wait(up, 90, 1)
            if check(f"{who}: carries", bool(ok), f"{took:.0f} s"):
                d = helper(["tcp", IR_USER, 6001, "G", 5_000_000, 60])
                g = helper(["udp", IR_USER, 6002, 200, SMALL, 10])
                w = helper(["udp", IR_USER, 6002, 200, WG_PACKET, 5])
                check(f"{who}: TCP and UDP are whole", d["ok"] and max(g["loss"], w["loss"]) <= 2, json.dumps({"tcp": d, "udp": g, "wireguard": w}))
                # that end is updated: its service is stopped and the new program takes over
                run(["systemctl", "stop", AGENTS[n]])
                start_agent(n)
                good, took = both(60)
                check(f"{who}: back after its update", good and took < 45, f"{took:.0f} s")
                run(["systemctl", "stop", AGENTS[n]])
                start_agent(n, BIN_OLD)
            api.must("DELETE", f"/v1/tunnels/{tid}")
            if not wait(lambda: not leftovers(tid), 12, 1)[0]:
                tidy()
        run(["systemctl", "stop", AGENTS[n]])
        start_agent(n)


def table() -> None:
    cols = ["name", "up_s", "down", "up", "cpu_ms_mb", "ping", "jit", "wg_loss", "busy", "busy_mbit", "down3", "lossy", "lossy_busy", "back_ex", "back_ir", "back_crash", "back_cut", "mem_mb"]
    out = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    out += ["| " + " | ".join(str(r.get(c, "")) for c in cols) + " |" for r in rows]
    text = "\n".join(out)
    print("\n" + text, flush=True)
    f = os.environ.get("GITHUB_STEP_SUMMARY")
    if f:
        with open(f, "a", encoding="utf8") as h:
            h.write(f"{len(passed)} ok, {len(failed)} failed\n\n{text}\n\n" + "".join(f"- FAIL {x}\n" for x in failed))


def main() -> int:
    if len(sys.argv) > 2 and sys.argv[1] == "--job":
        kind, *args = json.loads(sys.argv[2])
        print(json.dumps(JOBS[kind](*args)))
        return 0
    if len(sys.argv) > 1 and sys.argv[1] == "--serve":
        serve()
        return 0
    if os.environ.get("KANKI_LIVE_TEST") != "1" or os.geteuid() != 0 or len(sys.argv) < 2:
        print(__doc__)
        return 2
    only, part = os.environ.get("ONLY", ""), os.environ.get("PART", "")
    cases = [c for c in CASES if only in c[0] and (not part or any(c[0].startswith(x) for x in PARTS[part][0]))]
    network()
    far = subprocess.Popen(["ip", "netns", "exec", EX, sys.executable, "-I", str(Path(__file__).resolve()), "--serve"])
    try:
        install(sys.argv[1])
        for name, spec in cases:
            try:
                one_case(name, spec, deep=name in DEEP)
            except (RuntimeError, subprocess.TimeoutExpired, OSError, ValueError, StopIteration) as e:
                check(f"{name}: the test itself", False, str(e)[:600])
                for t in api.must("GET", "/v1/tunnels"):
                    api.must("DELETE", f"/v1/tunnels/{t['id']}")
        for more in [] if only else [f for k, p in PARTS.items() if part in ("", k) for f in p[1]]:
            try:
                more()
            except (RuntimeError, subprocess.TimeoutExpired, OSError, ValueError, StopIteration) as e:
                check(f"{more.__name__}: the test itself", False, str(e)[:600])
                for t in api.must("GET", "/v1/tunnels"):
                    api.must("DELETE", f"/v1/tunnels/{t['id']}")
    finally:
        far.kill()
        table()
    for n in AGENTS.values():
        bad = [l for l in run(["journalctl", "-u", n, "--no-pager", "-o", "cat"]).splitlines() if "panicked" in l]
        check(f"{n}: no panic", not bad, "; ".join(bad[:3]))
    print(f"\n{len(passed)} ok, {len(failed)} failed")
    for f in failed:
        print("  FAIL " + f)
    return 1 if failed else 0


# the slow part (restarts, a cut line) once for every way of carrying
DEEP = {"tcp reverse, 4 links", "wss reverse, spoofed name, cut hello", "h2 reverse, cut hello", "kcp reverse", "hq reverse", "game direct, FEC auto", "faketcp reverse", "awg direct", "nat", "gre"}

# what each part of the test runs (the parts run side by side in the CI): the tunnels by name, then the rest
PARTS: dict[str, tuple[tuple[str, ...], tuple[Callable[[], None], ...]]] = {
    "stream": (("tcp", "wss", "h2"), ()),
    "udp": (("kcp", "hq", "game", "faketcp"), ()),
    "kernel": (("awg", "nat", "gre"), (one_way, self_healing, narrow_route)),
    "whole": ((), (without_controller, strangers, idle)),
    "mixed": ((), (mixed,)),
}

if __name__ == "__main__":
    sys.exit(main())
