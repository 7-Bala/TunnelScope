#!/usr/bin/env python3
"""Servers and clients for Lab J (EXP-55 final unseen test set for TAC-Gate).

Uses stdlib only; each protocol exchange is genuinely distinct from Labs A-H:
  - STOMP 1.2 text-frame chat broker/client (port 61613)
  - Length-prefixed TLS JSON chat broker/client (port 61614)
  - Constant-rate IP-TFS-like UDP stream simulator (port 61615, RFC 9347 test only)
  - PMTU-style varying-size ICMP echo client (raw ICMP)
"""
from __future__ import annotations

import json
import os
import random
import socket
import ssl
import struct
import sys
import threading
import time

STOMP_PORT = 61613
TLSCHAT_PORT = 61614
IPTFS_PORT = 61615


def rand_text(lo: int = 8, hi: int = 160) -> str:
    return "".join(random.choice("abcdefghijklmnopqrstuvwxyz     ") for _ in range(random.randint(lo, hi)))


def pause(lo: float, hi: float) -> None:
    time.sleep(lo + random.random() * (hi - lo))


def build_site() -> None:
    rnd = random.Random(55)
    for d in ("/srv/site/assets", "/srv/files"):
        os.makedirs(d, exist_ok=True)
    if os.path.exists("/srv/site/index.html"):
        return
    sizes = [2_000, 6_000, 14_000, 32_000, 75_000, 140_000, 260_000]
    for i in range(120):
        ext = rnd.choice(["jpg", "png", "js", "css"])
        with open(f"/srv/site/assets/r{i}.{ext}", "wb") as f:
            f.write(os.urandom(rnd.choice(sizes)))
    assets = sorted(os.listdir("/srv/site/assets"))
    for p in range(36):
        chosen = rnd.sample(assets, rnd.randint(8, 28))
        tags = []
        for a in chosen:
            if a.endswith(".js"):
                tags.append(f'<script src="assets/{a}"></script>')
            elif a.endswith(".css"):
                tags.append(f'<link rel="stylesheet" href="assets/{a}">')
            else:
                tags.append(f'<img src="assets/{a}" alt="img">')
        links = " ".join(f'<a href="page{rnd.randrange(36)}.html">link{j}</a>' for j in range(5))
        body = " ".join("corpus" for _ in range(rnd.randint(150, 3500)))
        with open(f"/srv/site/page{p}.html", "w") as f:
            f.write(f"<!doctype html><html><head><title>LabJ {p}</title></head><body><p>{body}</p>{links}{''.join(tags)}</body></html>")
    with open("/srv/site/index.html", "w") as f:
        f.write('<a href="page0.html">home</a>')
    with open("/srv/files/archive.bin", "wb") as f:
        for _ in range(200):
            f.write(os.urandom(1 << 20))


class Hub:
    def __init__(self) -> None:
        self.cv = threading.Condition()
        self.msgs: list[str] = []
        threading.Thread(target=self._bot, daemon=True).start()

    def _bot(self) -> None:
        while True:
            pause(0.7, 4.5)
            with self.cv:
                self.msgs.append(rand_text())
                self.cv.notify_all()

    def wait(self, seen: int, timeout: float) -> tuple[list[str], int]:
        with self.cv:
            self.cv.wait_for(lambda: len(self.msgs) > seen, timeout)
            return self.msgs[seen:], len(self.msgs)


def _recv_exact(conn: socket.socket, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def serve() -> None:
    hub = Hub()

    # 1. STOMP 1.2 broker
    def handle_stomp(conn: socket.socket) -> None:
        seen = len(hub.msgs)
        conn.settimeout(0.4)
        buf = b""
        sub_id = "0"
        try:
            while True:
                try:
                    data = conn.recv(4096)
                    if not data:
                        return
                    buf += data
                    while b"\x00" in buf:
                        raw, buf = buf.split(b"\x00", 1)
                        frame = raw.lstrip(b"\r\n").decode("utf-8", errors="ignore")
                        if frame.startswith("CONNECT") or frame.startswith("STOMP"):
                            conn.sendall(b"CONNECTED\nversion:1.2\nheart-beat:5000,5000\n\n\x00")
                        elif frame.startswith("SUBSCRIBE"):
                            for line in frame.splitlines():
                                if line.startswith("id:"):
                                    sub_id = line.split(":", 1)[1].strip()
                        elif frame.startswith("SEND"):
                            conn.sendall(b"RECEIPT\nreceipt-id:ok\n\n\x00")
                        elif frame.startswith("DISCONNECT"):
                            return
                except socket.timeout:
                    pass
                new, seen = hub.wait(seen, 0.01)
                for m in new:
                    body = m.encode("utf-8")
                    hdr = (
                        f"MESSAGE\nsubscription:{sub_id}\nmessage-id:{seen}\n"
                        f"destination:/topic/room\ncontent-length:{len(body)}\n\n"
                    ).encode("utf-8")
                    conn.sendall(hdr + body + b"\x00")
        except OSError:
            pass
        finally:
            conn.close()

    def run_stomp() -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", STOMP_PORT))
        s.listen()
        while True:
            c, _ = s.accept()
            threading.Thread(target=handle_stomp, args=(c,), daemon=True).start()

    # 2. Length-prefixed TLS JSON chat broker
    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_ctx.load_cert_chain("/tmp/tls/c.pem", "/tmp/tls/k.pem")

    def handle_tlschat(raw_conn: socket.socket) -> None:
        seen = len(hub.msgs)
        try:
            conn = tls_ctx.wrap_socket(raw_conn, server_side=True)
        except OSError:
            raw_conn.close()
            return
        conn.settimeout(0.4)
        try:
            while True:
                try:
                    hdr = _recv_exact(conn, 4)
                    if hdr is None:
                        return
                    length = struct.unpack("!I", hdr)[0]
                    if length > 65536:
                        return
                    body = _recv_exact(conn, length)
                    if body is None:
                        return
                    ack = json.dumps({"op": "ack", "ts": round(time.time(), 2)}).encode()
                    conn.sendall(struct.pack("!I", len(ack)) + ack)
                except socket.timeout:
                    pass
                new, seen = hub.wait(seen, 0.01)
                for m in new:
                    pkt = json.dumps({"op": "msg", "seq": seen, "body": m}).encode()
                    conn.sendall(struct.pack("!I", len(pkt)) + pkt)
        except OSError:
            pass
        finally:
            conn.close()

    def run_tlschat() -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", TLSCHAT_PORT))
        s.listen()
        while True:
            c, _ = s.accept()
            threading.Thread(target=handle_tlschat, args=(c,), daemon=True).start()

    threading.Thread(target=run_stomp, daemon=True).start()
    threading.Thread(target=run_tlschat, daemon=True).start()
    while True:
        time.sleep(3600)


def c_stomp(host: str, dur: float) -> None:
    s = socket.create_connection((host, STOMP_PORT), timeout=10)
    s.settimeout(0.3)
    s.sendall(b"CONNECT\naccept-version:1.2\nhost:labj-b\nheart-beat:5000,5000\n\n\x00")
    time.sleep(0.2)
    s.sendall(b"SUBSCRIBE\nid:sub-1\ndestination:/topic/room\nack:auto\n\n\x00")
    end = time.time() + dur
    nxt = time.time() + 0.5
    hb = time.time() + 5.0
    try:
        while time.time() < end:
            now = time.time()
            if now >= hb:
                s.sendall(b"\n")
                hb = now + 5.0
            if now >= nxt:
                body = rand_text(10, 180).encode("utf-8")
                frame = (
                    f"SEND\ndestination:/topic/room\ncontent-type:text/plain\n"
                    f"content-length:{len(body)}\n\n"
                ).encode("utf-8") + body + b"\x00"
                s.sendall(frame)
                nxt = now + 0.8 + random.random() * 4.5
            try:
                s.recv(4096)
            except socket.timeout:
                pass
        s.sendall(b"DISCONNECT\n\n\x00")
    except OSError:
        pass
    finally:
        s.close()


def c_tlschat(host: str, dur: float) -> None:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((host, TLSCHAT_PORT), timeout=10)
    s = ctx.wrap_socket(raw, server_hostname="labj-b")
    s.settimeout(0.3)
    end = time.time() + dur
    nxt = time.time() + 0.4
    try:
        while time.time() < end:
            now = time.time()
            if now >= nxt:
                payload = json.dumps({"op": "send", "msg": rand_text(12, 220)}).encode()
                s.sendall(struct.pack("!I", len(payload)) + payload)
                nxt = now + 0.9 + random.random() * 4.2
            try:
                hdr = _recv_exact(s, 4)
                if hdr:
                    length = struct.unpack("!I", hdr)[0]
                    if length <= 65536:
                        _recv_exact(s, length)
            except socket.timeout:
                pass
    except OSError:
        pass
    finally:
        s.close()


def c_iptfs(host: str, dur: float) -> None:
    """Constant-rate, constant-size UDP stream (RFC 9347 IP-TFS framing test)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    payload = b"\x00" * 872  # 872 + 20 IP + 8 UDP = 900 B inner IP packet
    interval = 0.01  # 100 pps constant
    end = time.monotonic() + dur
    nxt = time.monotonic()
    try:
        while nxt < end:
            s.sendto(payload, (host, IPTFS_PORT))
            nxt += interval
            slp = nxt - time.monotonic()
            if slp > 0:
                time.sleep(slp)
    finally:
        s.close()


def c_pmtu(host: str, dur: float) -> None:
    """PMTU-style varying-size ICMP echo probe sequence."""
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    sizes = [32, 64, 128, 256, 512, 768, 1024, 1280, 1400]
    end = time.time() + dur
    seq = 0
    pid = os.getpid() & 0xFFFF
    try:
        while time.time() < end:
            seq += 1
            body = os.urandom(random.choice(sizes))
            hdr = struct.pack("!BBHHH", 8, 0, 0, pid, seq & 0xFFFF)
            buf = hdr + body
            if len(buf) % 2:
                buf += b"\x00"
            csum = sum(struct.unpack(f"!{len(buf) // 2}H", buf))
            csum = (csum >> 16) + (csum & 0xFFFF)
            csum += csum >> 16
            s.sendto(struct.pack("!BBHHH", 8, 0, ~csum & 0xFFFF, pid, seq & 0xFFFF) + body, (host, 0))
            pause(0.25, 0.9)
    finally:
        s.close()


CLIENTS = {
    "stomp": c_stomp,
    "tlschat": c_tlschat,
    "iptfs": c_iptfs,
    "pmtu": c_pmtu,
}


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "site":
        build_site()
    elif cmd == "serve":
        serve()
    elif cmd in CLIENTS:
        CLIENTS[cmd](sys.argv[2], float(sys.argv[3]))
    else:
        sys.exit(__doc__)
