#!/usr/bin/env python3
"""Protocol helpers for Lab K (EXP-56 fresh unseen test set for TAC-Gate v2).

Distinct protocols/patterns from Labs A-H and Lab J:
  - UDP stop-and-wait ACK chat with keepalives (port 63101)
  - HTTPS short-polling JSON chat (port 63102)
  - 3-connection TLS asset-fetching browser simulation (h1_tls_assets)
  - Serial HTTP/1.1 document-walk simulation (h1_serial_doc)
  - Selective IMAP4_SSL header+body reader with think time (pyimap_idle)
  - Constant-rate 700 B @ 50 pps IP-TFS UDP stream (port 63103)
  - Raw ICMP tiny-varying payload probe (16..96 B)
"""
from __future__ import annotations

import http.client
import http.server
import imaplib
import json
import os
import random
import re
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time

UDPACK_PORT = 63101
POLL_PORT = 63102
IPTFS_PORT = 63103


def rand_text(lo: int = 8, hi: int = 120) -> str:
    return "".join(random.choice("abcdefghijklmnopqrstuvwxyz0123456789   ") for _ in range(random.randint(lo, hi)))


def pause(lo: float, hi: float) -> None:
    time.sleep(lo + random.random() * (hi - lo))


class Hub:
    def __init__(self) -> None:
        self.cv = threading.Condition()
        self.msgs: list[str] = []
        threading.Thread(target=self._bot, daemon=True).start()

    def _bot(self) -> None:
        while True:
            pause(1.0, 4.5)
            with self.cv:
                self.msgs.append(rand_text())
                self.cv.notify_all()

    def since(self, idx: int) -> tuple[list[str], int]:
        with self.cv:
            return self.msgs[idx:], len(self.msgs)


def serve() -> None:
    hub = Hub()

    def run_udpack() -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", UDPACK_PORT))
        s.settimeout(0.5)
        peer = None
        seen = len(hub.msgs)
        while True:
            try:
                data, peer = s.recvfrom(4096)
                try:
                    msg = json.loads(data.decode("utf-8", errors="ignore"))
                except ValueError:
                    msg = {}
                if msg.get("op") == "msg":
                    s.sendto(json.dumps({"op": "ack", "seq": msg.get("seq", 0)}).encode(), peer)
                elif msg.get("op") == "ka":
                    s.sendto(b'{"op":"ka_ack"}', peer)
            except socket.timeout:
                pass
            if peer:
                new, seen = hub.since(seen)
                for m in new:
                    s.sendto(json.dumps({"op": "push", "body": m}).encode(), peer)

    class PollHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_GET(self):
            new, total = hub.since(max(0, len(hub.msgs) - 2))
            b = json.dumps({"n": total, "items": new}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            b = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

    class TS(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/tmp/tls/c.pem", "/tmp/tls/k.pem")
    httpd = TS(("0.0.0.0", POLL_PORT), PollHandler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)

    threading.Thread(target=run_udpack, daemon=True).start()
    httpd.serve_forever()


def c_udpack(host: str, dur: float) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.25)
    end = time.time() + dur
    seq = 0
    nxt_msg = time.time() + 0.3
    nxt_ka = time.time() + 3.0
    while time.time() < end:
        now = time.time()
        if now >= nxt_ka:
            s.sendto(b'{"op":"ka"}', (host, UDPACK_PORT))
            nxt_ka = now + 3.0
        if now >= nxt_msg:
            seq += 1
            s.sendto(json.dumps({"op": "msg", "seq": seq, "txt": rand_text(10, 140)}).encode(), (host, UDPACK_PORT))
            nxt_msg = now + 0.9 + random.random() * 3.8
        try:
            s.recvfrom(4096)
        except socket.timeout:
            pass
    s.close()


def c_httppoll(host: str, dur: float) -> None:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    end = time.time() + dur
    nxt_post = time.time() + 0.5
    while time.time() < end:
        c = http.client.HTTPSConnection(host, POLL_PORT, timeout=10, context=ctx)
        try:
            if time.time() >= nxt_post:
                c.request("POST", "/msg", body=json.dumps({"txt": rand_text(12, 160)}).encode())
                c.getresponse().read()
                nxt_post = time.time() + 1.5 + random.random() * 4.0
            else:
                c.request("GET", "/updates")
                c.getresponse().read()
        finally:
            c.close()
        pause(1.0, 2.6)


def c_h1_tls_assets(host: str, dur: float) -> None:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    end = time.time() + dur
    while time.time() < end:
        c = http.client.HTTPSConnection(host, 8443, timeout=15, context=ctx)
        c.request("GET", f"/page{random.randrange(36)}.html")
        page = c.getresponse().read().decode("utf-8", errors="ignore")
        c.close()
        urls = re.findall(r'(?:src|href)="(assets/[^"]+)"', page)
        lock = threading.Lock()

        def worker():
            k = http.client.HTTPSConnection(host, 8443, timeout=15, context=ctx)
            try:
                while True:
                    with lock:
                        if not urls:
                            return
                        u = urls.pop()
                    k.request("GET", "/" + u)
                    k.getresponse().read()
            finally:
                k.close()

        ts = [threading.Thread(target=worker) for _ in range(3)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        pause(1.5, 4.0)


def c_h1_serial_doc(host: str, dur: float) -> None:
    end = time.time() + dur
    page = "page0.html"
    while time.time() < end:
        c = http.client.HTTPConnection(host, 8080, timeout=15)
        try:
            c.request("GET", "/" + page)
            html = c.getresponse().read().decode("utf-8", errors="ignore")
        finally:
            c.close()
        links = re.findall(r'href="(page\d+\.html)"', html)
        page = random.choice(links) if links else f"page{random.randrange(36)}.html"
        pause(0.8, 3.0)


def c_pyimap_idle(host: str, dur: float) -> None:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    end = time.time() + dur
    while time.time() < end:
        m = imaplib.IMAP4_SSL(host, 993, ssl_context=ctx)
        try:
            m.login("lab", "lab")
            m.select("INBOX")
            _, d = m.search(None, "ALL")
            ids = d[0].split()
            if ids:
                pick = random.sample(ids, min(len(ids), random.randint(1, 3)))
                for i in pick:
                    m.fetch(i, "(BODY.PEEK[HEADER])")
                    pause(0.2, 0.8)
                    m.fetch(i, "(RFC822)")
                    pause(0.4, 1.5)
            m.logout()
        except OSError:
            pass
        pause(1.5, 4.0)


def c_iptfs700(host: str, dur: float) -> None:
    """Constant-rate 700 B inner IP packet @ 50 pps (RFC 9347 IP-TFS)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    payload = b"\x00" * 672  # 672 + 20 IP + 8 UDP = 700 B inner IP packet
    interval = 0.02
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


def c_pingtiny(host: str, dur: float) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    end = time.time() + dur
    seq = 0
    pid = os.getpid() & 0xFFFF
    try:
        while time.time() < end:
            seq += 1
            body = os.urandom(random.randint(16, 96))
            hdr = struct.pack("!BBHHH", 8, 0, 0, pid, seq & 0xFFFF)
            buf = hdr + body + (b"\x00" if len(body) % 2 else b"")
            csum = sum(struct.unpack(f"!{len(buf) // 2}H", buf))
            csum = (csum >> 16) + (csum & 0xFFFF)
            csum += csum >> 16
            s.sendto(struct.pack("!BBHHH", 8, 0, ~csum & 0xFFFF, pid, seq & 0xFFFF) + body, (host, 0))
            pause(0.15, 1.8)
    finally:
        s.close()


CLIENTS = {
    "udpack": c_udpack,
    "httppoll": c_httppoll,
    "h1_tls_assets": c_h1_tls_assets,
    "h1_serial_doc": c_h1_serial_doc,
    "pyimap_idle": c_pyimap_idle,
    "iptfs700": c_iptfs700,
    "pingtiny": c_pingtiny,
}


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "serve":
        serve()
    elif cmd in CLIENTS:
        CLIENTS[cmd](sys.argv[2], float(sys.argv[3]))
    else:
        sys.exit(__doc__)
