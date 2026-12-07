"""Regression tests for runtime, concurrency, and resource fixes in tshark, intel lookup, and live monitor."""
from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import zlib
from pathlib import Path

import pytest

from tunnelscope import cli, net
from tunnelscope.api import server as api_server
from tunnelscope.errors import DependencyError, InputError
from tunnelscope.ingest import tshark
from tunnelscope.intel import lookup as intel_lookup
from tunnelscope.ledger import ledger as ledger_mod
from tunnelscope.live.live import LiveMonitor

ROOT = Path(__file__).resolve().parents[1]
CAP = ROOT / "testbed" / "captures"
FIX_INTEL = ROOT / "tests" / "fixtures" / "intel"
GOOD_PCAP = CAP / "classical-baseline.pcap"
ALT_PCAP = CAP / "pq-mlkem768.pcap"


def _track_profiles(monkeypatch) -> list[str]:
    created: list[str] = []
    orig = tshark._empty_profile

    def tracked() -> str:
        p = orig()
        created.append(p)
        return p

    monkeypatch.setattr(tshark, "_empty_profile", tracked)
    return created


# --------------------------------------------------------------------------- #
# 1. tunnelscope/ingest/tshark.py                                             #
# --------------------------------------------------------------------------- #

def test_run_isolated_cleans_up_profile_dir_on_success_and_preserves_env(monkeypatch):
    monkeypatch.setenv("TUNNELSCOPE_SECRET_TOKEN", "must-not-leak")
    created = _track_profiles(monkeypatch)
    proc = tshark.run_isolated(
        [
            sys.executable,
            "-c",
            (
                "import os, pathlib; "
                "wc = os.environ['WIRESHARK_CONFIG_DIR']; "
                "hm = os.environ['HOME']; "
                "assert wc == hm and pathlib.Path(wc).is_dir(); "
                "pathlib.Path(wc, 'written-by-child.txt').write_text('x'); "
                "assert not [k for k in os.environ if k.startswith('TUNNELSCOPE')]; "
                "print(wc)"
            ),
        ],
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    assert len(created) == 1
    used_profile = proc.stdout.strip()
    assert used_profile == created[0]
    assert Path(used_profile).name.startswith("tunnelscope-wireshark-profile-")
    assert not Path(used_profile).exists()


def test_run_isolated_cleans_up_profile_dir_on_timeout(monkeypatch, tmp_path):
    created = _track_profiles(monkeypatch)
    marker = tmp_path / "saw-profile.txt"
    with pytest.raises(subprocess.TimeoutExpired):
        tshark.run_isolated(
            [
                sys.executable,
                "-c",
                (
                    "import os, pathlib, time; "
                    "p = os.environ['WIRESHARK_CONFIG_DIR']; "
                    "assert pathlib.Path(p).is_dir(); "
                    f"pathlib.Path({str(marker)!r}).write_text(p); "
                    "time.sleep(5)"
                ),
            ],
            timeout=1,
        )
    assert len(created) == 1
    assert marker.read_text() == created[0]
    assert not Path(created[0]).exists()


def test_run_isolated_cleans_up_profile_dir_on_exception(monkeypatch):
    created = _track_profiles(monkeypatch)

    def boom(*_args, **_kwargs):
        raise OSError("spawn failed")

    monkeypatch.setattr(tshark.subprocess, "run", boom)
    with pytest.raises(OSError, match="spawn failed"):
        tshark.run_isolated(["tshark", "-v"], timeout=5)
    assert len(created) == 1
    assert not Path(created[0]).exists()


def test_clear_cache_and_truncated_are_protected_by_cache_lock():
    tshark.clear_cache()
    entered = threading.Event()
    finished = threading.Event()

    def run_clear():
        entered.set()
        tshark.clear_cache()
        finished.set()

    with tshark._CACHE_LOCK:
        th = threading.Thread(target=run_clear)
        th.start()
        assert entered.wait(timeout=2)
        time.sleep(0.05)
        assert not finished.is_set(), "clear_cache() did not synchronize on _CACHE_LOCK"
    th.join(timeout=2)
    assert finished.is_set()


def test_concurrent_truncated_cache_and_clear_cache_under_threads(tmp_path):
    tshark.clear_cache()
    p = tmp_path / "cut.pcap"
    raw = GOOD_PCAP.read_bytes()
    p.write_bytes(raw[: len(raw) // 2 + 7])

    errors: list[BaseException] = []
    stop = threading.Event()

    def reader():
        try:
            while not stop.is_set():
                tshark.ike_messages(str(p))
                tshark.is_truncated(str(p))
        except BaseException as exc:
            errors.append(exc)

    def clearer():
        try:
            for _ in range(25):
                tshark.clear_cache()
                time.sleep(0.005)
        except BaseException as exc:
            errors.append(exc)
        finally:
            stop.set()

    threads = [threading.Thread(target=reader) for _ in range(4)] + [threading.Thread(target=clearer)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=30)
    tshark.clear_cache()
    assert not errors


# --------------------------------------------------------------------------- #
# 2. tunnelscope/intel/lookup.py                                              #
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "payload",
    [
        b"{not valid json",
        b"",
        b"\xff\xfe\x00\x01",
        b"null",
        b"[]",
        b"{}",
        b'{"fetched_at": "bad-type", "data": []}',
        b'{"fetched_at": NaN, "data": []}',
        b'{"fetched_at": 9999999999}',
    ],
)
def test_corrupt_intel_cache_falls_back_cleanly_offline_and_heals_online(monkeypatch, tmp_path, payload):
    monkeypatch.setenv("TUNNELSCOPE_INTEL_DIR", str(tmp_path / "intel"))
    cache_dir = intel_lookup.cache_dir()
    cache_dir.mkdir(parents=True, exist_ok=True)
    for key in ("nvd2-strongswan", "euvd-strongswan", "cisa-kev"):
        intel_lookup._path(key).write_bytes(payload)

    # Offline: must not raise JSONDecodeError / UnicodeDecodeError / KeyError / TypeError
    monkeypatch.setenv(net.ENV, "off")
    off_res = intel_lookup.lookup("strongSwan")
    assert off_res["status"] == "INFERRED"
    assert {v["status"] for v in off_res["sources"].values()} == {"unavailable"}

    # Online: recovers from corrupt files, fetches fresh data, and overwrites atomically
    def fake_http(url, **_kw):
        if "services.nvd.nist.gov" in url:
            return json.loads((FIX_INTEL / "nvd_strongswan.json").read_text())
        if "euvdservices" in url:
            return json.loads((FIX_INTEL / "euvd_strongswan.json").read_text())
        if "known_exploited" in url:
            return json.loads((FIX_INTEL / "cisa_kev.json").read_text())
        raise AssertionError(url)

    monkeypatch.setattr(net, "http_json", fake_http)
    monkeypatch.setenv(net.ENV, "on")
    on_res = intel_lookup.lookup("strongSwan")
    assert {v["status"] for v in on_res["sources"].values()} == {"fresh"}
    assert on_res["counts"]["total"] == 4
    for key in ("nvd2-strongswan", "euvd-strongswan", "cisa-kev"):
        parsed = json.loads(intel_lookup._path(key).read_text())
        assert isinstance(parsed["fetched_at"], float) and "data" in parsed


def test_atomic_write_preserves_existing_file_on_replace_failure(monkeypatch, tmp_path):
    target = tmp_path / "cache" / "sample.json"
    intel_lookup._atomic_write_text(target, '{"ok": 1}')
    assert target.read_text() == '{"ok": 1}'

    def fail_replace(_src, _dst):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(intel_lookup.os, "replace", fail_replace)
    with pytest.raises(OSError, match="simulated replace failure"):
        intel_lookup._atomic_write_text(target, '{"ok": 2}')

    assert target.read_text() == '{"ok": 1}'
    assert [p.name for p in target.parent.iterdir()] == ["sample.json"]


def test_lookup_timeout_is_per_call_and_thread_safe(monkeypatch, tmp_path):
    monkeypatch.setenv("TUNNELSCOPE_INTEL_DIR", str(tmp_path / "intel"))
    monkeypatch.setenv(net.ENV, "on")

    seen: dict[str, list[float]] = {"strongswan": [], "libreswan": [], "kev": []}
    seen_lock = threading.Lock()
    barrier = threading.Barrier(2)

    def fake_http(url, **kw):
        t = kw.get("timeout")
        if "strongswan" in url:
            barrier.wait(timeout=5)
            time.sleep(0.03)
            with seen_lock:
                seen["strongswan"].append(t)
            return {"vulnerabilities": [], "totalResults": 0, "resultsPerPage": 0} if "nvd" in url else {"items": [], "total": 0}
        if "libreswan" in url:
            barrier.wait(timeout=5)
            with seen_lock:
                seen["libreswan"].append(t)
            return {"vulnerabilities": [], "totalResults": 0, "resultsPerPage": 0} if "nvd" in url else {"items": [], "total": 0}
        if "known_exploited" in url:
            with seen_lock:
                seen["kev"].append(t)
            return {"vulnerabilities": []}
        raise AssertionError(url)

    monkeypatch.setattr(net, "http_json", fake_http)
    errors: list[BaseException] = []

    def call(impl: str, timeout: float):
        try:
            intel_lookup.lookup(impl, timeout=timeout)
        except BaseException as exc:
            errors.append(exc)

    t1 = threading.Thread(target=call, args=("strongSwan", 1.5))
    t2 = threading.Thread(target=call, args=("Libreswan", 42.0))
    t1.start()
    t2.start()
    t1.join(timeout=10)
    t2.join(timeout=10)

    assert not errors
    assert seen["strongswan"] == [1.5, 1.5]
    assert seen["libreswan"] == [42.0, 42.0]
    assert set(seen["kev"]).issubset({1.5, 42.0}) and len(seen["kev"]) >= 1


def test_concurrent_intel_lookup_atomic_cache_writes(monkeypatch, tmp_path):
    monkeypatch.setenv("TUNNELSCOPE_INTEL_DIR", str(tmp_path / "intel"))
    monkeypatch.setenv(net.ENV, "on")

    def fake_http(url, **_kw):
        if "services.nvd.nist.gov" in url:
            return json.loads((FIX_INTEL / "nvd_strongswan.json").read_text())
        if "euvdservices" in url:
            return json.loads((FIX_INTEL / "euvd_strongswan.json").read_text())
        if "known_exploited" in url:
            return json.loads((FIX_INTEL / "cisa_kev.json").read_text())
        raise AssertionError(url)

    monkeypatch.setattr(net, "http_json", fake_http)
    errors: list[BaseException] = []
    barrier = threading.Barrier(6)

    def worker():
        try:
            barrier.wait(timeout=5)
            for _ in range(4):
                res = intel_lookup.lookup("strongSwan")
                assert res["counts"]["total"] == 4
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=10)
    assert not errors
    leftover_tmp = [p.name for p in intel_lookup.cache_dir().iterdir() if p.name.endswith(".tmp")]
    assert leftover_tmp == []


# --------------------------------------------------------------------------- #
# 3. tunnelscope/live/live.py                                                 #
# --------------------------------------------------------------------------- #

def test_live_monitor_lock_protects_errors_and_status(tmp_path, monkeypatch):
    mon = LiveMonitor(follow=str(tmp_path), window=5, keep=True)
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 4)

    # Confirm status() acquires mon.lock before reading errors/windows
    entered = threading.Event()
    finished = threading.Event()

    def read_status():
        entered.set()
        mon.status()
        finished.set()

    with mon.lock:
        th = threading.Thread(target=read_status)
        th.start()
        assert entered.wait(timeout=2)
        time.sleep(0.05)
        assert not finished.is_set(), "status() read shared state without acquiring self.lock"
    th.join(timeout=2)
    assert finished.is_set()

    # Stress concurrent failing process() + status() calls with no deque mutation races
    import tunnelscope.report.report as report_mod

    def always_fail(_path):
        raise ValueError("corrupt capture")

    monkeypatch.setattr(report_mod, "analyze", always_fail)
    errs: list[BaseException] = []
    stop = threading.Event()

    def writer():
        try:
            for _ in range(60):
                mon.process(bad)
        except BaseException as exc:
            errs.append(exc)
        finally:
            stop.set()

    def reader():
        try:
            while not stop.is_set():
                st = mon.status()
                assert len(st["errors"]) <= 5
        except BaseException as exc:
            errs.append(exc)

    t_w = threading.Thread(target=writer)
    t_r = threading.Thread(target=reader)
    t_w.start()
    t_r.start()
    t_w.join(timeout=10)
    t_r.join(timeout=10)
    assert not errs
    assert len(mon.errors) == 20


def test_live_monitor_rereads_reused_ring_filename_and_bounds_done(tmp_path, monkeypatch):
    ring0 = tmp_path / "ring-0.pcap"
    ring1 = tmp_path / "ring-1.pcap"
    shutil.copy(GOOD_PCAP, ring0)
    shutil.copy(GOOD_PCAP, ring1)
    old = time.time() - 200
    os.utime(ring0, (old, old))
    os.utime(ring1, (old + 1, old + 1))

    mon = LiveMonitor(follow=str(tmp_path), window=5, keep=True, max_windows=5)
    rows1 = mon.poll_once()
    assert [r["file"] for r in rows1] == ["ring-0.pcap", "ring-1.pcap"]
    assert mon.poll_once() == []

    # Case A: rotated ring-0.pcap replaced with a different capture (new size + new mtime_ns)
    shutil.copy(ALT_PCAP, ring0)
    os.utime(ring0, (old + 10, old + 10))
    rows2 = mon.poll_once()
    assert [r["file"] for r in rows2] == ["ring-0.pcap"]
    assert mon.poll_once() == []

    # Case B: rotated ring-0.pcap overwritten with identical size but newer st_mtime_ns
    st = ring0.stat()
    ring0.write_bytes(ALT_PCAP.read_bytes())
    os.utime(ring0, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))
    rows3 = mon.poll_once()
    assert [r["file"] for r in rows3] == ["ring-0.pcap"]

    # Calling ready_files() prunes identities no longer present on disk
    ring1.unlink()
    assert mon.ready_files() == []
    assert len(mon.done) == 1
    assert next(iter(mon.done))[0] == "ring-0.pcap"

    # Bounded done tracking through real LiveMonitor.process() calls
    import tunnelscope.report.report as report_mod
    monkeypatch.setattr(report_mod, "analyze", lambda _p: {"sas": []})
    for i in range(mon._done_max + 25):
        p = tmp_path / f"w-{i}.pcap"
        p.write_bytes(b"x")
        mon.process(p)
        p.unlink()
    assert len(mon.done) <= mon._done_max


def test_live_monitor_keep_false_reprocesses_reused_filename(tmp_path):
    d = tmp_path / "follow"
    d.mkdir()
    mon = LiveMonitor(follow=str(d), window=5, keep=False)
    old = time.time() - 200

    p = d / "ring-0.pcap"
    shutil.copy(GOOD_PCAP, p)
    os.utime(p, (old, old))
    rows1 = mon.poll_once()
    assert [r["file"] for r in rows1] == ["ring-0.pcap"]
    assert not p.exists()

    # Reuse the exact same filename after deletion
    shutil.copy(ALT_PCAP, p)
    os.utime(p, (old + 5, old + 5))
    rows2 = mon.poll_once()
    assert [r["file"] for r in rows2] == ["ring-0.pcap"]
    assert not p.exists()


def test_live_monitor_stop_waits_and_escalates_to_kill(tmp_path):
    class FakeProc:
        def __init__(self, escalate: bool):
            self.escalate = escalate
            self.terminated = False
            self.killed = False
            self.waits: list[float] = []
            self.done = False

        def poll(self):
            return 0 if self.done else None

        def terminate(self):
            self.terminated = True

        def kill(self):
            self.killed = True
            self.done = True

        def wait(self, timeout=None):
            self.waits.append(timeout)
            if self.escalate and not self.killed:
                raise subprocess.TimeoutExpired(cmd="dumpcap", timeout=timeout)
            self.done = True
            return 0

    mon1 = LiveMonitor(follow=str(tmp_path), window=5, keep=True)
    p1 = FakeProc(escalate=False)
    mon1.proc = p1
    mon1.stop()
    assert p1.terminated and not p1.killed and p1.waits == [5]

    mon2 = LiveMonitor(follow=str(tmp_path), window=5, keep=True)
    p2 = FakeProc(escalate=True)
    mon2.proc = p2
    mon2.stop()
    assert p2.terminated and p2.killed and p2.waits == [5, 2]


# --------------------------------------------------------------------------- #
# 4. tunnelscope/api/server.py, cli.py, ledger/ledger.py                      #
# --------------------------------------------------------------------------- #

def _http_post(port: int, path: str, body: bytes, headers: dict[str, str] | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        conn.request("POST", path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


def _pdf_text(pdf_bytes: bytes) -> str:
    tokens: list[str] = []
    for m in re.finditer(rb"(<<[^>]*>>)\s*stream\n(.*?)\nendstream", pdf_bytes, flags=re.S):
        if b"/Length1 " in m.group(1):
            continue
        st = zlib.decompress(m.group(2)).decode("latin-1")
        for tj in re.finditer(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj", st):
            tokens.append(tj.group(1).replace(r"\(", "(").replace(r"\)", ")").replace(r"\\", "\\"))
    return "\n".join(tokens)


def test_server_handler_timeout_and_pdf_json_validation(monkeypatch):
    assert api_server._Handler.timeout == 30
    assert api_server.MAX_PDF_SAS == 200

    srv = api_server.make_server(0)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        port = srv.server_address[1]
        hdrs = {"Content-Type": "application/json"}

        # Malformed items must return 400 JSON cleanly instead of dropping the socket
        for payload in (
            {"sas": [None]},
            {"sas": [{"record": "x"}]},
            {"sas": [{"risk": "bad"}]},
            {"sas": [{"scores": ["bad"]}]},
            {"sas": [{"verdicts": "bad"}]},
            {"sas": [{"findings": [123]}]},
        ):
            st, _, raw = _http_post(port, "/api/report/pdf", json.dumps(payload).encode("utf-8"), hdrs)
            assert st == 400
            assert json.loads(raw)["ok"] is False

        # Exceeding MAX_PDF_SAS returns 413 JSON
        too_many = {"sas": [{} for _ in range(api_server.MAX_PDF_SAS + 1)]}
        st_cap, _, raw_cap = _http_post(port, "/api/report/pdf", json.dumps(too_many).encode("utf-8"), hdrs)
        assert st_cap == 413
        assert json.loads(raw_cap)["ok"] is False

        # Content-Disposition uses body['filename'] when ?name= is omitted
        st_disp, rh_disp, raw_disp = _http_post(
            port,
            "/api/report/pdf",
            json.dumps({"filename": "branch-site-a.pcap", "sas": []}).encode("utf-8"),
            hdrs,
        )
        assert st_disp == 200
        assert "branch-site-a-tunnelscope.pdf" in rh_disp.get("Content-Disposition", "")
        assert raw_disp.startswith(b"%PDF-1.4\n")

        # Unexpected exception in renderer returns 500 JSON rather than dropping socket
        import tunnelscope.report.pdf as pdf_mod

        def boom(*_args, **_kwargs):
            raise RuntimeError("unexpected pdf error")

        monkeypatch.setattr(pdf_mod, "render_pdf_from_analysis", boom)
        st_err, _, raw_err = _http_post(
            port,
            "/api/report/pdf",
            json.dumps({"filename": "x.pcap", "sas": []}).encode("utf-8"),
            hdrs,
        )
        assert st_err == 500
        assert "RuntimeError" in json.loads(raw_err)["error"]
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=5)


def test_server_report_pdf_pcap_preserves_client_name_and_error_codes(monkeypatch):
    srv = api_server.make_server(0)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        port = srv.server_address[1]
        st, hdrs, raw = _http_post(
            port,
            "/api/report/pdf?name=mlkem-client.pcap&level=exec&theme=editorial",
            ALT_PCAP.read_bytes(),
        )
        assert st == 200 and hdrs.get("Content-Type") == "application/pdf"
        text = _pdf_text(raw)
        assert "mlkem-client.pcap" in text
        assert "tunnelscope-upload-" not in text

        # InputError -> 400, DependencyError -> 503
        monkeypatch.setattr(api_server, "analyze", lambda _p: (_ for _ in ()).throw(InputError("bad capture")))
        st_in, _, raw_in = _http_post(port, "/api/report/pdf?name=bad.pcap", ALT_PCAP.read_bytes())
        assert st_in == 400 and "InputError" in json.loads(raw_in)["error"]

        monkeypatch.setattr(api_server, "analyze", lambda _p: (_ for _ in ()).throw(DependencyError("no tshark")))
        st_dep, _, raw_dep = _http_post(port, "/api/report/pdf?name=dep.pcap", ALT_PCAP.read_bytes())
        assert st_dep == 503 and "DependencyError" in json.loads(raw_dep)["error"]
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=5)


def test_cli_pdf_unwritable_output_exits_2(tmp_path, capsys):
    missing_dir = tmp_path / "does-not-exist" / "out.pdf"
    rc = cli.main(["pdf", str(GOOD_PCAP), "-o", str(missing_dir)])
    assert rc == 2
    assert "cannot write PDF" in capsys.readouterr().err


def test_baselines_for_ledger_ignores_non_string_entries():
    expected = ledger_mod._baselines_for_ledger({})
    assert ledger_mod._baselines_for_ledger({"baselines": [{}]}) == expected
    assert ledger_mod._baselines_for_ledger({"baselines": [123, None]}) == expected
