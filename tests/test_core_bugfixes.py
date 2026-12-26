"""Regression tests for verified core bugfixes (task/core-bugfixes)."""
from __future__ import annotations

import http.client
import json
import os
import threading
from pathlib import Path

import pytest

from tunnelscope.api import server as S
from tunnelscope.intel import lookup as L
from tunnelscope.leakage import attacker as A
from tunnelscope.rephrase.rephrase import _fact_tokens, guardrail_facts_match
from tunnelscope.sensor.collector import Collector


def test_rephrase_guardrail_catches_hyphenated_cipher_and_keysize_swaps():
    swaps = [
        ("Tunnel uses AES-CBC-128.", "Tunnel uses AES-GCM-128."),
        ("Tunnel uses AES-CTR-128.", "Tunnel uses AES-CCM-128."),
        ("Tunnel uses AES-CBC-192.", "Tunnel uses AES-GCM-192."),
        ("Tunnel uses AES-128-GCM.", "Tunnel uses AES-256-GCM."),
        ("Tunnel uses AES-128-CBC.", "Tunnel uses AES-128-CTR."),
        ("Hash is SHA2-256.", "Hash is SHA2-512."),
        ("Integrity is HMAC-SHA256.", "Integrity is HMAC-SHA384."),
        ("Integrity is AES-128-GMAC.", "Integrity is AES-256-GMAC."),
    ]
    for orig, cand in swaps:
        assert not guardrail_facts_match(orig, cand), f"missed swap: {orig!r} -> {cand!r}"
        assert _fact_tokens(orig) != _fact_tokens(cand)

    assert guardrail_facts_match(
        "The tunnel negotiates AES-CBC-128.",
        "AES-CBC-128 is negotiated by the tunnel.",
    )


def test_public_demo_refuses_api_intel(monkeypatch):
    monkeypatch.setenv(S.DEMO_ENV, "1")
    called = []
    monkeypatch.setattr(L, "lookup", lambda impl: called.append(impl) or {})
    srv = S.make_server(0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
        conn.request("GET", "/api/intel?implementation=strongSwan")
        resp = conn.getresponse()
        body = json.loads(resp.read() or b"{}")
        assert resp.status == 403 and "public demo" in body["error"]
        assert called == []
    finally:
        srv.shutdown()
        srv.server_close()


def test_intel_bundle_restores_env_var_on_exit(monkeypatch, tmp_path):
    monkeypatch.delenv("TUNNELSCOPE_INTEL_DIR", raising=False)
    monkeypatch.setattr(L, "lookup", lambda impl: {"sources": {}, "counts": {"total": 0}})
    monkeypatch.setattr(L, "_cached", lambda key, fn: ({}, "ok", 0, None))
    L.bundle(str(tmp_path / "out1"))
    assert "TUNNELSCOPE_INTEL_DIR" not in os.environ

    monkeypatch.setenv("TUNNELSCOPE_INTEL_DIR", "/keep/me")
    L.bundle(str(tmp_path / "out2"))
    assert os.environ["TUNNELSCOPE_INTEL_DIR"] == "/keep/me"


def test_attacker_model_loader_is_thread_safe_and_clearable(monkeypatch):
    import numpy as np
    from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier

    fit_calls = []
    lock = threading.Lock()
    real_rf_fit = RandomForestClassifier.fit
    real_et_fit = ExtraTreesClassifier.fit

    def slow_rf(self, X, y, sample_weight=None):
        with lock:
            fit_calls.append("rf")
        return real_rf_fit(self, X[:60], y[:60], sample_weight=None if sample_weight is None else sample_weight[:60])

    def slow_et(self, X, y, sample_weight=None):
        return real_et_fit(self, X[:60], y[:60], sample_weight=None if sample_weight is None else sample_weight[:60])

    monkeypatch.setattr(RandomForestClassifier, "fit", slow_rf)
    monkeypatch.setattr(ExtraTreesClassifier, "fit", slow_et)
    A._model.cache_clear()
    try:
        barrier = threading.Barrier(4)
        results = []

        def worker():
            barrier.wait()
            results.append(A._model())

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len(fit_calls) == 1, f"expected single locked fit, got {fit_calls}"
        assert all(r is results[0] for r in results)
        assert isinstance(results[0][0].predict_proba(np.zeros((1, 46))), np.ndarray)
    finally:
        A._model.cache_clear()


@pytest.mark.parametrize("bad_site", [".", "..", "...", "a..b", ".hidden", "trail.", ""])
def test_collector_rejects_dot_and_traversal_site_names(tmp_path: Path, bad_site: str):
    state = tmp_path / "state"
    keys = tmp_path / "keys"
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    col = Collector(str(inbox), str(state), str(keys))
    p = inbox / "rep.json"
    p.write_text(json.dumps({"site": bad_site, "seq": 1}))
    res = col.accept_file(p)
    assert res["accepted"] is False
    assert "valid site name" in res["reason"]
