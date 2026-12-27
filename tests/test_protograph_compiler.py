"""Tests for zero-hardcode ProtoGraph invariant verifier and dynamic advisory compiler."""
from __future__ import annotations

import glob
import re
from pathlib import Path

from tunnelscope.evidence.extract import build_records
from tunnelscope.evidence.protograph import (
    fit_structural_baseline,
    score_structural_deviation,
    verify_ike_invariants,
)
from tunnelscope.intel.compiler import compile_advisory, correlate_advisories

ROOT = Path(__file__).resolve().parents[1]
CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.I)


def test_zero_hardcoded_cve_ids_in_protograph_and_compiler():
    for rel in ("tunnelscope/evidence/protograph.py", "tunnelscope/intel/compiler.py"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert not CVE_RE.search(text), f"found hardcoded CVE ID in {rel}"


def test_rediscovers_exploitlab_and_synthetic_without_hardcoding():
    for path in (
        ROOT / "testbed/captures/exploitlab/cve-2026-78135-live.pcap",
        ROOT / "testbed/captures/synthetic/cve-2026-78135-plaintext-positive.pcap",
    ):
        recs = build_records(str(path))
        ike = [p for r in recs for p in getattr(r, "_ike", [])]
        res = verify_ike_invariants(ike)
        assert res["checked"] is True
        assert "INV-EXCHANGE-ORDER" in res["violated_invariants"]


def test_zero_false_positives_on_clean_strongswan_libreswan_openbsd():
    patterns = (
        "testbed/captures/*.pcap",
        "testbed/captures/exp07/*.pcap",
        "testbed/captures/exp10/*.pcap",
    )
    checked = 0
    flagged = []
    for pat in patterns:
        for p in sorted(glob.glob(str(ROOT / pat))):
            for r in build_records(p):
                ike = getattr(r, "_ike", [])
                if not ike:
                    continue
                checked += 1
                res = verify_ike_invariants(ike)
                if res["violations"]:
                    flagged.append((Path(p).name, res["violated_invariants"]))
    assert checked >= 40
    assert flagged == [], f"unexpected false positives: {flagged}"


def test_catches_unseen_synthetic_invariant_violations():
    base_init_req = {
        "frame": 1, "t": 0.0, "exchange": 34, "is_response": False, "is_initiator": True,
        "message_id": 0, "isakmp_len": 464, "rspi": "0000000000000000",
        "payloads": [33, 34, 40, 41], "ke_groups": [14], "ke_data": ["11" * 256], "notify_types": [],
    }
    # 1. All-zero KE
    z = dict(base_init_req, ke_data=["00" * 256])
    assert "INV-KE-CRYPTO-BOUNDS" in verify_ike_invariants([z])["violated_invariants"]

    # 2. Wrong KE length for group 14 (expects 256 B, got 128 B)
    short_ke = dict(base_init_req, ke_data=["ab" * 128])
    assert "INV-KE-CRYPTO-BOUNDS" in verify_ike_invariants([short_ke])["violated_invariants"]

    # 3. Missing Nonce payload in IKE_SA_INIT
    miss_nonce = dict(base_init_req, payloads=[33, 34, 41])
    assert "INV-INIT-SCHEMA" in verify_ike_invariants([miss_nonce])["violated_invariants"]

    # 4. Pre-auth INFORMATIONAL
    pre_info = {
        "frame": 2, "t": 0.1, "exchange": 37, "is_response": False, "is_initiator": True,
        "message_id": 1, "isakmp_len": 92, "rspi": "1111111111111111", "payloads": [46], "sk_next": 41,
    }
    assert "INV-EXCHANGE-ORDER" in verify_ike_invariants([base_init_req, pre_info])["violated_invariants"]

    # 5. Plaintext post-auth CREATE_CHILD_SA
    init_resp = {
        "frame": 2, "t": 0.01, "exchange": 34, "is_response": True, "is_initiator": False,
        "message_id": 0, "isakmp_len": 464, "rspi": "1111111111111111",
        "payloads": [33, 34, 40, 41], "ke_groups": [14], "ke_data": ["22" * 256], "notify_types": [],
    }
    auth_req = {
        "frame": 3, "t": 0.02, "exchange": 35, "is_response": False, "is_initiator": True,
        "message_id": 1, "isakmp_len": 300, "rspi": "1111111111111111", "payloads": [46], "sk_next": 35,
    }
    auth_resp = {
        "frame": 4, "t": 0.03, "exchange": 35, "is_response": True, "is_initiator": False,
        "message_id": 1, "isakmp_len": 300, "rspi": "1111111111111111", "payloads": [46], "sk_next": 35,
    }
    plain_child = {
        "frame": 5, "t": 0.04, "exchange": 36, "is_response": False, "is_initiator": True,
        "message_id": 2, "isakmp_len": 200, "rspi": "1111111111111111", "payloads": [33, 40], "sk_next": None,
    }
    assert "INV-POST-AUTH-PROTECTED" in verify_ike_invariants(
        [base_init_req, init_resp, auth_req, auth_resp, plain_child]
    )["violated_invariants"]


def test_dynamic_compiler_maps_future_cves_automatically():
    future_cves = [
        {"id": "CVE-2099-00001", "description": "Remote crash via malformed Key Exchange payload exceeding group length in IKE_SA_INIT."},
        {"id": "CVE-2099-00002", "description": "Authentication bypass when CREATE_CHILD_SA is processed before IKE_AUTH completes."},
        {"id": "CVE-2099-00003", "description": "Daemon restart via IKE_SA_INIT missing Nonce payload."},
        {"id": "CVE-2099-00004", "description": "Cross-site scripting (XSS) in the administrator web UI dashboard."},
    ]
    assert "INV-KE-CRYPTO-BOUNDS" in compile_advisory(future_cves[0])["linked_invariants"]
    assert "INV-EXCHANGE-ORDER" in compile_advisory(future_cves[1])["linked_invariants"]
    assert "INV-INIT-SCHEMA" in compile_advisory(future_cves[2])["linked_invariants"]
    assert compile_advisory(future_cves[3])["observability_tier"] == "T2_VERSION_ONLY"

    # Correlate against live exploitlab capture
    recs = build_records(str(ROOT / "testbed/captures/exploitlab/cve-2026-78135-live.pcap"))
    pg = verify_ike_invariants([p for r in recs for p in getattr(r, "_ike", [])])
    corr = correlate_advisories(future_cves, pg)
    assert [x["id"] for x in corr["matched_wire_triggers"]] == ["CVE-2099-00002"]
    assert corr["matched_wire_triggers"][0]["status"] == "INFERRED"
    assert {x["id"] for x in corr["no_trigger_observed"]} == {"CVE-2099-00001", "CVE-2099-00003"}
    assert [x["id"] for x in corr["not_observable_passively"]] == ["CVE-2099-00004"]


def test_structural_baseline_twin_roundtrip_and_anomaly(tmp_path):
    clean_ikes = []
    for name in ("classical-baseline-6.1.0.pcap", "pq-downgrade.pcap"):
        for r in build_records(str(ROOT / "testbed/captures" / name)):
            ike = getattr(r, "_ike", [])
            if ike:
                clean_ikes.append(ike)
    twin = fit_structural_baseline(clean_ikes)
    dest = tmp_path / "twin.json"
    twin.save_json(dest)
    loaded = twin.load_json(dest)

    # Clean capture produces zero deviations against its own learned twin
    assert score_structural_deviation(clean_ikes[0], loaded)["anomalous"] is False

    # Mutated size on known exchange (IKE_AUTH) + unseen exchange (CREATE_CHILD_SA) -> both flagged
    mut = [dict(p) for p in clean_ikes[0]]
    mut[2] = dict(mut[2], isakmp_len=4096)
    mut[3] = dict(mut[3], exchange=36)
    res = score_structural_deviation(mut, loaded)
    assert res["anomalous"] is True
    kinds = {a["kind"] for a in res["anomalies"]}
    assert "unseen_transition" in kinds and "out_of_envelope_size" in kinds
