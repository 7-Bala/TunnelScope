"""Regression tests for verified core audit fixes (rephrase, anomaly, ledger, reconcile, cbom)."""
from __future__ import annotations

import copy
import glob
import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

try:
    from tests.test_cbom_schema import errors as cbom_schema_errors
except ModuleNotFoundError:
    from test_cbom_schema import errors as cbom_schema_errors
from tunnelscope import net
from tunnelscope.anomaly.anomaly import _encr_bits, _strength, _vector, detect
from tunnelscope.assess.engine import load_baselines
from tunnelscope.config.parse import parse_proposal
from tunnelscope.config.reconcile import CONSISTENT, MISMATCH, NOT_COMPARABLE, esp_family, reconcile
from tunnelscope.evidence.extract import _SIEVE
from tunnelscope.evidence.record import EvidenceRecord, Finding, Status, Vantage
from tunnelscope.ingest import tshark
from tunnelscope.intel import lookup as intel_lookup
from tunnelscope.ledger import build_ledger, verify_ledger
from tunnelscope.ledger.ledger import _canon
from tunnelscope.pq.cbom import build_cbom, to_cyclonedx
from tunnelscope.rephrase.rephrase import _RULE_ID_REGEX, _fact_tokens, guardrail_facts_match

ROOT = Path(__file__).resolve().parents[1]
RULES_ROOT = ROOT / "tunnelscope" / "rules"
CLASSICAL_CAP = str(ROOT / "testbed" / "captures" / "classical-baseline-6.1.0.pcap")


# --------------------------------------------------------------------------- #
# 1. rephrase.py: rule ID regex & fact token extraction across all 43 rules   #
# --------------------------------------------------------------------------- #
def _all_rule_ids() -> list[str]:
    ids: list[str] = []
    for p in sorted(glob.glob(str(RULES_ROOT / "**" / "*.yaml"), recursive=True)):
        doc = yaml.safe_load(Path(p).read_text()) or {}
        for r in doc.get("rules", []):
            ids.append(r["id"])
    return ids


def test_rephrase_matches_all_43_rule_ids():
    rule_ids = _all_rule_ids()
    assert len(rule_ids) == 43
    for rid in rule_ids:
        assert _RULE_ID_REGEX.findall(rid) == [rid], rid
        assert _fact_tokens(rid) == [rid], rid

    # Indian regulatory context clause IDs remain covered as well.
    ctx = yaml.safe_load((RULES_ROOT / "context" / "india.yaml").read_text())
    for clause in ctx["clauses"]:
        cid = clause["id"]
        assert _RULE_ID_REGEX.findall(cid) == [cid], cid
        assert _fact_tokens(cid) == [cid], cid


@pytest.mark.parametrize(
    "rid_a,rid_b",
    [
        ("CVE-WATCH-KE-MALFORMED", "CVE-WATCH-INFO-BEFORE-AUTH"),
        ("CNSA2-IKE-ENCR", "CNSA2-IKE-KE"),
        ("NIST77-PFS", "NIST77-AH"),
        ("NSA-IKE-OUTDATED-DH", "NSA-OFFER-OUTDATED-DH"),
    ],
)
def test_rephrase_rejects_rule_id_swaps_and_accepts_preserved_rewording(rid_a, rid_b):
    orig = f"{rid_a} (high): handshake between 10.0.0.1 and 10.0.0.2 failed with AES-GCM."
    swapped = f"{rid_b} (high): handshake between 10.0.0.1 and 10.0.0.2 failed with AES-GCM."
    assert not guardrail_facts_match(orig, swapped)

    reworded = f"Under {rid_a} (high), the AES-GCM handshake linking 10.0.0.1 to 10.0.0.2 failed."
    assert guardrail_facts_match(orig, reworded)


# --------------------------------------------------------------------------- #
# 2. anomaly.py: cipher key-bit extraction & posture downgrade classification #
# --------------------------------------------------------------------------- #
def test_anomaly_encr_bits_rejects_tag_lengths_and_covers_des_chacha():
    assert _encr_bits("AES-GCM-16") is None
    assert _encr_bits("AES-GCM-12") is None
    assert _encr_bits("AES-GCM-8") is None
    assert _encr_bits("AES-CCM-16") is None
    assert _encr_bits("AES-CCM-12") is None
    assert _encr_bits("AES-CCM-8") is None
    assert _encr_bits("encr-99") is None

    assert _encr_bits("AES-GCM-16-128") == 128
    assert _encr_bits("AES-GCM-16-256") == 256
    assert _encr_bits("AES-CBC-128") == 128
    assert _encr_bits("AES-CBC-256") == 256
    assert _encr_bits("DES") == 56
    assert _encr_bits("DES-CBC") == 56
    assert _encr_bits("DES-IV64") == 56
    assert _encr_bits("DES-IV32") == 56
    assert _encr_bits("3DES") == 112
    assert _encr_bits("ChaCha20-Poly1305") == 256
    assert _encr_bits("NULL") == 0
    assert _strength("ike_encr", "ChaCha20-Poly1305") == 256
    assert _strength("ike_encr", "DES") == 56


def test_anomaly_aes_cbc_128_to_aes_gcm_16_does_not_false_fire_downgrade():
    past = [{"ike_encr": "AES-CBC-128"} for _ in range(3)]
    res = detect({"ike_encr": "AES-GCM-16"}, past)
    assert res["status"] == "anomalous"
    assert len(res["anomalies"]) == 1
    anom = res["anomalies"][0]
    assert anom["kind"] == "change"
    assert anom["severity"] == "medium"

    # Also ensure AES-CBC-256 -> AES-GCM-16 does not guess a downgrade.
    res_256 = detect({"ike_encr": "AES-GCM-16"}, [{"ike_encr": "AES-CBC-256"} for _ in range(3)])
    assert res_256["anomalies"][0]["kind"] == "change"
    assert res_256["anomalies"][0]["severity"] == "medium"


@pytest.mark.parametrize("weak_cipher", ["DES", "DES-CBC"])
def test_anomaly_aes_cbc_128_to_des_flags_high_downgrade(weak_cipher):
    past = [{"ike_encr": "AES-CBC-128"} for _ in range(3)]
    res = detect({"ike_encr": weak_cipher}, past)
    assert res["status"] == "anomalous"
    assert len(res["anomalies"]) == 1
    anom = res["anomalies"][0]
    assert anom["kind"] == "downgrade"
    assert anom["severity"] == "high"


def test_anomaly_chacha20_and_unstated_aes_comparisons():
    # AES-CBC-128 -> ChaCha20-Poly1305 is an upgrade, and reverse is a high downgrade.
    up = detect({"ike_encr": "ChaCha20-Poly1305"}, [{"ike_encr": "AES-CBC-128"} for _ in range(2)])
    assert up["anomalies"][0]["kind"] == "upgrade"
    assert up["anomalies"][0]["severity"] == "informational"

    down = detect({"ike_encr": "AES-CBC-128"}, [{"ike_encr": "ChaCha20-Poly1305"} for _ in range(2)])
    assert down["anomalies"][0]["kind"] == "downgrade"
    assert down["anomalies"][0]["severity"] == "high"

    # AES-GCM-16 (key size >= 128) -> DES (56) is strictly a downgrade.
    from_gcm = detect({"ike_encr": "DES"}, [{"ike_encr": "AES-GCM-16"} for _ in range(2)])
    assert from_gcm["anomalies"][0]["kind"] == "downgrade"
    assert from_gcm["anomalies"][0]["severity"] == "high"


# --------------------------------------------------------------------------- #
# 3. ledger.py: verify_ledger(..., reanalyse=True) honors recorded profiles   #
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "profiles",
    [
        ["cnsa2-ipsec"],
        ["nist-sp800-77r1"],
        ["nsa-ipsec-config"],
        ["nist-sp800-77r1", "cnsa2-ipsec"],
    ],
)
def test_ledger_verify_reanalyse_honors_recorded_profiles(profiles):
    led = build_ledger(CLASSICAL_CAP, baselines=load_baselines(profiles=profiles))
    res = verify_ledger(led, pcap=CLASSICAL_CAP, reanalyse=True)
    assert res["ok"], res


def test_ledger_profile_reanalyse_still_catches_tampering_and_stripped_baselines():
    led = build_ledger(CLASSICAL_CAP, baselines=load_baselines(profiles=["cnsa2-ipsec"]))

    # 1. Forger alters a CNSA2 verdict and rehashes the chain.
    tampered = copy.deepcopy(led)
    idx = next(
        i for i, e in enumerate(tampered["entries"])
        if e["kind"] == "verdict" and e["data"]["rule_id"].startswith("CNSA2-")
    )
    d = tampered["entries"][idx]["data"]
    d["verdict"] = "PASS" if d["verdict"] != "PASS" else "FAIL"
    prev = "0" * 64
    for e in tampered["entries"]:
        e["prev"] = prev
        e["hash"] = hashlib.sha256(_canon({k: e[k] for k in ("seq", "kind", "data", "prev")}).encode()).hexdigest()
        prev = e["hash"]
    tampered["head"] = prev
    assert verify_ledger(tampered)["ok"]
    r = verify_ledger(tampered, pcap=CLASSICAL_CAP, reanalyse=True)
    assert not r["ok"] and "re-analysing" in r["reason"]

    # 2. Forger drops a default baseline from entry 0 and its verdicts and rehashes.
    stripped = copy.deepcopy(led)
    stripped["entries"][0]["data"]["baselines"] = [
        b for b in stripped["entries"][0]["data"]["baselines"] if b != "DISA-VPN-SRG-V2R6"
    ]
    stripped["entries"] = [
        e for e in stripped["entries"]
        if not (e["kind"] == "verdict" and e["data"]["baseline"] == "DISA-VPN-SRG-V2R6")
    ]
    prev = "0" * 64
    for seq, e in enumerate(stripped["entries"]):
        e["seq"] = seq
        e["prev"] = prev
        e["hash"] = hashlib.sha256(_canon({k: e[k] for k in ("seq", "kind", "data", "prev")}).encode()).hexdigest()
        prev = e["hash"]
    stripped["head"] = prev
    stripped["count"] = len(stripped["entries"])
    assert verify_ledger(stripped)["ok"]
    r2 = verify_ledger(stripped, pcap=CLASSICAL_CAP, reanalyse=True)
    assert not r2["ok"] and "re-analysing" in r2["reason"]


# --------------------------------------------------------------------------- #
# 4. config/reconcile.py: DES/NULL esp_family & multi-integ proposals         #
# --------------------------------------------------------------------------- #
def test_reconcile_esp_family_supports_des_and_null_and_matches_sieve():
    assert esp_family("DES", "HMAC-SHA1-96") == "DES-CBC+HMAC-96"
    assert esp_family("DES", "HMAC-MD5-96") == "DES-CBC+HMAC-96"
    assert esp_family("DES-CBC", "HMAC-SHA2-256-128") == "DES-CBC+HMAC-SHA256-128"
    assert esp_family("DES", "HMAC-SHA2-384-192") == "DES-CBC+HMAC-SHA384-192"
    assert esp_family("DES", "HMAC-SHA2-512-256") == "DES-CBC+HMAC-SHA512-256"

    assert esp_family("NULL", "HMAC-SHA1-96") == "NULL+HMAC-96"
    assert esp_family("NULL", "HMAC-MD5-96") == "NULL+HMAC-96"
    assert esp_family("NULL", "HMAC-SHA2-256-128") == "NULL+HMAC-SHA256-128"
    assert esp_family("NULL", None) is None
    assert esp_family("NULL", "HMAC-SHA2-512-256") is None

    for encr in ("AES-GCM-16-256", "AES-CCM-16-128", "ChaCha20-Poly1305", "AES-CBC-128", "AES-CTR-128", "3DES", "DES", "NULL"):
        for integ in (None, "HMAC-MD5-96", "HMAC-SHA1-96", "HMAC-SHA2-256-128", "HMAC-SHA2-384-192", "HMAC-SHA2-512-256"):
            fam = esp_family(encr, integ)
            assert fam is None or fam in _SIEVE, (encr, integ, fam)


def _dummy_esp_record(wire_families: list[str]) -> EvidenceRecord:
    rec = EvidenceRecord(ike_spi_i="11" * 8, ike_spi_r="22" * 8, src="10.0.0.1", dst="10.0.0.2")
    rec.add(Finding("esp_cipher_family", Status.INFERRED, Vantage.T0, "cipher_sieve (EXP-01)", value=wire_families))
    return rec


def test_reconcile_multi_integ_proposal_checks_all_integrity_algorithms():
    prop = parse_proposal("aes128-sha256-sha1-modp2048", "esp")
    assert prop["integ"] == ["HMAC-SHA2-256-128", "HMAC-SHA1-96"]

    tunnel = {
        "name": "multi-integ",
        "ike_version": "IKEv2",
        "ike_proposals": [],
        "children": [{"name": "child", "esp_proposals": [prop], "pfs": True, "mode": "tunnel"}],
    }

    # Wire selected the SECOND integrity algorithm (HMAC-SHA1-96), not index 0.
    comps = reconcile(tunnel, _dummy_esp_record(["AES-CBC+HMAC-SHA1-96"]))
    esp_cmp = next(c for c in comps if c.field == "esp_cipher_family")
    assert esp_cmp.outcome == CONSISTENT
    assert esp_cmp.config == ["AES-CBC+HMAC-SHA1-96", "AES-CBC+HMAC-SHA256-128"]

    # Neither configured CBC family fits an AES-GCM-16-only wire observation -> MISMATCH.
    comps_mis = reconcile(tunnel, _dummy_esp_record(["AES-GCM-16"]))
    assert next(c for c in comps_mis if c.field == "esp_cipher_family").outcome == MISMATCH


def test_reconcile_des_and_null_proposals_against_wire_sieve():
    for expr, wire_fam in [("des-sha256-sha1", "DES-CBC+HMAC-96"), ("null-sha256-sha1", "NULL+HMAC-96")]:
        tunnel = {
            "name": expr,
            "ike_version": "IKEv2",
            "ike_proposals": [],
            "children": [{"name": "child", "esp_proposals": [parse_proposal(expr, "esp")], "pfs": True, "mode": "tunnel"}],
        }
        comps = reconcile(tunnel, _dummy_esp_record([wire_fam]))
        assert next(c for c in comps if c.field == "esp_cipher_family").outcome == CONSISTENT


# --------------------------------------------------------------------------- #
# 5. pq/cbom.py: unique CycloneDX bom-refs for multiple ESP-only SAs          #
# --------------------------------------------------------------------------- #
def test_cbom_disambiguates_multiple_esp_only_sas_with_unknown_spis():
    def _esp_only(src: str, dst: str, child_out: str = "", child_in: str = "") -> EvidenceRecord:
        r = EvidenceRecord(src=src, dst=dst, child_spi_out=child_out, child_spi_in=child_in)
        r._ike = []
        r._esp = [{"t": 1.0, "src": src, "dst": dst, "spi": child_out, "seq": 1, "esp_content": 64}]
        r._esp_only = True
        r.add(Finding("esp_cipher_family", Status.INFERRED, Vantage.T0, "cipher_sieve", value=["AES-GCM-16"]))
        return r

    records = [
        _esp_only("10.0.0.1", "10.0.0.2"),
        _esp_only("10.0.0.3", "10.0.0.4"),
        _esp_only("?", "?"),
        _esp_only("?", "?"),
    ]
    bom = to_cyclonedx(records, source="multi-esp.pcap")
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.6"

    refs = [c["bom-ref"] for c in bom["components"]]
    assert len(refs) == len(set(refs)), refs
    assert all(isinstance(ref, str) and ref and not ref.startswith("urn:cdx:") for ref in refs)

    proto_components = [c for c in bom["components"] if c["cryptoProperties"]["assetType"] == "protocol"]
    assert len(proto_components) == len(records)
    assert len(build_cbom(records)["tunnelscope_sa_summary"]) == len(records)

    # Normal IKE SAs keep their canonical key-based bom-ref when unique.
    ike_rec = EvidenceRecord(ike_spi_i="aa" * 8, ike_spi_r="bb" * 8, src="10.1.0.1", dst="10.1.0.2")
    ike_rec._ike = [{"t": 0.1}]
    ike_rec.add(Finding("ike_version", Status.OBSERVED, Vantage.T1, "ike_meta", value="IKEv2"))
    ike_bom = to_cyclonedx([ike_rec] + records)
    ike_refs = [c["bom-ref"] for c in ike_bom["components"]]
    assert len(ike_refs) == len(set(ike_refs))
    assert f"crypto/protocol/sa/{ike_rec.key()}" in ike_refs


# --------------------------------------------------------------------------- #
# 6. Additional audit regression coverage (core + ingest/lookup edge guards)  #
# --------------------------------------------------------------------------- #
def test_rephrase_occupied_spans_prevents_ip_or_number_double_counting():
    assert _fact_tokens("CERTIN-GE-10.0.0.1") == ["CERTIN-GE-10.0.0.1"]
    assert _fact_tokens("CERTIN-GE-10.0.0.1 on 10.0.0.1") == ["CERTIN-GE-10.0.0.1", "10.0.0.1"]
    assert not guardrail_facts_match(
        "CERTIN-GE-10.0.0.1 failed.",
        "CERTIN-GE-10.0.0.1 failed on 10.0.0.1.",
    )


def test_anomaly_vector_uses_strength_bounds_midpoint_for_unstated_aes():
    # CRYPTO order: (ike_version, ike_encr, ike_integ, ike_dh_group, pq) -> ike_encr is index 1.
    assert _vector({"ike_encr": "AES-GCM-16"})[1] == 192.0
    assert _vector({"ike_encr": "AES-CCM-16"})[1] == 192.0
    assert _vector({"ike_encr": "AES-CBC"})[1] == 192.0
    assert _vector({"ike_encr": "NULL"})[1] == 0.0
    assert _vector({"ike_encr": "AES-CBC-128"})[1] == 128.0
    assert _vector({"ike_encr": "AES-CBC-256"})[1] == 256.0
    assert _vector({"ike_encr": "AES-GCM-16"}) != _vector({"ike_encr": "NULL"})


def test_anomaly_reverse_posture_transitions():
    past_gcm = [{"ike_encr": "AES-GCM-16"} for _ in range(3)]

    for target in ("AES-CBC-128", "AES-CBC-256"):
        res = detect({"ike_encr": target}, past_gcm)
        assert res["status"] == "anomalous"
        assert res["anomalies"][0]["kind"] == "change"
        assert res["anomalies"][0]["severity"] == "medium"

    up = detect({"ike_encr": "AES-GCM-16"}, [{"ike_encr": "3DES"} for _ in range(3)])
    assert up["status"] == "normal"
    assert up["anomalies"][0]["kind"] == "upgrade"
    assert up["anomalies"][0]["severity"] == "informational"

    down = detect({"ike_encr": "NULL"}, past_gcm)
    assert down["status"] == "anomalous"
    assert down["anomalies"][0]["kind"] == "downgrade"
    assert down["anomalies"][0]["severity"] == "high"


def test_reconcile_multi_encr_and_unknown_esp_proposals():
    multi_encr = parse_proposal("aes128-aes256-sha256", "esp")
    assert multi_encr["encr"] == ["AES-CBC-128", "AES-CBC-256"]

    def _tunnel(props):
        return {
            "name": "esp-check",
            "ike_version": "IKEv2",
            "ike_proposals": [],
            "children": [{"name": "child", "esp_proposals": props, "pfs": True, "mode": "tunnel"}],
        }

    ok = reconcile(_tunnel([multi_encr]), _dummy_esp_record(["AES-CBC+HMAC-SHA256-128"]))
    assert next(c for c in ok if c.field == "esp_cipher_family").outcome == CONSISTENT

    mis = reconcile(_tunnel([multi_encr]), _dummy_esp_record(["AES-GCM-16"]))
    assert next(c for c in mis if c.field == "esp_cipher_family").outcome == MISMATCH

    # Mixed known + unmodelled suite (3des+sha256 has no T0 sieve family) -> NOT_COMPARABLE.
    mixed_unmodelled = [parse_proposal("aes128-sha256", "esp"), parse_proposal("3des-sha256", "esp")]
    comp_mixed = reconcile(_tunnel(mixed_unmodelled), _dummy_esp_record(["AES-GCM-16"]))
    assert next(c for c in comp_mixed if c.field == "esp_cipher_family").outcome == NOT_COMPARABLE

    # Unknown cipher token (empty encr) -> NOT_COMPARABLE, never false MISMATCH.
    unknown_prop = parse_proposal("camellia128-sha256", "esp")
    assert unknown_prop["encr"] == [] and unknown_prop["unknown"] == ["camellia128"]
    comp_unk = reconcile(_tunnel([unknown_prop]), _dummy_esp_record(["AES-GCM-16"]))
    assert next(c for c in comp_unk if c.field == "esp_cipher_family").outcome == NOT_COMPARABLE

    comp_mixed_unk = reconcile(
        _tunnel([parse_proposal("aes128gcm16", "esp"), unknown_prop]),
        _dummy_esp_record(["AES-CBC+HMAC-SHA256-128"]),
    )
    assert next(c for c in comp_mixed_unk if c.field == "esp_cipher_family").outcome == NOT_COMPARABLE


def test_cbom_duplicate_spis_disambiguate_and_pass_cyclonedx_schema():
    def _esp_only(src: str, dst: str, child_out: str, child_in: str) -> EvidenceRecord:
        r = EvidenceRecord(src=src, dst=dst, child_spi_out=child_out, child_spi_in=child_in)
        r._ike = []
        r._esp = [{"t": 1.0, "src": src, "dst": dst, "spi": child_out, "seq": 1, "esp_content": 64}]
        r._esp_only = True
        r.add(Finding("esp_cipher_family", Status.INFERRED, Vantage.T0, "cipher_sieve", value=["AES-GCM-16"]))
        return r

    def _ike(src: str, dst: str, ispi: str, rspi: str) -> EvidenceRecord:
        r = EvidenceRecord(ike_spi_i=ispi, ike_spi_r=rspi, src=src, dst=dst)
        r._ike = [{"t": 0.1}]
        r.add(Finding("ike_version", Status.OBSERVED, Vantage.T1, "ike_meta", value="IKEv2"))
        r.add(Finding("ike_encr", Status.OBSERVED, Vantage.T1, "ike_meta", value="AES-GCM-16-256"))
        return r

    records = [
        _esp_only("10.0.0.1", "10.0.0.2", "deadbeef", "cafebabe"),
        _esp_only("10.0.0.3", "10.0.0.4", "deadbeef", "cafebabe"),
        _ike("10.1.0.1", "10.1.0.2", "aa" * 8, "bb" * 8),
        _ike("10.1.0.3", "10.1.0.4", "aa" * 8, "bb" * 8),
    ]
    bom = to_cyclonedx(records, source="dup-spi.pcap")
    assert cbom_schema_errors(bom) == []

    refs = [c["bom-ref"] for c in bom["components"]]
    assert len(refs) == len(set(refs)), refs
    assert "crypto/protocol/sa/?_?/deadbeef_cafebabe" in refs
    assert "crypto/protocol/sa/?_?/deadbeef_cafebabe#2" in refs
    assert f"crypto/protocol/sa/{'aa' * 8}_{'bb' * 8}" in refs
    assert f"crypto/protocol/sa/{'aa' * 8}_{'bb' * 8}#2" in refs


def test_tshark_truncated_is_bounded_and_forwards_timeout(monkeypatch, tmp_path):
    tshark.clear_cache()
    monkeypatch.setattr(tshark, "_CACHE_CAPTURES", 2)
    monkeypatch.setattr(tshark, "tshark_bin", lambda: "tshark")

    seen_timeouts: list[int] = []

    def fake_run(args, timeout):
        seen_timeouts.append(timeout)
        if "-c" in args:
            return subprocess.CompletedProcess(args, 0, stdout="1\n", stderr="")
        return subprocess.CompletedProcess(
            args,
            14,
            stdout="1\t0.0\n",
            stderr="tshark: The file was cut short in the middle of a packet.",
        )

    monkeypatch.setattr(tshark, "run_isolated", fake_run)
    pcaps = []
    for i in range(4):
        p = tmp_path / f"cap-{i}.pcap"
        p.write_bytes(b"\xd4\xc3\xb2\xa1" + bytes([i]) * 20)
        pcaps.append(p)
        rows = tshark._run_fields(str(p), "isakmp", ["frame.number", "frame.time_relative"], timeout=7)
        assert rows == [["1", "0.0"]]

    assert seen_timeouts == [7] * 8
    assert len(tshark._TRUNCATED) == 2
    assert not tshark.is_truncated(str(pcaps[0]))
    assert not tshark.is_truncated(str(pcaps[1]))
    assert tshark.is_truncated(str(pcaps[2]))
    assert tshark.is_truncated(str(pcaps[3]))

    # Even with memoisation disabled (_CACHE_CAPTURES=0), _TRUNCATED caps at 1 so current capture stays flagged.
    monkeypatch.setattr(tshark, "_CACHE_CAPTURES", 0)
    p4 = tmp_path / "cap-4.pcap"
    p4.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x99" * 20)
    tshark._run_fields(str(p4), "isakmp", ["frame.number", "frame.time_relative"], timeout=5)
    assert len(tshark._TRUNCATED) == 1
    assert tshark.is_truncated(str(p4))
    tshark.clear_cache()


def test_lookup_edge_guards_timeout_zero_fd_cleanup_and_bad_cache_data(monkeypatch, tmp_path):
    monkeypatch.setenv("TUNNELSCOPE_INTEL_DIR", str(tmp_path / "intel"))
    monkeypatch.setenv(net.ENV, "on")

    # 1. timeout=0.0 must be preserved (not coerced to DEFAULT_TIMEOUT_S=60.0).
    seen_timeouts: list[float] = []

    def fake_http(url, **kw):
        seen_timeouts.append(kw["timeout"])
        if "services.nvd.nist.gov" in url:
            return {"vulnerabilities": [], "totalResults": 0, "resultsPerPage": 0}
        if "euvdservices" in url:
            return {"items": [], "total": 0}
        return {"vulnerabilities": []}

    monkeypatch.setattr(net, "http_json", fake_http)
    intel_lookup.lookup("strongSwan", timeout=0.0)
    assert seen_timeouts == [0.0, 0.0, 0.0]

    # 2. Raw fd is closed cleanly if os.fdopen raises in _atomic_write_text, and temp file is unlinked.
    closed_fds: list[int] = []
    real_close = os.close

    def tracked_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    def fail_fdopen(*_a, **_kw):
        raise OSError("fdopen failed")

    monkeypatch.setattr(intel_lookup.os, "fdopen", fail_fdopen)
    monkeypatch.setattr(intel_lookup.os, "close", tracked_close)
    target = tmp_path / "atomic" / "out.json"
    with pytest.raises(OSError, match="fdopen failed"):
        intel_lookup._atomic_write_text(target, '{"ok": true}')
    assert len(closed_fds) == 1
    assert not target.exists()
    assert [p.name for p in target.parent.iterdir()] == []

    # 3. Non-dict/list "data" in cache file is rejected by _read_cache and never raises TypeError in lookup().
    monkeypatch.setenv(net.ENV, "off")
    for bad_data in ("a-string", 123, None):
        for key in ("nvd2-strongswan", "euvd-strongswan", "cisa-kev"):
            p = intel_lookup._path(key)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps({"fetched_at": 9999999999, "data": bad_data}))
            assert intel_lookup._read_cache(p) is None
        res = intel_lookup.lookup("strongSwan")
        assert {v["status"] for v in res["sources"].values()} == {"unavailable"}
