"""Regression tests for unleashed non-airgapped detection, CPE version filtering,
Vendor ID fingerprinting, IKEv1 default crypto rules, and unified `--full` mode."""
from __future__ import annotations

import json
import threading
import urllib.request
from pathlib import Path

from tunnelscope import cli, net
from tunnelscope.api import server
from tunnelscope.assess.engine import assess_record, available_profiles, load_baselines
from tunnelscope.crosstier.crosstier import apply_telemetry
from tunnelscope.evidence.extract import build_records, extract_ike_attack_patterns
from tunnelscope.evidence.record import EvidenceRecord
from tunnelscope.intel import lookup as intel_lookup
from tunnelscope.report.report import analyze

ROOT = Path(__file__).resolve().parents[1]
CAP = ROOT / "testbed" / "captures"


def test_psk_responder_and_fortigate_vid_fingerprinted():
    from tunnelscope.evidence.extract import extract_implementation

    # Synthetic checks run on every environment (including CI, where gitignored exp47/ captures are absent)
    rec_psk = EvidenceRecord(src="10.0.0.1", dst="10.0.0.2", source_pcap="unit-psk.pcap")
    rec_psk._ike = [
        {"exchange": 34, "frame": 1, "src": "10.0.0.1", "is_response": False,
         "notify_types": [16388, 16389], "vendor_ids": [], "transform_types": [1]},
        {"exchange": 34, "frame": 2, "src": "10.0.0.2", "is_response": True,
         "notify_types": [16388, 16389, 16430, 16418], "vendor_ids": [], "transform_types": [1]},
    ]
    extract_implementation(rec_psk)
    assert rec_psk.findings["implementation"].status.value == "INFERRED"
    assert rec_psk.findings["implementation"].value["responder"] == "strongSwan"

    rec_fg = EvidenceRecord(src="10.0.0.1", dst="10.0.0.2", source_pcap="unit-fg.pcap")
    rec_fg._ike = [
        {"exchange": 2, "frame": 1, "src": "10.0.0.1", "is_response": False,
         "notify_types": [], "vendor_ids": ["FortiGate 7.0"], "transform_types": []},
    ]
    extract_implementation(rec_fg)
    assert rec_fg.findings["implementation"].status.value == "INFERRED"
    assert rec_fg.findings["implementation"].value["initiator"] == "FortiGate"

    # Real local exp47/ captures (gitignored per T-174) are also verified whenever present
    s01_path = CAP / "exp47" / "S01.pcap"
    if s01_path.is_file():
        s01 = next(r for r in build_records(str(s01_path)) if getattr(r, "_ike", []))
        impl_s01 = s01.findings["implementation"]
        assert impl_s01.status.value == "INFERRED"
        assert impl_s01.value["responder"] == "strongSwan"

    v01_path = CAP / "exp47" / "V01.pcap"
    if v01_path.is_file():
        v01 = next(r for r in build_records(str(v01_path)) if getattr(r, "_ike", []))
        impl_v01 = v01.findings["implementation"]
        assert impl_v01.status.value == "INFERRED"
        assert impl_v01.value["initiator"] == "FortiGate"


def test_ikev1_weak_crypto_rules_fire_in_rfc9395_and_full():
    e40 = next(r for r in build_records(str(CAP / "exp40" / "e40-m-3des-sha1-g5.pcap")) if getattr(r, "_ike", []))
    by_id = {v.rule_id: v.verdict for v in assess_record(e40, load_baselines(profiles=["rfc9395-ikev1"]))}
    assert by_id["RFC9395-IKEV1-ENCR"] == "FAIL"
    assert by_id["RFC9395-IKEV1-PRF"] == "FAIL"
    assert by_id["RFC9395-IKEV1-DH"] == "FAIL"
    from tunnelscope.remediate.plan import plan_for
    assert plan_for("RFC9395-IKEV1-ENCR") is not None

    # IKEv2 captures must not receive IKEv1 verdicts.
    ikev2 = next(r for r in build_records(str(CAP / "classical-baseline-6.1.0.pcap")) if getattr(r, "_ike", []))
    v2_ids = {v.rule_id for v in assess_record(ikev2, load_baselines(profiles=["all"]))}
    assert not any(rid.startswith("RFC9395-IKEV1-") for rid in v2_ids)


def test_ikev1_all_zero_ke_detected_without_normal_false_positives():
    rec = EvidenceRecord(src="10.0.0.1", dst="10.0.0.2", source_pcap="unit.pcap")
    rec._ike = [{"exchange": 2, "frame": 1, "is_response": False, "payloads": [],
                 "ke_groups": [], "ke_data": ["00" * 128]}]
    extract_ike_attack_patterns(rec)
    assert rec.findings["ke_payload_anomaly"].status.value == "OBSERVED"
    assert rec.findings["ke_payload_anomaly"].value == "malformed-ke"


def test_nvd_cpe_version_bounds_and_t2_filtering(monkeypatch, tmp_path):
    monkeypatch.setenv("TUNNELSCOPE_INTEL_DIR", str(tmp_path / "intel"))
    monkeypatch.setenv(net.ENV, "on")

    nvd_payload = {
        "totalResults": 3,
        "resultsPerPage": 3,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2023-41913",
                    "published": "2023-11-15T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "strongSwan IKEv2 buffer overflow"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "version": "3.1", "baseSeverity": "CRITICAL"}}]},
                    "configurations": [{"nodes": [{"cpeMatch": [{
                        "vulnerable": True,
                        "criteria": "cpe:2.3:a:strongswan:strongswan:*:*:*:*:*:*:*:*",
                        "versionEndExcluding": "5.9.12",
                    }]}]}],
                }
            },
            {
                "cve": {
                    "id": "CVE-2026-78135",
                    "published": "2026-03-01T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "strongSwan CREATE_CHILD_SA IPsec bypass"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.6, "version": "3.1", "baseSeverity": "HIGH"}}]},
                    "configurations": [{"nodes": [{"cpeMatch": [{
                        "vulnerable": True,
                        "criteria": "cpe:2.3:a:strongswan:strongswan:*:*:*:*:*:*:*:*",
                        "versionStartIncluding": "5.9.7",
                        "versionEndExcluding": "6.1.0",
                    }]}]}],
                }
            },
            {
                "cve": {
                    "id": "CVE-2099-0001",
                    "published": "2026-04-01T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "strongSwan IKE wildcard issue"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 5.3, "version": "3.1", "baseSeverity": "MEDIUM"}}]},
                    "configurations": [{"nodes": [{"cpeMatch": [{
                        "vulnerable": True,
                        "criteria": "cpe:2.3:a:strongswan:strongswan:*:*:*:*:*:*:*:*",
                    }]}]}],
                }
            },
        ],
    }

    def fake_http(url, **kw):
        if "services.nvd.nist.gov" in url:
            return nvd_payload if "strongswan" in url else {"vulnerabilities": [], "totalResults": 0}
        if "euvdservices" in url:
            return {"items": [{"id": "EUVD-2023-1", "aliases": "CVE-2023-41913", "epss": 0.9, "baseScore": 9.8,
                               "description": "strongSwan overflow"}], "total": 1}
        if "known_exploited" in url:
            return {"vulnerabilities": [{"cveID": "CVE-2023-41913", "vendorProject": "strongSwan",
                                         "product": "strongSwan", "vulnerabilityName": "old bug"}]}
        raise AssertionError(url)

    monkeypatch.setattr(net, "http_json", fake_http)

    v598 = intel_lookup.lookup("strongSwan", version="5.9.8")
    assert {c["id"] for c in v598["cves"]} == {"CVE-2023-41913", "CVE-2026-78135", "CVE-2099-0001"}
    assert v598["counts"]["version_filtered_out"] == 0

    v610 = intel_lookup.lookup("strongSwan", version="6.1.0")
    assert {c["id"] for c in v610["cves"]} == {"CVE-2099-0001"}
    assert v610["counts"]["version_filtered_out"] == 2

    rec = next(r for r in build_records(str(CAP / "classical-baseline-6.1.0.pcap")) if getattr(r, "_ike", []))
    apply_telemetry(rec, {"implementation": "strongSwan", "implementation_version": "6.1.0"})
    kv = intel_lookup.known_vulnerabilities(rec.findings)
    assert kv["products"][0]["version"] == "6.1.0"
    assert kv["products"][0]["counts"]["version_filtered_out"] == 2


def test_load_baselines_all_and_full_analyze(monkeypatch):
    monkeypatch.setenv(net.ENV, "off")
    all_bl = load_baselines(profiles=["all"])
    names = {b["baseline"] for b in all_bl}
    assert {"NIST-SP-800-77r1", "NSA-IPsec-Config-v1.3", "CNSA-2.0-IPsec"} <= names

    res = analyze(str(CAP / "exp40" / "e40-m-3des-sha1-g5.pcap"), full=True)
    assert res["profiles"] == ["all"]
    fails = {v.rule_id for v in res["sas"][0]["verdicts"] if v.verdict == "FAIL"}
    assert {"RFC9395-IKEV1-ENCR", "RFC9395-IKEV1-PRF", "RFC9395-IKEV1-DH", "NIST77-IKE-ENCR", "NIST77-IKE-PRF"} <= fails


def test_cli_full_assess_and_api_analyze_full(monkeypatch, capsys):
    monkeypatch.setenv(net.ENV, "off")
    rc = cli.main(["assess", str(CAP / "classical-baseline-6.1.0.pcap"), "--full", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert any(v["rule_id"].startswith("CNSA2-") for v in out)

    srv = server.make_server(0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        pcap_bytes = (CAP / "classical-baseline-6.1.0.pcap").read_bytes()
        req = urllib.request.Request(f"{base}/api/analyze?name=c.pcap&full=1", data=pcap_bytes, method="POST")
        body = json.load(urllib.request.urlopen(req))
        assert body["ok"] is True
        assert any(v["rule_id"].startswith("NSA-") for v in body["sas"][0]["verdicts"])
    finally:
        srv.shutdown()


def test_audit_fixes_contradiction_colon_ke_and_prerelease():
    from tunnelscope.evidence.record import Finding, Status, Vantage

    # 1. T0/T1 vs T2 implementation mismatch must record contradiction, never confirmation
    rec = EvidenceRecord(src="10.0.0.1", dst="10.0.0.2", source_pcap="x.pcap")
    rec.add(Finding("implementation", Status.INFERRED, Vantage.T1, "fp", value={"initiator": "strongSwan"}))
    checks = apply_telemetry(rec, {"implementation": "Libreswan"})
    assert checks[0].outcome == "contradiction"
    assert rec.findings["implementation"].status is Status.CONTRADICTORY

    # 2. Colon-separated all-zero IKEv1 KE payload must still be caught
    rec2 = EvidenceRecord(src="10.0.0.1", dst="10.0.0.2", source_pcap="unit.pcap")
    rec2._ike = [{"exchange": 2, "frame": 1, "is_response": False, "payloads": [],
                  "ke_groups": [], "ke_data": [":".join(["00"] * 64)]}]
    extract_ike_attack_patterns(rec2)
    assert rec2.findings["ke_payload_anomaly"].status.value == "OBSERVED"
    assert rec2.findings["ke_payload_anomaly"].value == "malformed-ke"

    # 3. Pre-release version must not be falsely excluded by final-release bound
    m = [{"criteria": "cpe:2.3:a:strongswan:strongswan:*:*:*:*:*:*:*:*", "v_start": "5.9.7", "v_end_ex": "6.1.0"}]
    assert intel_lookup._cpe_version_matches(m, [], ":strongswan:strongswan:", "6.1.0-rc1") is None
    assert intel_lookup._cpe_version_matches(m, [], ":strongswan:strongswan:", "6.1.0rc1") is None


def test_fortigate_scoping_bundle_and_api_intel(monkeypatch, tmp_path):
    from tunnelscope.intel.sources import product_meta

    fg = product_meta("FortiGate")
    assert fg is not None
    assert intel_lookup._prod_cpe_match(fg, "cpe:2.3:o:fortinet:fortios:7.2.4:*:*:*:*:*:*:*") is True
    assert intel_lookup._prod_cpe_match(fg, "cpe:2.3:h:fortinet:fortigate_60f:-:*:*:*:*:*:*:*") is True
    assert intel_lookup._prod_cpe_match(fg, "cpe:2.3:a:fortinet:fortimail:7.0.0:*:*:*:*:*:*:*") is False
    assert intel_lookup._prod_cpe_match(fg, "cpe:2.3:a:fortinet:fortimanager:7.2.0:*:*:*:*:*:*:*") is False

    monkeypatch.setenv("TUNNELSCOPE_INTEL_DIR", str(tmp_path / "intel"))
    monkeypatch.setenv(net.ENV, "on")
    monkeypatch.setattr(intel_lookup, "_FAILED", {})

    def fake_http(url, **kw):
        if "services.nvd.nist.gov" in url:
            if "fortios" in url:
                return {"totalResults": 1, "resultsPerPage": 1, "vulnerabilities": [{"cve": {
                    "id": "CVE-2024-55591", "published": "2025-01-14T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "FortiOS auth bypass"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "version": "3.1", "baseSeverity": "CRITICAL"}}]},
                    "configurations": [{"nodes": [{"cpeMatch": [
                        {"vulnerable": True, "criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
                         "versionStartIncluding": "7.0.0", "versionEndExcluding": "7.0.17"},
                    ]}]}],
                }}]}
            return {"totalResults": 0, "resultsPerPage": 0, "vulnerabilities": []}
        if "euvdservices" in url:
            return {"items": [], "total": 0}
        if "known_exploited" in url:
            return {"vulnerabilities": [
                {"cveID": "CVE-2024-55591", "vendorProject": "Fortinet", "product": "FortiOS", "vulnerabilityName": "FortiOS bug"},
                {"cveID": "CVE-2024-55591", "vendorProject": "Fortinet", "product": "FortiOS", "vulnerabilityName": "FortiOS bug"},
                {"cveID": "CVE-2024-99999", "vendorProject": "Fortinet", "product": "FortiMail", "vulnerabilityName": "FortiMail bug"},
            ]}
        if "mitre" in url or "capec" in url:
            return {"objects": []}
        raise AssertionError(url)

    monkeypatch.setattr(net, "http_json", fake_http)
    man = intel_lookup.bundle(str(tmp_path / "bundle"))
    assert "FortiGate" in man["report"]
    assert man["report"]["FortiGate"]["cves"] == 1

    srv = server.make_server(0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        r = json.load(urllib.request.urlopen(f"{base}/api/intel?implementation=FortiGate&version=7.0.17"))
        assert r["ok"] is True
        assert r["counts"]["version_filtered_out"] == 1
        assert r["counts"]["total"] == 0
    finally:
        srv.shutdown()

    # Non-duplicate KEV sources when filtered=0
    r2 = intel_lookup.lookup("FortiGate", version="7.0.16")
    assert r2["cves"][0]["sources"].count("cisa_kev") == 1


def test_legacy_cache_cpe_update_and_multivendor_version_isolation(monkeypatch, tmp_path):
    from tunnelscope.evidence.record import Finding, Status, Vantage

    intel_dir = tmp_path / "intel"
    intel_dir.mkdir()
    monkeypatch.setenv("TUNNELSCOPE_INTEL_DIR", str(intel_dir))
    monkeypatch.setattr(intel_lookup, "_FAILED", {})

    # Pre-T-200 cache entry lacking `cpe_matches`
    import time
    legacy_path = intel_lookup._path("nvd2-strongswan")
    legacy_path.write_text(json.dumps({
        "fetched_at": time.time(),
        "key": "nvd2-strongswan",
        "data": [{"id": "CVE-2023-41913", "description": "strongSwan overflow", "published": "2023-11-15",
                  "cpes": ["cpe:2.3:a:strongswan:strongswan:*:*:*:*:*:*:*:*"], "cvss": 9.8, "severity": "CRITICAL"}],
    }))
    (intel_lookup._path("euvd-strongswan")).write_text(json.dumps({"fetched_at": time.time(), "key": "euvd-strongswan", "data": []}))
    (intel_lookup._path("cisa-kev")).write_text(json.dumps({"fetched_at": time.time(), "key": "cisa-kev", "data": []}))

    # Offline: must warn about legacy cache instead of silently claiming 0 filtered
    monkeypatch.setenv(net.ENV, "off")
    off = intel_lookup.lookup("strongSwan", version="6.1.0")
    assert off["counts"]["legacy_cache_no_ranges"] == 1
    assert "lack CPE version ranges" in off["note"]

    # Online: must refresh cache and apply CPE range bounds
    monkeypatch.setenv(net.ENV, "on")
    calls = []

    def fake_nvd(url, **kw):
        calls.append(url)
        return {"totalResults": 1, "resultsPerPage": 1, "vulnerabilities": [{"cve": {
            "id": "CVE-2023-41913", "published": "2023-11-15T00:00:00.000",
            "descriptions": [{"lang": "en", "value": "strongSwan overflow"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "version": "3.1", "baseSeverity": "CRITICAL"}}]},
            "configurations": [{"nodes": [{"cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:strongswan:strongswan:*:*:*:*:*:*:*:*",
                 "versionEndExcluding": "5.9.12"},
            ]}]}],
        }}]}

    monkeypatch.setattr(net, "http_json", fake_nvd)
    on = intel_lookup.lookup("strongSwan", version="6.1.0")
    assert len(calls) == 1
    assert on["counts"]["version_filtered_out"] == 1
    assert "legacy_cache_no_ranges" not in on["counts"]

    # CPE 2.3 update field (6.1.0:rc1) must not be treated identically to final 6.1.0
    m_upd = [{"criteria": "cpe:2.3:a:strongswan:strongswan:6.1.0:rc1:*:*:*:*:*:*"}]
    assert intel_lookup._cpe_version_matches(m_upd, [], ":strongswan:strongswan:", "6.1.0") is None

    # Contradictory implementation finding must yield honest contradiction note
    kv_c = intel_lookup.known_vulnerabilities({
        "implementation": Finding("implementation", Status.CONTRADICTORY, Vantage.T2, "t",
                                  value={"passive": {"initiator": "strongSwan"}, "endpoint": {"initiator": "Libreswan"}})
    })
    assert kv_c["status"] == "UNKNOWN" and "disagreed" in kv_c["note"]

    # Multi-vendor SA with string version naming strongSwan must not leak to Libreswan
    seen_vers: dict[str, str | None] = {}
    orig_lookup = intel_lookup.lookup
    monkeypatch.setattr(intel_lookup, "lookup",
                        lambda impl, timeout=None, version=None: (seen_vers.__setitem__(impl, version) or {"counts": {}, "sources": {}, "cves": [], "note": ""}))
    intel_lookup.known_vulnerabilities({
        "implementation": Finding("implementation", Status.INFERRED, Vantage.T1, "t",
                                  value={"initiator": "strongSwan", "responder": "Libreswan"}),
        "implementation_version": Finding("implementation_version", Status.OBSERVED, Vantage.T2, "t",
                                          value="strongSwan 6.1.0"),
    })
    monkeypatch.setattr(intel_lookup, "lookup", orig_lookup)
    assert seen_vers == {"strongSwan": "strongSwan 6.1.0", "Libreswan": None}


def test_crosstier_merge_single_sa_dict_and_bad_yaml(tmp_path):
    from tunnelscope.crosstier.crosstier import crosstier_records, load_telemetry
    from tunnelscope.evidence.record import Finding, Status, Vantage
    import pytest

    # Non-overlapping end dicts merge and escalate instead of claiming confirmation
    rec = EvidenceRecord(src="10.0.0.1", dst="10.0.0.2", source_pcap="x.pcap")
    rec._ike = [{"exchange": 34, "frame": 1, "is_response": False}]
    rec.add(Finding("implementation", Status.INFERRED, Vantage.T1, "fp", value={"initiator": "strongSwan"}))
    checks = apply_telemetry(rec, {"implementation": {"responder": "Libreswan"}})
    assert checks[0].outcome == "escalation"
    assert rec.findings["implementation"].value == {"initiator": "strongSwan", "responder": "Libreswan"}

    # Single-SA dict whose values are all dicts must NOT be misread as an SPI map
    rec2 = EvidenceRecord(src="10.0.0.1", dst="10.0.0.2", source_pcap="x.pcap")
    rec2._ike = [{"exchange": 34, "frame": 1, "is_response": False}]
    out = crosstier_records([rec2], {"implementation": {"initiator": "strongSwan"}})
    assert rec2.findings["implementation"].value == {"initiator": "strongSwan"}
    assert out

    # Empty/non-mapping YAML rejected cleanly
    bad = tmp_path / "bad.yaml"
    bad.write_text("- item1\n- item2\n")
    with pytest.raises(ValueError):
        load_telemetry(str(bad))


def test_ikev2_colon_ke_vid_field_explain_contradiction_and_reporting(monkeypatch, capsys):
    from tunnelscope.evidence.extract import extract_implementation
    from tunnelscope.evidence.record import Finding, Status, Vantage
    from tunnelscope.explain.explain import explain_sa
    from tunnelscope.remediate.plan import plan_for
    from tunnelscope.report.report import executive_report, technical_report

    # IKEv2 colon-separated all-zero KE
    rec = EvidenceRecord(src="10.0.0.1", dst="10.0.0.2", source_pcap="u.pcap")
    rec._ike = [{"exchange": 34, "frame": 1, "is_response": False, "payloads": [],
                 "ke_groups": [14], "ke_data": [":".join(["00"] * 64)]}]
    extract_ike_attack_patterns(rec)
    assert rec.findings["ke_payload_anomaly"].status is Status.OBSERVED

    # Vendor ID hit with non-empty notify_types cites isakmp.vid_string
    rec_v = EvidenceRecord(src="10.0.0.1", dst="10.0.0.2", source_pcap="u.pcap")
    rec_v._ike = [{"exchange": 2, "frame": 1, "src": "10.0.0.1", "is_response": False,
                   "notify_types": [99999], "vendor_ids": ["FortiGate 7.0"], "transform_types": []}]
    extract_implementation(rec_v)
    assert rec_v.findings["implementation"].value["initiator"] == "FortiGate"
    assert rec_v.findings["implementation"].evidence[0].field == "isakmp.vid_string"

    # explain_sa surfaces CONTRADICTORY verdicts explicitly
    exp = explain_sa({
        "src": "10.0.0.1", "dst": "10.0.0.2", "posture": "unknown", "findings": [],
        "verdicts": [{"verdict": "CONTRADICTORY", "rule_id": "TFC-1", "severity": "high",
                      "title": "TFC mismatch", "message": "config on vs wire off"}],
    })
    assert "1 contradictory" in exp["summary"]
    assert any(p["kind"] == "contradiction" for p in exp["points"])
    assert not any(p["kind"] == "ok" for p in exp["points"])

    # vendor_plan handles RFC9395-* honestly (template=False instead of None)
    vp = plan_for("RFC9395-IKEV1-ENCR", vendor="libreswan")
    assert vp is not None and vp["template"] is False

    # report executive/technical include profiles, crosstier, reconcile error
    fake_a = {
        "pcap": "x.pcap", "profiles": ["all"],
        "sas": [{"record": rec, "verdicts": [], "scores": {},
                 "sensitivity": {"verdict": "fragile"},
                 "risk": {"risk": {"score": 0, "band": "low", "note": "", "assessable": 0, "total": 0},
                          "confidence": {"score": 0, "observed": 0, "inferred": 0, "not_visible": 0},
                          "threats": []},
                 "known_vulnerabilities": {"products": [{"implementation": "strongSwan", "version": "6.1.0",
                                                         "counts": {"total": 1, "kev": 0, "version_filtered_out": 2}}]}}],
        "cbom": {"tunnelscope_sa_summary": [{"quantum_posture": "unknown", "gaps": []}]},
        "crosstier": {"sa1": [{"attribute": "implementation", "outcome": "contradiction", "note": "mismatch"}]},
        "reconcile": {"connection": None, "error": "no IKE SA visible to reconcile against config", "comparisons": []},
    }
    exec_md = executive_report(fake_a)
    tech_md = technical_report(fake_a)
    assert "Active profiles:" in exec_md and "1 contradiction(s)" in exec_md and "no IKE SA visible" in exec_md
    assert "Cross-tier reconciliation" in tech_md and "Config reconciliation" in tech_md and "2 filtered outside version" in tech_md

    # api server analysis_json propagates full/profiles/crosstier/reconcile
    monkeypatch.setenv(net.ENV, "off")
    aj = server.analysis_json({**fake_a, "full": True}, "x.pcap")
    assert aj["full"] is True and aj["profiles"] == ["all"] and "crosstier" in aj and "reconcile" in aj

    # cli cmd_report --api-llm does not claim API rephrasing when no API key is configured
    rc = cli.main(["report", str(CAP / "classical-baseline-6.1.0.pcap"), "--level", "exec", "--api-llm"])
    assert rc == 0
    out_text = capsys.readouterr().out
    assert "deterministic template" in out_text
