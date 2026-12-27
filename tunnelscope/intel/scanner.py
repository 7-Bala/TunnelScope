"""Unified zero-hardcode CVE & zero-day scanner (standalone CLI + library entry point).

Runs:
  1. ProtoGraph RFC 7296/7383/9242/9370 invariant verification (zero CVE IDs, zero vendor names)
  2. Optional self-supervised Protocol Twin deviation scoring (`--baseline twin.json`)
  3. Dynamic advisory correlation across any NVD/EUVD/KEV JSON feed (`--cves cves.json`)
  4. Optional T1 crash-log correlation (`--logs events.jsonl`)
  5. Optional T2 CycloneDX SBOM + CSAF/OpenVEX filtering (`--sbom sbom.json`, `--vex vex.json`)

Usage:
  .venv/bin/python -m tunnelscope.intel.scanner <capture.pcap> [--baseline twin.json] \
      [--cves cves.json] [--logs events.jsonl] [--sbom sbom.json] [--vex vex.json]
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from ..evidence.extract import build_records
from ..evidence.protograph import StructuralBaseline, score_structural_deviation, verify_ike_invariants
from .compiler import correlate_advisories
from .dynamic_registry import parse_csaf_vex, parse_cyclonedx_sbom


def _load_cves_json(path: str | Path) -> list[dict[str, Any]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        if isinstance(data.get("cves"), list):
            return data["cves"]
        if isinstance(data.get("vulnerabilities"), list):
            out = []
            for item in data["vulnerabilities"]:
                c = item.get("cve") if isinstance(item, dict) and "cve" in item else item
                if not isinstance(c, dict):
                    continue
                desc = next((x.get("value", "") for x in (c.get("descriptions") or []) if x.get("lang") == "en"), "")
                cwes = [
                    d.get("value")
                    for w in (c.get("weaknesses") or [])
                    for d in (w.get("description") or [])
                    if isinstance(d.get("value"), str)
                ]
                cpe_matches = [
                    m
                    for cfg in (c.get("configurations") or [])
                    for node in (cfg.get("nodes") or [])
                    for m in (node.get("cpeMatch") or [])
                ]
                out.append({
                    "id": c.get("id", ""),
                    "description": desc or c.get("description", ""),
                    "cwes": cwes,
                    "cpe_matches": cpe_matches,
                })
            return out
    raise ValueError(f"unsupported CVE JSON format in {path}")


def _load_logs_jsonl(path: str | Path) -> list[dict[str, Any]]:
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def scan_capture(
    pcap_path: str | Path,
    *,
    baseline: StructuralBaseline | None = None,
    cves: list[dict[str, Any]] | None = None,
    log_events: list[dict[str, Any]] | None = None,
    sbom_components: list[dict[str, Any]] | None = None,
    vex_statuses: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    recs = build_records(str(pcap_path))
    sa_results = []
    for idx, r in enumerate(recs):
        ike = getattr(r, "_ike", []) or []
        pg = verify_ike_invariants(ike)
        twin = score_structural_deviation(ike, baseline) if baseline is not None else None
        adv = (
            correlate_advisories(
                cves or [],
                pg,
                log_events=log_events,
                sbom_components=sbom_components,
                vex_statuses=vex_statuses,
            )
            if (cves is not None or log_events is not None)
            else None
        )
        sa_results.append({
            "sa_index": idx,
            "src": getattr(r, "src", None),
            "dst": getattr(r, "dst", None),
            "wire_invariants": pg,
            "protocol_twin": twin,
            "advisory_correlation": adv,
        })
    return {
        "pcap": str(pcap_path),
        "n_sas": len(sa_results),
        "sas": sa_results,
        "blind_spots": [
            "Post-auth bugs inside encrypted SK payloads cannot be observed passively without T1 logs or T2 versions.",
            "Admin web UI/API bugs are never observable on the IPsec wire.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Zero-hardcode ProtoGraph + advisory correlation scanner")
    ap.add_argument("pcap")
    ap.add_argument("--baseline", help="JSON Protocol Twin learned by fit_structural_baseline()")
    ap.add_argument("--cves", help="JSON list, lookup output, or NVD 2.0 response")
    ap.add_argument("--logs", help="JSONL of T1 daemon log events {t, message}")
    ap.add_argument("--sbom", help="CycloneDX JSON SBOM")
    ap.add_argument("--vex", help="CSAF 2.0 or OpenVEX JSON")
    args = ap.parse_args(argv)

    bl = StructuralBaseline.load_json(args.baseline) if args.baseline else None
    cves = _load_cves_json(args.cves) if args.cves else None
    logs = _load_logs_jsonl(args.logs) if args.logs else None
    sbom = parse_cyclonedx_sbom(json.loads(Path(args.sbom).read_text(encoding="utf-8"))) if args.sbom else None
    vex = parse_csaf_vex(json.loads(Path(args.vex).read_text(encoding="utf-8"))) if args.vex else None
    res = scan_capture(args.pcap, baseline=bl, cves=cves, log_events=logs, sbom_components=sbom, vex_statuses=vex)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
