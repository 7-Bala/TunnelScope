"""Report generation (T-036, PS §E) — executive + technical, from the evidence
graph only (invariant I8: no facts invented here; an LLM, if ever added, may
only rephrase this text).

Two levels:
  - executive: posture, the headline findings, per-baseline score + coverage.
  - technical: every SA, every finding with its status/vantage/evidence, every
    verdict with its cited authority. Observed / inferred / unknown /
    not-observable / contradictory are visually distinct (never merged).
"""
from __future__ import annotations

from ..evidence.extract import build_records
from ..assess.engine import assess_record, load_baselines
from ..assess.context import executive_lines, load_context, technical_lines
from ..score.score import score_record, score_sensitivity
from ..pq.cbom import build_cbom
from ..risk.risk import assess_risk
from .labels import label

_MARK = {"OBSERVED": "observed", "MEASURED": "measured", "INFERRED": "inferred",
         "UNKNOWN": "unknown", "NOT_OBSERVABLE": "not observable", "CONTRADICTORY": "CONTRADICTORY"}
_VMARK = {"PASS": "PASS", "FAIL": "FAIL", "UNKNOWN": "unknown",
          "NOT_OBSERVABLE": "not observable", "CONTRADICTORY": "CONTRADICTORY"}


def analyze(pcap: str, profiles: list[str] | None = None, full: bool = False,
            telemetry: dict | str | None = None, config_path: str | None = None,
            include_intel: bool = False) -> dict:
    eff_profiles = ["all"] if full else profiles
    if full:
        include_intel = True
    baselines = load_baselines(profiles=eff_profiles)
    recs = [r for r in build_records(pcap) if getattr(r, "_ike", []) or getattr(r, "_esp", []) or getattr(r, "_ah", [])]
    crosstier = None
    if telemetry is not None:
        from ..crosstier.crosstier import crosstier_records, load_telemetry
        tel = load_telemetry(telemetry) if isinstance(telemetry, str) else telemetry
        crosstier = crosstier_records(recs, tel)
    reconcile_info = None
    reconciles: list[dict] = []
    if config_path:
        from ..config import parse_file
        from ..config.reconcile import as_dicts, pick_tunnel, reconcile
        cfg = parse_file(config_path)
        ike_recs = [r for r in recs if getattr(r, "_ike", [])]
        if not ike_recs:
            reconcile_info = {"connection": None, "error": "no IKE SA visible to reconcile against config", "comparisons": []}
        elif cfg.get("tunnels"):
            for r in ike_recs:
                tun, why = pick_tunnel(cfg["tunnels"], r, None)
                if tun is not None:
                    reconciles.append({"sa": r.key(), "connection": tun["name"], "comparisons": as_dicts(reconcile(tun, r))})
                else:
                    reconciles.append({"sa": r.key(), "connection": None, "error": why, "comparisons": []})
            reconcile_info = {k: v for k, v in reconciles[0].items() if k != "sa"}
    out = []
    intel_fn = None
    if include_intel:
        from ..intel.lookup import known_vulnerabilities
        intel_fn = known_vulnerabilities
    for r in recs:
        verdicts = assess_record(r, baselines)
        sa = {"record": r, "verdicts": verdicts,
              "risk": assess_risk(r, verdicts),
              "scores": score_record(verdicts),
              "sensitivity": score_sensitivity(verdicts)}
        if intel_fn is not None:
            sa["known_vulnerabilities"] = intel_fn(r.findings)
        out.append(sa)
    cbom = build_cbom(recs, source=pcap)
    res = {"pcap": pcap, "sas": out, "cbom": cbom, "full": bool(full), "profiles": eff_profiles or []}
    if crosstier is not None:
        res["crosstier"] = {sa: [c.__dict__ for c in cks] for sa, cks in crosstier.items()}
    if reconcile_info is not None:
        res["reconcile"] = reconcile_info
    if reconciles:
        res["reconciles"] = reconciles
    return res


def executive_report(a: dict) -> str:
    L = [f"# IPsec Posture — Executive Summary", "",
         f"**Source:** `{a['pcap']}`  ·  **Security associations analysed:** {len(a['sas'])}", ""]
    for i, sa in enumerate(a["sas"], 1):
        r = sa["record"]
        posture = a["cbom"]["tunnelscope_sa_summary"][i - 1]["quantum_posture"]
        rk, cf = sa["risk"]["risk"], sa["risk"]["confidence"]
        L += [f"## SA {i}: {r.src} ↔ {r.dst}", "",
              f"- **Risk score:** {rk['score']}/100 ({rk['band']}) — {rk['note']}; "
              f"{rk['assessable']} of {rk['total']} threats assessable",
              f"- **Evidence confidence:** {cf['score']}% ({cf['observed']} observed, {cf['inferred']} inferred, "
              f"{cf['not_visible']} not visible)",
              f"- **Quantum posture:** {posture}"]
        for key, what in (("mode", "Mode"), ("ipsec_protocols", "Protocol"), ("traffic_type", "Traffic inside")):
            f = r.findings.get(key)
            if f is not None:
                val = f.value if f.value is not None else "not determinable from this capture"
                if isinstance(val, dict):
                    val = val.get("label") or val.get("verdict") or val
                if isinstance(val, list):
                    val = ", ".join(map(str, val))
                conf = (f" ({'model estimate, ' if 'model' in f.method or 'classifier' in f.method else ''}"
                        f"confidence {min(99, round(100 * f.confidence))}%)" if f.status.value == "INFERRED" and f.confidence else "")
                L.append(f"- **{what}:** {val}{conf}")
        present = [t for t in sa["risk"]["threats"] if t["status"] == "present"]
        if present:
            L.append("- **Threats present:** " + "; ".join(
                f"{t['name']} (likelihood {t['likelihood_label']}, impact {t['impact_label']})" for t in present))
        fails = [v for v in sa["verdicts"] if v.verdict == "FAIL"]
        highs = [v for v in fails if v.severity == "high"]
        if highs:
            L.append(f"- **{len(highs)} high-severity finding(s):** " +
                     ", ".join(f"{v.rule_id} ({v.baseline})" for v in highs))
        L.append("- **Compliance by baseline:**")
        for b, s in sa["scores"].items():
            sc = "not assessable" if s["score"] is None else f"{s['score']}/100 (coverage {int(s['coverage']*100)}%)"
            L.append(f"    - {b}: {sc}")
        if sa["sensitivity"]["verdict"] == "fragile":
            L.append("    - _note: scores here rest on few rules and shift under re-weighting — read the verdict list, not the number._")
        contra = [v for v in sa["verdicts"] if v.verdict == "CONTRADICTORY"]
        if contra:
            L.append(f"- **⚠ {len(contra)} contradiction(s)** between evidence surfaces — see technical report.")
        L.append("")
    L += executive_lines(load_context("india"), [v for sa in a["sas"] for v in sa["verdicts"]])
    if a.get("profiles"):
        L.append(f"- **Active profiles:** {', '.join(a['profiles'])}")
    if a.get("crosstier"):
        ct_all = [c for cks in a["crosstier"].values() for c in cks]
        ct_contra = sum(1 for c in ct_all if c.get("outcome") == "contradiction")
        ct_esc = sum(1 for c in ct_all if c.get("outcome") == "escalation")
        L.append(f"- **Cross-tier telemetry:** {len(ct_all)} check(s) ({ct_contra} contradiction(s), {ct_esc} escalation(s))")
    if a.get("reconciles") or a.get("reconcile"):
        items = a.get("reconciles") or [a["reconcile"]]
        for rec in items:
            mism = [c for c in rec.get("comparisons", []) if c.get("outcome") == "mismatch"]
            sa_tag = f" [SA {rec['sa']}]" if rec.get("sa") else ""
            L.append(f"- **Config reconciliation{sa_tag} ({rec.get('connection') or 'unmatched'}):** "
                     + (f"{len(mism)} mismatch(es)" if rec.get("connection") else str(rec.get("error"))))
    L += ["---", "_Findings are labelled observed / inferred / not-observable. "
          "The tool reports only what the capture supports; absence of evidence is never scored as compliance._"]
    return "\n".join(L)


def technical_report(a: dict) -> str:
    L = [f"# IPsec Posture — Technical Report", "", f"**Source:** `{a['pcap']}`", ""]
    for i, sa in enumerate(a["sas"], 1):
        r = sa["record"]
        L += [f"## SA {i}  ({r.src} ↔ {r.dst})  IKE SPI {r.key()}", "",
              "### Evidence (what was seen, and from where)", "",
              "| Attribute | Status | Value | Vantage | Method |", "|---|---|---|---|---|"]
        for attr, f in r.findings.items():
            val = "—" if f.value is None else f"`{f.value}`"
            L.append(f"| {label(attr)} | {_MARK[f.status.value]} | {val} | {f.vantage.value} | {f.method} |")
        L += ["", "### Verdicts (each cites its authority)", "",
              "| Verdict | Baseline | Rule | Severity | Detail |", "|---|---|---|---|---|"]
        for v in sa["verdicts"]:
            detail = v.message or (f"observed `{v.observed}`" if v.observed is not None else "")
            L.append(f"| {_VMARK[v.verdict]} | {v.baseline} | {v.rule_id} | {v.severity} | {detail} |")
        rk = sa["risk"]["risk"]
        L += ["", "### Threat matrix", "",
              f"Risk score **{rk['score']}/100 ({rk['band']})**, {rk['assessable']} of {rk['total']} threats assessable. "
              "Risk = 100 × (1 − Π(1 − 0.6·likelihood·impact/9)) over present threats.", "",
              "| Threat | Status | Likelihood | Impact | Evidence | Why |", "|---|---|---|---|---|---|"]
        for t in sa["risk"]["threats"]:
            L.append(f"| {t['id']} {t['name']} | {t['status'].replace('_', ' ')} | {t['likelihood_label']} | "
                     f"{t['impact_label']} | {', '.join(t['evidence']) or '—'} | {t['reason']} |")
        L += ["", "### Score", ""]
        for b, s in sa["scores"].items():
            L.append(f"- **{b}:** {'not assessable' if s['score'] is None else str(s['score'])+'/100'} "
                     f"— {s['note']}")
        L += ["", "> Authorities: " + "; ".join(sorted({v.authority for v in sa["verdicts"]})), ""]
        if sa.get("known_vulnerabilities") and sa["known_vulnerabilities"].get("products"):
            L += ["### Known vulnerabilities (advisory)", ""]
            for p in sa["known_vulnerabilities"]["products"]:
                c = p.get("counts", {})
                ver_tag = f" v{p['version']}" if p.get("version") else ""
                filt = f", {c['version_filtered_out']} filtered outside version" if c.get("version_filtered_out") else ""
                L.append(f"- **{p['implementation']}{ver_tag}:** {c.get('total', 0)} CVEs "
                         f"({c.get('kev', 0)} KEV{filt})")
            L.append("")
    if a.get("crosstier"):
        L += ["## Cross-tier reconciliation (T0/T1 vs T2)", ""]
        for sa_key, cks in a["crosstier"].items():
            for c in cks:
                L.append(f"- `{sa_key}` **{c['attribute']}** [{c['outcome']}]: {c['note']}")
        L.append("")
    if a.get("reconciles") or a.get("reconcile"):
        L += ["## Config reconciliation", ""]
        items = a.get("reconciles") or [a["reconcile"]]
        for rec in items:
            sa_tag = f" (`{rec['sa']}`)" if rec.get("sa") else ""
            if rec.get("connection"):
                mism = [c for c in rec.get("comparisons", []) if c.get("outcome") == "mismatch"]
                L.append(f"- Connection **{rec['connection']}**{sa_tag}: {len(mism)} mismatch(es)")
            else:
                L.append(f"- Unmatched{sa_tag}: {rec.get('error')}")
        L.append("")
    L += technical_lines(load_context("india"), [v for sa in a["sas"] for v in sa["verdicts"]])
    L += ["## Cryptographic Bill of Materials (CycloneDX 1.6)", "",
          "```json", "", "(emit with `tunnelscope cbom <pcap>`)", "```"]
    return "\n".join(L)
