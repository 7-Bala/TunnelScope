"""Zero-hardcode dynamic advisory-to-invariant compiler with T0/T1/T2 fusion.

Contains ZERO hardcoded CVE IDs and ZERO hardcoded vendor CVE lists. Accepts any CVE record
from NVD / EUVD / CISA KEV (including newly published CVEs) and compiles it into:
  - observability_tier: T0_WIRE_INVARIANT | T0_NEGOTIATED | T1_ENDPOINT_LOG | T2_VERSION_ONLY
  - linked_invariants: ProtoGraph invariant IDs extracted from description + CWE metadata
  - correlation status across T0 (wire violations), T1 (daemon crash/restart logs), and
    T2 (CycloneDX SBOM versions + CSAF/OpenVEX backport status).

Pure Python stdlib, deterministic, zero network calls, zero LLM dependencies.
"""
from __future__ import annotations

import re
from typing import Any

from .dynamic_registry import cpe_matches_component

# Generic protocol-phrase -> ProtoGraph invariant ID (NO CVE IDs, NO vendor names)
_INVARIANT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "INV-KE-CRYPTO-BOUNDS",
        re.compile(
            r"\b(?:key[\s-]+exchange|\bke\b|\bdh\b|diffie[\s-]+hellman|g\^x|public[\s-]+value|modp|ecdh)\b"
            r".{0,90}\b(?:zero|null|length|overflow|exceed|malform|invalid|truncat|short|long|buffer)\b"
            r"|\b(?:zero|null|malform|invalid|oversized|exceed\w*)\b.{0,60}\b(?:key[\s-]+exchange|\bke\b|\bdh\b|g\^x)\b",
            re.I | re.S,
        ),
    ),
    (
        "INV-EXCHANGE-ORDER",
        re.compile(
            r"\b(?:create_child_sa|informational|ike_intermediate|ike_followup_ke|ike_auth)\b"
            r".{0,90}\b(?:before|unestablish\w*|unauthenticat\w*|instead\s+of|out[\s-]+of[\s-]+order|state[\s-]+machine|workflow|pre[\s-]*auth)\b"
            r"|\b(?:before|prior\s+to|without)\s+(?:ike_auth|authentication|initial\s+exchanges?)\b"
            r".{0,70}\b(?:create_child_sa|informational|ike_intermediate|child\s+sa|message|exchange)\b"
            r"|\b(?:state[\s-]+machine|workflow|unestablish\w*)\b.{0,80}\b(?:create_child_sa|informational|ike_intermediate|ike_followup_ke)\b",
            re.I | re.S,
        ),
    ),
    (
        "INV-INIT-SCHEMA",
        re.compile(
            r"\b(?:ike_sa_init|initial\s+exchange|i1\s+notification)\b"
            r".{0,90}\b(?:missing|lack\w*|without|omit\w*|absent)\b.{0,50}\b(?:payload|sa|ke|nonce)\b"
            r"|\b(?:lack\w*|missing)\b.{0,40}\bexpected\s+payloads?\b",
            re.I | re.S,
        ),
    ),
    (
        "INV-DUPLICATE-PAYLOAD",
        re.compile(
            r"\b(?:duplicate|repeated|multiple)\b.{0,50}\b(?:sa|ke|nonce|key[\s-]+exchange)\s+payloads?\b"
            r".{0,50}\b(?:ike_sa_init|ikev2|ike)\b|\bike_sa_init\b.{0,60}\bduplicate\b.{0,40}\bpayload\b",
            re.I | re.S,
        ),
    ),
    (
        "INV-FRAG-FLOOD",
        re.compile(
            r"\b(?:ikev?2?\s+)?fragment(?:ation|s)?\b.{0,70}\b(?:flood|exhaust|reassembl\w*|overflow|malform|crash|dos|denial\s+of\s+service)\b",
            re.I | re.S,
        ),
    ),
    (
        "INV-POST-AUTH-PROTECTED",
        re.compile(
            r"\b(?:unencrypt\w*|plaintext|cleartext|unprotect\w*)\b"
            r".{0,60}\b(?:ike_auth|create_child_sa|informational|sk\s+payload|post[\s-]*auth)\b",
            re.I | re.S,
        ),
    ),
    (
        "INV-MSGID-PROTOCOL",
        re.compile(
            r"\b(?:message[\s_-]*id|msg[\s_-]*id|retransmit\w*|retransmiss\w*)\b"
            r".{0,70}\b(?:invalid|duplicate|replay|mismatch|non[\s-]*zero|confus\w*|inject\w*)\b",
            re.I | re.S,
        ),
    ),
    (
        "INV-MSGID-MONOTONIC",
        re.compile(
            r"\b(?:message[\s_-]*id|msg[\s_-]*id)\b.{0,60}\b(?:skip\w*|jump\w*|window|out[\s-]+of[\s-]+sequence|monotonic)\b",
            re.I | re.S,
        ),
    ),
    (
        "INV-NONCE-BOUNDS",
        re.compile(
            r"\bnonce\b.{0,60}\b(?:length|size|short|zero|oversized|overflow|malform|invalid|truncat)\b",
            re.I | re.S,
        ),
    ),
    (
        "INV-RESPONDER-SPI",
        re.compile(
            r"\b(?:responder\s+spi|rspi|\bspi\b)\b.{0,60}\b(?:zero|invalid|spoof|non[\s-]*zero|malform|mismatch)\b",
            re.I | re.S,
        ),
    ),
)

# CWE classes that sharpen tier classification when descriptions are terse
_CWE_WIRE_HINTS = {
    "CWE-841": "workflow/state-machine violation",
    "CWE-287": "authentication bypass",
    "CWE-288": "alternate auth path",
    "CWE-327": "broken crypto algorithm",
    "CWE-326": "inadequate encryption strength",
    "CWE-120": "buffer copy length defect",
    "CWE-787": "out-of-bounds write",
    "CWE-476": "NULL pointer dereference",
}

_T0_NEGOTIATED_RE = re.compile(
    r"\b(?:weak\s+cipher|3des|des\b|md5|sha[\s-]*1\b|rc4|null\s+encryption|modp[\s-]*768|modp[\s-]*1024|"
    r"aggressive\s+mode|downgrade|logjam|sweet32|perfect\s+forward\s+secrecy|\bpfs\b)\b",
    re.I,
)
_T1_LOG_RE = re.compile(
    r"\b(?:denial\s+of\s+service|\bdos\b|crash|restart|assertion\s+failure|null\s+pointer|segfault|abort)\b",
    re.I,
)
_NON_WIRE_RE = re.compile(
    r"\b(?:web\s+(?:ui|interface|gui|portal|admin)|admin\s+panel|ssl[\s-]*vpn\s+portal|cross[\s-]+site|"
    r"\bxss\b|sql\s+injection|\bcsrf\b|command\s+injection\s+in\s+(?:the\s+)?(?:gui|cli|api)|"
    r"local\s+privilege\s+escalation|authenticated\s+admin)\b",
    re.I,
)
_CRASH_LOG_RE = re.compile(
    r"\b(?:segfault|segmentation\s+fault|sigsegv|sigabrt|assertion\s+failed|abort|crash|restarting|core\s+dumped|null\s+pointer)\b",
    re.I,
)


def compile_advisory(cve: dict[str, Any]) -> dict[str, Any]:
    """Compile any NVD/EUVD/KEV advisory dict into its observability tier and linked invariants."""
    desc = re.sub(r"\s+", " ", str(cve.get("description") or "")).strip()
    cid = str(cve.get("id") or "")
    cwes = [str(x).upper() for x in (cve.get("cwes") or ())]
    cwe_tags = {c: _CWE_WIRE_HINTS[c] for c in cwes if c in _CWE_WIRE_HINTS}

    linked: list[str] = []
    for inv_id, pat in _INVARIANT_PATTERNS:
        if pat.search(desc):
            linked.append(inv_id)

    non_wire = bool(_NON_WIRE_RE.search(desc))
    ikev1_only = bool(re.search(r"\bikev1\b", desc, re.I)) and not bool(re.search(r"\bikev2\b", desc, re.I))
    ike_mentioned = bool(re.search(r"\b(?:ike|ikev1|ikev2|isakmp|ipsec|charon|pluto|iked)\b", desc, re.I))
    if linked and not non_wire and not ikev1_only:
        tier = "T0_WIRE_INVARIANT"
        basis = "description references a pre-auth/plaintext protocol invariant checked by ProtoGraph"
    elif ikev1_only and not non_wire:
        linked = []
        tier = "T1_ENDPOINT_LOG"
        basis = "IKEv1-only advisory; current ProtoGraph verifies IKEv2 invariants only (correlate daemon logs or version)"
    elif (_T0_NEGOTIATED_RE.search(desc) or (ike_mentioned and any(c in ("CWE-326", "CWE-327") for c in cwes))) and not non_wire:
        tier = "T0_NEGOTIATED"
        basis = "description/CWE references negotiated cryptographic algorithms or modes visible in IKE/SA setup"
    elif (_T1_LOG_RE.search(desc) or (ike_mentioned and "CWE-476" in cwes)) and not non_wire and ike_mentioned:
        tier = "T1_ENDPOINT_LOG"
        basis = "daemon crash/DoS on IKE without a specific plaintext invariant signature; correlate daemon logs"
    else:
        tier = "T2_VERSION_ONLY"
        basis = "cannot be observed passively on the wire; requires endpoint version, config, or SBOM/VEX"

    return {
        "id": cid,
        "observability_tier": tier,
        "linked_invariants": linked,
        "cwe_hints": cwe_tags,
        "basis": basis,
        "kev": bool(cve.get("kev")),
        "cvss": cve.get("cvss"),
        "epss": cve.get("epss"),
        "match": cve.get("match"),
    }


def detect_log_crash_correlations(
    protograph_result: dict[str, Any],
    log_events: list[dict[str, Any]] | None,
    *,
    window_s: float = 10.0,
) -> list[dict[str, Any]]:
    """Correlate observed ProtoGraph violations with T1 daemon crash/restart log lines (zero keys)."""
    if not log_events:
        return []
    violations = protograph_result.get("violations") or []
    hits: list[dict[str, Any]] = []
    for ev in log_events:
        msg = str(ev.get("message") or "")
        ev_t = ev.get("t")
        if not _CRASH_LOG_RE.search(msg):
            continue
        for v in violations:
            vt = v.get("t")
            if isinstance(ev_t, (int, float)) and isinstance(vt, (int, float)):
                if abs(float(ev_t) - float(vt)) <= window_s:
                    hits.append({
                        "status": "OBSERVED",
                        "correlation": "CONFIRMED_CRASH_CORRELATION",
                        "invariant": v.get("invariant"),
                        "frame": v.get("frame"),
                        "packet_t": vt,
                        "log_t": ev_t,
                        "delta_s": round(float(ev_t) - float(vt), 4),
                        "log_message": msg[:240],
                    })
    return hits


def correlate_advisories(
    cves: list[dict[str, Any]],
    protograph_result: dict[str, Any],
    *,
    log_events: list[dict[str, Any]] | None = None,
    sbom_components: list[dict[str, Any]] | None = None,
    vex_statuses: dict[str, dict[str, Any]] | None = None,
    crash_window_s: float = 10.0,
) -> dict[str, Any]:
    """Dynamically correlate compiled advisories across T0 (wire), T1 (logs), and T2 (SBOM/VEX)."""
    violated = set(protograph_result.get("violated_invariants") or ())
    checked = bool(protograph_result.get("checked"))
    crash_corrs = detect_log_crash_correlations(protograph_result, log_events, window_s=crash_window_s)
    crashed_invs = {c["invariant"] for c in crash_corrs}

    matched: list[dict[str, Any]] = []
    confirmed_crash: list[dict[str, Any]] = []
    version_matched: list[dict[str, Any]] = []
    not_affected_vex: list[dict[str, Any]] = []
    no_trigger: list[dict[str, Any]] = []
    not_observable: list[dict[str, Any]] = []

    vex = vex_statuses or {}
    comps = sbom_components or []

    for cve in cves:
        comp = compile_advisory(cve)
        cid = comp["id"].upper()

        # T2 VEX/CSAF override (explicit vendor/distro backport or not-affected assertion)
        v_entry = vex.get(cid)
        if v_entry and v_entry.get("status") in ("not_affected", "fixed"):
            not_affected_vex.append({
                **comp,
                "correlation": "NOT_AFFECTED_VEX",
                "status": "OBSERVED",
                "vex_status": v_entry["status"],
                "vex_justification": v_entry.get("justification"),
            })
            continue

        # T2 SBOM / CPE version check
        sbom_hit = None
        if comps:
            ver_results = [cpe_matches_component(cve, c) for c in comps]
            if any(x is True for x in ver_results):
                sbom_hit = True
            elif any(x is False for x in ver_results):
                not_affected_vex.append({
                    **comp,
                    "correlation": "NOT_AFFECTED_VERSION",
                    "status": "OBSERVED",
                    "note": "SBOM component version lies outside CVE CPE affected range.",
                })
                continue

        hits = sorted(violated & set(comp["linked_invariants"]))
        if hits and (crashed_invs & set(hits)):
            confirmed_crash.append({
                **comp,
                "correlation": "CONFIRMED_CRASH_CORRELATION",
                "status": "INFERRED",
                "matched_invariants": hits,
                "note": "Observed wire invariant violation occurred within crash-log window of a daemon crash/restart.",
            })
        elif comp["observability_tier"] == "T0_WIRE_INVARIANT" and hits:
            matched.append({
                **comp,
                "correlation": "MATCHED_WIRE_TRIGGER",
                "status": "INFERRED",
                "matched_invariants": hits,
                "note": (
                    "Observed wire invariant violation matches this advisory's trigger class; "
                    "does NOT prove software version or successful exploitation."
                ),
            })
        elif sbom_hit is True:
            version_matched.append({
                **comp,
                "correlation": "VERSION_MATCHED",
                "status": "OBSERVED",
                "note": "SBOM component version falls inside CVE CPE affected range (verify feature/backports).",
            })
        elif comp["observability_tier"] == "T0_WIRE_INVARIANT" and checked:
            no_trigger.append({
                **comp,
                "correlation": "NO_TRIGGER_OBSERVED",
                "status": "UNKNOWN",
                "note": "Checked wire invariant(s) stayed clean in this capture; absence of a trigger is not a pass.",
            })
        else:
            not_observable.append({
                **comp,
                "correlation": "NOT_OBSERVABLE_PASSIVELY",
                "status": "NOT_OBSERVABLE" if comp["observability_tier"] == "T2_VERSION_ONLY" else "UNKNOWN",
                "note": comp["basis"],
            })

    return {
        "checked": checked,
        "violated_invariants": sorted(violated),
        "crash_correlations": crash_corrs,
        "total_advisories": len(cves),
        "confirmed_crash_correlations": confirmed_crash,
        "matched_wire_triggers": matched,
        "version_matched": version_matched,
        "not_affected_vex_or_version": not_affected_vex,
        "no_trigger_observed": no_trigger,
        "not_observable_passively": not_observable,
    }
