"""Zero-hardcode dynamic advisory-to-invariant compiler.

Contains ZERO hardcoded CVE IDs and ZERO hardcoded vendor CVE lists. Accepts any CVE record
from NVD / EUVD / CISA KEV (including newly published CVEs) and compiles its description into:
  - observability_tier: T0_WIRE_INVARIANT | T0_NEGOTIATED | T1_ENDPOINT_LOG | T2_VERSION_ONLY
  - linked_invariants: ProtoGraph invariant IDs (e.g. INV-KE-CRYPTO-BOUNDS, INV-EXCHANGE-ORDER)
  - correlation status against observed wire violations (never claims "patched" on absence)

Pure Python stdlib, deterministic, zero network calls, zero LLM dependencies.
"""
from __future__ import annotations

import re
from typing import Any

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
            r".{0,70}\b(?:create_child_sa|informational|ike_intermediate|child\s+sa|message|exchange)\b",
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
)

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


def compile_advisory(cve: dict[str, Any]) -> dict[str, Any]:
    """Compile any NVD/EUVD/KEV advisory dict into its observability tier and linked invariants."""
    desc = str(cve.get("description") or "")
    cid = str(cve.get("id") or "")
    linked: list[str] = []
    for inv_id, pat in _INVARIANT_PATTERNS:
        if pat.search(desc):
            linked.append(inv_id)

    non_wire = bool(_NON_WIRE_RE.search(desc))
    if linked and not non_wire:
        tier = "T0_WIRE_INVARIANT"
        basis = "description references a pre-auth/plaintext protocol invariant checked by ProtoGraph"
    elif _T0_NEGOTIATED_RE.search(desc) and not non_wire:
        tier = "T0_NEGOTIATED"
        basis = "description references negotiated cryptographic algorithms or modes visible in IKE/SA setup"
    elif _T1_LOG_RE.search(desc) and not non_wire and re.search(r"\b(?:ike|ikev1|ikev2|isakmp|ipsec)\b", desc, re.I):
        tier = "T1_ENDPOINT_LOG"
        basis = "daemon crash/DoS on IKE without a specific plaintext invariant signature; correlate daemon logs"
    else:
        tier = "T2_VERSION_ONLY"
        basis = "cannot be observed passively on the wire; requires endpoint version, config, or SBOM/VEX"

    return {
        "id": cid,
        "observability_tier": tier,
        "linked_invariants": linked,
        "basis": basis,
        "kev": bool(cve.get("kev")),
        "cvss": cve.get("cvss"),
        "epss": cve.get("epss"),
        "match": cve.get("match"),
    }


def correlate_advisories(
    cves: list[dict[str, Any]],
    protograph_result: dict[str, Any],
) -> dict[str, Any]:
    """Dynamically correlate compiled advisories against live ProtoGraph invariant violations.

    Strict honesty rules:
      - A matching wire violation NEVER proves the gateway is unpatched (`status = INFERRED`).
      - Absence of a wire violation NEVER proves the gateway is patched (`NO_TRIGGER_OBSERVED`).
      - `T2_VERSION_ONLY` advisories are always reported as `NOT_OBSERVABLE_PASSIVELY`.
    """
    violated = set(protograph_result.get("violated_invariants") or ())
    checked = bool(protograph_result.get("checked"))

    matched: list[dict[str, Any]] = []
    no_trigger: list[dict[str, Any]] = []
    not_observable: list[dict[str, Any]] = []

    for cve in cves:
        comp = compile_advisory(cve)
        linked = comp["linked_invariants"]
        hits = sorted(violated & set(linked))
        if comp["observability_tier"] == "T0_WIRE_INVARIANT":
            if hits:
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
            elif checked:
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
                    "status": "NOT_OBSERVABLE",
                    "note": "No IKEv2 packets were available to check linked wire invariants.",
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
        "total_advisories": len(cves),
        "matched_wire_triggers": matched,
        "no_trigger_observed": no_trigger,
        "not_observable_passively": not_observable,
    }
