"""Assessment engine — rules as versioned data (ADR-003, invariant I5).

Evaluates baseline rule sets (rules/*.yaml) against an EvidenceRecord and emits
Verdicts. Every verdict names its baseline authority and rule id and carries the
finding's evidence (I3). Absence of evidence NEVER becomes PASS or FAIL:
- finding UNKNOWN        -> verdict UNKNOWN
- finding NOT_OBSERVABLE -> verdict NOT_OBSERVABLE
- finding CONTRADICTORY  -> verdict CONTRADICTORY
Only an actually-observed value is asserted against (I4, DEC-008).
"""
from __future__ import annotations

import glob
import os
from dataclasses import dataclass, field

import yaml

from ..errors import DependencyError
from ..ingest.tshark import KE_METHOD
from ..evidence.record import EvidenceRecord, Status

# Shipped inside the package (tunnelscope/rules/, package data) so an installed
# copy has its baselines. They used to live at the repo root, resolved relative
# to the source checkout: an installed wheel found none and assessed every
# capture against nothing, silently (found by the on-prem install test, 2026-09-18).
RULES_DIR = os.environ.get("TUNNELSCOPE_RULES_DIR", os.path.join(os.path.dirname(os.path.dirname(__file__)), "rules"))

# DH group name -> IANA id, from the one table the ingest layer names groups
# with (a second, partial copy here once scored every unnamed group as -1,
# i.e. FAIL: EXP-13 found strong groups 17/18 would have failed that way).
_DH_ID = {name: i for i, name in KE_METHOD.items() if i and not name.startswith("ML-KEM")}


def _dh_id(value) -> int | None:
    """IANA id of a DH group finding value ('MODP-2048', or 'dh-N' for a group
    the ingest table doesn't name); None when it can't be told."""
    if not isinstance(value, str):
        return None
    if value in _DH_ID:
        return _DH_ID[value]
    if value.startswith("dh-") and value[3:].isdigit():
        return int(value[3:])
    return None


@dataclass
class Verdict:
    baseline: str
    authority: str
    rule_id: str
    title: str
    verdict: str          # PASS | FAIL | UNKNOWN | NOT_OBSERVABLE | CONTRADICTORY
    severity: str
    attribute: str
    observed: object = None
    message: str = ""
    evidence: list = field(default_factory=list)

    def to_dict(self):
        d = self.__dict__.copy()
        d["evidence"] = [e.__dict__ if hasattr(e, "__dict__") else e for e in self.evidence]
        return d


def _assert(op: str, want, value) -> bool | None:
    """True = meets the rule, False = does not, None = the rule cannot judge
    this value (reported UNKNOWN, never FAIL and never PASS)."""
    if op == "equals":       return value == want
    if op == "not_equals":   return value != want
    if op == "in":           return value in want
    if op == "not_in":       return value not in want
    if op == "matches_any":  return isinstance(value, str) and any(w in value for w in want)
    if op == "dh_group_ge":
        # DISA V-207193's literal test ("DH Group of 16 or greater"): by IANA number
        g = _dh_id(value)
        return None if g is None else g >= want
    if op == "dh_group_not_in":
        g = _dh_id(value)
        return None if g is None else g not in want
    if op == "dh_groups_none_in":
        # a list of offered groups: fails if ANY of them is in `want`
        if not isinstance(value, list):
            return None
        ids = [_dh_id(v) for v in value]
        if any(g in want for g in ids if g is not None):
            return False
        return None if any(g is None for g in ids) else True
    if op == "contains":     return isinstance(value, list) and want in value
    if op == "not_contains":
        # T-122 (EXP-35): e.g. "AH should not be deployed"; a non-list can't be judged, so UNKNOWN, never PASS
        return None if not isinstance(value, list) else want not in value
    if op in ("candidates_not_all_in", "candidates_none_in"):
        # value: a candidate SET (the wire narrows it, can't always resolve it)
        if not isinstance(value, list) or not value:
            return None
        bad = [v for v in value if v in want]
        if op == "candidates_none_in":
            return None if bad and len(bad) < len(value) else not bad
        return None if bad and len(bad) < len(value) else len(bad) < len(value)
    if op == "seq_clean":
        return isinstance(value, dict) and value.get("replayed", 0) == 0 and value.get("resets", 0) == 0
    if op == "pq_present":   return isinstance(value, list) and any("ML-KEM" in str(v) for v in value)
    if op == "candidate_required":
        # T-122: FAIL if the wire rules the required family out; otherwise the rule cannot confirm it (the sieve
        # narrows families but never sees key length, F-05), so UNKNOWN, never PASS
        if not isinstance(value, list) or not value:
            return None
        return False if want not in value else None
    raise ValueError(f"unknown assert op: {op}")


def available_profiles(rules_dir: str = RULES_DIR) -> list[str]:
    """Opt-in baselines in rules/profiles/ (T-122: e.g. CNSA 2.0, a national-security profile that would make
    every ordinary tunnel FAIL if it were a default)."""
    return sorted(os.path.splitext(os.path.basename(f))[0] for f in glob.glob(os.path.join(rules_dir, "profiles", "*.yaml")))


_IKEV1_BASELINE = {
    "baseline": "RFC-9395-IKEv1",
    "authority": "RFC 9395 - Deprecation of IKEv1 and Obsoleted Algorithms, with RFC 8247 cryptographic requirements",
    "url": "https://www.rfc-editor.org/rfc/rfc9395.html",
    "rules": [
        {
            "id": "RFC9395-IKEV1-ENCR",
            "applies_to_ike_version": "IKEv1",
            "title": "IKEv1 encryption must not rely on weak/legacy ciphers (DES, 3DES)",
            "attribute": "ike_encr",
            "assert": {"op": "matches_any", "value": ["AES-GCM", "AES-CBC", "AES-CTR", "AES-CCM", "ChaCha20"]},
            "severity": "medium",
            "fail_message": "IKEv1 negotiated a non-AES legacy cipher (such as DES or 3DES)",
            "section": "RFC 9395 1; RFC 8247 2.1",
            "page": "rfc8247:6,7; rfc9395:1",
            "source": ["rfc8247", "rfc9395"],
            "quote": [
                "IKEv1 has been moved to Historic status.",
                "ENCR_DES can be brute-forced using off-the-shelf hardware.",
                "ENCR_3DES has been downgraded from RFC 4307 MUST- to MAY.",
            ],
            "note": "Checks Phase-1 SA encryption on IKEv1 sessions where RFC 8247 IKEv2-only rules do not apply.",
        },
        {
            "id": "RFC9395-IKEV1-PRF",
            "applies_to_ike_version": "IKEv1",
            "title": "IKEv1 hash/PRF must not rely on MD5 or SHA-1",
            "attribute": "ike_prf",
            "assert": {"op": "in", "value": ["PRF-HMAC-SHA2-256", "PRF-HMAC-SHA2-384", "PRF-HMAC-SHA2-512", "PRF-AES128-XCBC", "PRF-AES128-CMAC"]},
            "severity": "medium",
            "fail_message": "IKEv1 negotiated a legacy hash/PRF algorithm (HMAC-MD5 or HMAC-SHA-1)",
            "section": "RFC 8247 2.2; RFC 9395 1",
            "page": "rfc8247:8; rfc9395:1",
            "source": ["rfc8247", "rfc9395"],
            "quote": [
                "Internet Key Exchange Version 1 (IKEv1) has been deprecated, and RFCs 2407, 2408, and 2409 have been moved to Historic status.",
                "PRF_HMAC_MD5 has been downgraded from MAY in RFC 4307 to MUST NOT.",
                "PRF_HMAC_SHA1 has been downgraded from MUST in RFC 4307 to MUST-",
            ],
            "note": "Checks Phase-1 SA hash/PRF on IKEv1 sessions against SHA-2 / AES-PRF algorithms.",
        },
        {
            "id": "RFC9395-IKEV1-DH",
            "applies_to_ike_version": "IKEv1",
            "title": "IKEv1 key exchange must not use discouraged DH groups (1, 2, 5, 22, 23, 24)",
            "attribute": "ike_dh_group",
            "assert": {"op": "dh_group_not_in", "value": [1, 2, 5, 22, 23, 24]},
            "severity": "high",
            "fail_message": "IKEv1 negotiated a discouraged key-exchange group (such as MODP-768, MODP-1024, or MODP-1536)",
            "section": "RFC 8247 2.4; RFC 9395 1",
            "page": "rfc8247:10; rfc9395:1",
            "source": ["rfc8247", "rfc9395"],
            "quote": [
                "Group 5 or the 1536-bit MODP Group has been downgraded from MAY in RFC 4307 to SHOULD NOT.",
                "Group 2 or the 1024-bit MODP Group has been downgraded from MUST- in RFC 4307 to SHOULD NOT.",
                "Group 1 or the 768-bit MODP Group was not mentioned in RFC 4307 and",
            ],
            "note": "Checks Phase-1 SA DH group on IKEv1 sessions so MODP-1024 and MODP-1536 fail even outside DISA Group 16 policy.",
        },
    ],
}


def load_baselines(rules_dir: str = RULES_DIR, profiles: list[str] | None = None) -> list[dict]:
    out = []
    files = sorted(glob.glob(os.path.join(rules_dir, "*.yaml")))
    for f in files:
        with open(f) as fh:
            out.append(yaml.safe_load(fh))
    if not out:
        # An assessment against zero baselines has no verdicts, which reads as
        # "nothing wrong". That is absence scored as compliance (I8): refuse.
        raise DependencyError(
            f"no baselines found in {os.path.abspath(rules_dir)}: refusing to assess against nothing "
            "(reinstall TunnelScope, or point TUNNELSCOPE_RULES_DIR at a rules directory)")
    expanded: list[str] = []
    want_ikev1 = False
    for name in profiles or []:
        if name == "all":
            want_ikev1 = True
            expanded.extend(p for p in available_profiles(rules_dir) if p not in expanded)
        elif name == "rfc9395-ikev1":
            want_ikev1 = True
        elif name not in expanded:
            expanded.append(name)
    for name in expanded:
        path = os.path.join(rules_dir, "profiles", f"{name}.yaml")
        if not os.path.isfile(path):
            raise DependencyError(f"unknown rules profile {name!r}; available: {', '.join(available_profiles(rules_dir)) or 'none'}")
        with open(path) as fh:
            out.append(yaml.safe_load(fh))
    if want_ikev1:
        out.append(_IKEV1_BASELINE)
    return out


def assess_record(rec: EvidenceRecord, baselines: list[dict] | None = None) -> list[Verdict]:
    baselines = baselines if baselines is not None else load_baselines()
    verdicts = []
    for b in baselines:
        for rule in b["rules"]:
            need = rule.get("applies_to_protocol")
            if need:
                pf = rec.findings.get("ipsec_protocols")
                if not (pf is not None and isinstance(pf.value, list) and need in pf.value):
                    continue     # e.g. no AH verdict for an ESP-only SA: not applicable, not "unknown"
            need_ike = rule.get("applies_to_ike_version")
            if need_ike:
                iv = rec.findings.get("ike_version")
                if iv is not None and iv.value not in (None, need_ike):
                    continue     # e.g. RFC 8247 is an IKEv2 document: it says nothing about an IKEv1 session
            f = rec.findings.get(rule["attribute"])
            common = dict(baseline=b["baseline"], authority=b["authority"], rule_id=rule["id"],
                          title=rule["title"], severity=rule.get("severity", "medium"),
                          attribute=rule["attribute"])
            if f is None or f.status == Status.UNKNOWN:
                verdicts.append(Verdict(**common, verdict="UNKNOWN",
                                        message="attribute not observed at this vantage",
                                        evidence=f.evidence if f else [])); continue
            if f.status == Status.NOT_OBSERVABLE:
                verdicts.append(Verdict(**common, verdict="NOT_OBSERVABLE",
                                        message=f.note, evidence=f.evidence)); continue
            if f.status == Status.CONTRADICTORY:
                verdicts.append(Verdict(**common, verdict="CONTRADICTORY",
                                        message=f.note, evidence=f.evidence)); continue
            a = rule["assert"]
            ok = _assert(a["op"], a.get("value"), f.value)
            if ok is None:
                verdicts.append(Verdict(**common, verdict="UNKNOWN", observed=f.value, evidence=f.evidence,
                                        message=f"this rule cannot judge the observed value {f.value!r}"))
                continue
            verdicts.append(Verdict(
                **common, verdict="PASS" if ok else "FAIL",
                observed=f.value, evidence=f.evidence,
                message="" if ok else rule.get("fail_message", "does not meet the baseline")))
    return verdicts
