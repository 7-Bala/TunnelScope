"""Plain-English explanations of a tunnel's verdicts (T-082), for non-experts.

Deterministic and fully offline: every FAIL, every UNKNOWN/not-observable gap,
the attacker-exposure and anomaly results, each rendered from the verdict data
plus a fixed glossary of what the rule means and what to do. No language model
of any kind, by decision (2026-09-20: every model in TunnelScope is trained by
the project on its own data; text generation is not a modelling problem here).
Invariant I8 holds by construction: the only facts are the evidence graph's.
"""
from __future__ import annotations

import os

# What each rule means, in plain words, and what to do about a FAIL.
GLOSSARY = {
    "V-207205": ("the tunnel uses the old IKEv1 handshake instead of IKEv2",
                 "IKEv1 has known weaknesses and is retired by current standards",
                 "move the tunnel to IKEv2"),
    "V-207193": ("the key exchange uses a Diffie-Hellman group below what the US DoD requires (group 16 or higher)",
                 "a weaker key exchange is easier for a well-funded attacker to break later",
                 "configure a stronger group, such as ECP-384 or MODP-4096"),
    "V-207223": ("the handshake's integrity check is weaker than SHA-384",
                 "the integrity check is what stops tampering with the handshake",
                 "use a SHA-384 or SHA-512 based integrity setting"),
    "RFC8247-DH-MUST": ("the tunnel agreed on a key-exchange group that the IPsec standard (RFC 8247) says must not or should not be used",
                        "these groups are too weak today",
                        "remove that group from both ends and use MODP-2048 or stronger, or an elliptic-curve group"),
    "RFC8247-DH-OFFER": ("one side still OFFERS key-exchange groups that RFC 8247 forbids, even if this tunnel did not pick one",
                         "any peer (or an attacker in the middle) that asks for the weak group can get it",
                         "delete the weak groups from that endpoint's proposal list"),
    "RFC8247-ENCR": ("the handshake is not encrypted with AES",
                     "RFC 8247 recommends AES, preferably AES-GCM",
                     "switch the handshake cipher to AES-GCM or AES-CBC"),
    "CVE-2026-78135": ("the handshake shows the pattern of a known attack: a tunnel request sent before the peers finished proving who they are",
                       "on vulnerable software this lets an unauthenticated party act before authentication",
                       "patch the VPN software and check its logs for the peer that did this"),
    "CVE-WATCH-KE-MALFORMED": ("a key exchange value in the handshake is malformed (all zeros, or the wrong length for its group)",
                               "several known crashes and bypasses are triggered by exactly this kind of malformed key exchange",
                               "patch the VPN software and check which peer sent the malformed handshake"),
    "CVE-WATCH-INFO-BEFORE-AUTH": ("a control message appeared before the peers finished authenticating, when it cannot be protected yet",
                                   "on vulnerable software this pattern has crashed the IKE daemon",
                                   "patch the VPN software and check the peer that sent it"),
    "CVE-WATCH-INIT-PAYLOADS": ("a handshake request is missing a part the standard requires (its proposal, key exchange, or nonce)",
                                "several known crashes are triggered by a handshake with required parts left out",
                                "patch the VPN software and check the peer that sent it"),
    "DST-PQ-KE": ("the key exchange is classical only, with no post-quantum part",
                  "traffic recorded today could be decrypted later by a large quantum computer",
                  "plan a move to a hybrid post-quantum key exchange (ML-KEM added to the classical one)"),
    "DST-PQ-DOWNGRADE": ("a post-quantum key exchange was offered but the tunnel fell back to classical only",
                         "that fallback is exactly what a downgrade attack would cause",
                         "find out why the peer refused ML-KEM, and stop allowing the classical-only fallback"),
    "RFC4301-CONFIDENTIALITY": ("this traffic is protected only by AH, which checks integrity but does not encrypt",
                                "anyone on the network path can read the content",
                                "switch the tunnel from AH to ESP (with AES-GCM)"),
    "RFC8221-AH-INTEG": ("the AH integrity algorithm is HMAC-MD5-96, which RFC 8221 forbids",
                         "MD5 is broken and must not protect anything",
                         "change the AH integrity setting to HMAC-SHA2-256 or stronger"),
    "RFC8221-AH-LEGACY": ("AH uses a 96-bit legacy integrity algorithm (MD5, SHA-1 or XCBC; the wire cannot tell which)",
                          "RFC 8221 forbids MD5 and expects SHA-1 to be demoted",
                          "use HMAC-SHA2-256 or stronger for AH"),
    "RFC8221-ESP-3DES": ("the data cipher can only be 3DES, which RFC 8221 says should not be used",
                         "3DES is slow and has a small block size that limits safe data volumes",
                         "move the data (ESP) cipher to AES-GCM"),
    "RFC4303-SEQ": ("a packet was sent twice with the same sequence number on one tunnel",
                    "that is what a replay attack looks like on the wire (or a broken sender)",
                    "confirm anti-replay is on at both ends, and investigate who sent the repeated packet"),
    "CNSA2-IKE-ENCR": ("the handshake is not encrypted with AES-GCM using a 256-bit key",
                       "the CNSA 2.0 IPsec profile (for US national security systems) requires exactly that",
                       "set the IKE encryption to AES-GCM-16 with a 256-bit key"),
    "CNSA2-IKE-PRF": ("the handshake's key-derivation function is not HMAC-SHA2-384 or -512",
                      "the CNSA 2.0 IPsec profile requires SHA-384 or SHA-512 based key derivation",
                      "set the IKE PRF to HMAC-SHA2-384 or HMAC-SHA2-512"),
    "CNSA2-IKE-KE": ("the first key exchange does not use ECP-384, MODP-3072 or MODP-4096",
                     "the CNSA 2.0 IPsec profile allows only those groups for the classical part",
                     "configure ECP-384, MODP-3072 or MODP-4096"),
    "CNSA2-ADDKE": ("the handshake did not add an ML-KEM-1024 post-quantum key exchange",
                    "the CNSA 2.0 IPsec profile requires ML-KEM-1024 on top of the classical exchange (ML-KEM-768 is not enough)",
                    "add ML-KEM-1024 as the first additional key exchange (RFC 9370) on both ends"),
    "CNSA2-ESP-ENCR": ("the data packets' sizes rule out AES-GCM, which the CNSA 2.0 profile requires (a pass is never claimed: the key size cannot be seen)",
                       "the CNSA 2.0 IPsec profile requires ESP with AES-GCM and a 256-bit key",
                       "switch the data (ESP) cipher to AES-GCM-16 with a 256-bit key"),
    "CNSA2-AUTH": ("the peers do not authenticate with ML-DSA-87 signatures",
                   "the CNSA 2.0 IPsec profile requires ML-DSA-87; the method is encrypted, so only endpoint data can confirm it",
                   "check the endpoints' authentication settings and move them to ML-DSA-87 certificates"),
    "NIST77-IKE-VERSION": ("the tunnel uses IKEv1, not IKEv2",
                           "NIST SP 800-77r1 lists IKEv1 as legacy and says existing IKEv1 deployments should be converted to IKEv2",
                           "move both ends to IKEv2"),
    "NIST77-IKE-ENCR": ("the handshake is not encrypted with AES (GCM, CTR, CBC or CCM)",
                        "NIST SP 800-77r1 recommends only AES for IKE; 3DES is legacy and NIST says to upgrade it to AES",
                        "set the IKE encryption to AES-GCM or AES-CBC"),
    "NIST77-IKE-PRF": ("the handshake's key-derivation function is not HMAC-SHA2-256, -384 or -512",
                       "NIST SP 800-77r1 recommends only HMAC-SHA-2; HMAC-SHA-1 is legacy and HMAC-MD5 must not be used",
                       "set the IKE PRF to HMAC-SHA2-256 or stronger"),
    "NIST77-IKE-INTEG": ("the handshake's integrity check is not HMAC-SHA2-256, -384 or -512",
                         "NIST SP 800-77r1 recommends only HMAC-SHA-2 because it is stronger than HMAC-SHA-1",
                         "set the IKE integrity algorithm to HMAC-SHA2-256 or stronger"),
    "NIST77-DH-APPROVED": ("the key exchange uses DH group 1, 2, 5 or 22",
                           "NIST says these groups are not approved: they give less than 112 bits of security",
                           "use DH group 14 or larger, or an elliptic-curve group (19, 20, 21)"),
    "NIST77-DH-RECOMMENDED": ("the key exchange group is not one of DH 14 to 21",
                              "NIST SP 800-77r1 recommends only groups 14 to 21 (Curve25519/448, groups 31/32, are listed as expected in future, not yet recommended)",
                              "use DH group 14 or larger, or ECP-256/384/521 (groups 19, 20, 21)"),
    "NIST77-PFS": ("the rekey did not carry a new key exchange (no perfect forward secrecy)",
                   "NIST SP 800-77r1 says PFS should be used unless its extra cost is a problem; without it, one stolen key opens later traffic too",
                   "turn on PFS for the Child SAs (a DH group in the ESP proposal)"),
    "NIST77-AH": ("the tunnel uses AH",
                  "NIST SP 800-77r1 says AH is obsolete and should not be deployed; AH does not encrypt",
                  "use ESP (with encryption, or ESP-NULL / AES-GMAC if encryption is not wanted) instead of AH"),
    "NIST77-ESP-ENCR": ("the data packets' sizes fit only non-AES ciphers",
                        "NIST SP 800-77r1 recommends only AES for ESP; 3DES is deprecated",
                        "move the data (ESP) cipher to AES-GCM"),
    "NIST77-ESP-INTEG": ("the data packets carry only a 96-bit legacy integrity check (SHA-1 or MD5 based)",
                         "NIST SP 800-77r1 recommends HMAC-SHA-2 or AES-GMAC for ESP integrity",
                         "use AES-GCM, or HMAC-SHA2-256 or stronger, for ESP"),
    "NIST77-AUTH": ("the peers' authentication cannot be confirmed as RSA/DSA/ECDSA with 128-bit strength",
                    "NIST SP 800-77r1 recommends signatures with 128-bit security strength (e.g. RSA 3072 or larger); the method is encrypted on the wire",
                    "check the endpoints' certificates and keys"),
    "NSA-IKE-DH-EXAMPLE": ("the key exchange is not Diffie-Hellman group 16",
                           "NSA's IPsec configuration guide gives group 16 as its example of a CNSSP 15 setting; it does not say other groups are wrong, so this is a note, not a failure of the tunnel",
                           "if you want to match the guide's example, use DH group 16 on both ends"),
    "NSA-IKE-ENCR-EXAMPLE": ("the handshake is not encrypted with AES using a 256-bit key",
                             "NSA's IPsec configuration guide gives AES-256 as its example of a CNSSP 15 setting; other choices are not called wrong, so this is a note",
                             "if you want to match the guide's example, set the IKE encryption to AES-256"),
    "NSA-IKE-PRF-EXAMPLE": ("the handshake's key-derivation function is not HMAC-SHA2-384",
                            "NSA's IPsec configuration guide gives SHA-384 as its example hash; this is a note, not a failure of the tunnel",
                            "if you want to match the guide's example, set the IKE PRF to HMAC-SHA2-384"),
    "NSA-IKE-INTEG-EXAMPLE": ("the handshake's integrity check is not HMAC-SHA2-384",
                              "NSA's IPsec configuration guide gives SHA-384 as its example hash; this is a note, not a failure of the tunnel",
                              "if you want to match the guide's example, set the IKE integrity algorithm to HMAC-SHA2-384"),
    "NSA-ESP-SUITE-EXAMPLE": ("the data packets' sizes rule out AES-CBC with HMAC-SHA2-384, NSA's IPsec example (a pass is never claimed: the key size cannot be seen)",
                              "NSA's IPsec configuration guide gives AES-256 with SHA-384 in CBC mode as its example; other suites are not called wrong, so this is a note",
                              "if you want to match the guide's example, set the data (ESP) suite to AES-256-CBC with HMAC-SHA2-384"),
    "NSA-IKE-OUTDATED-ENCR": ("the handshake is encrypted with DES or 3DES",
                              "NSA's guide names DES and 3DES as outdated and says a tunnel using non-compliant algorithms should be investigated at once",
                              "move the IKE encryption to AES, and find out why the weak algorithm was accepted"),
    "NSA-IKE-OUTDATED-DH": ("the key exchange uses Diffie-Hellman group 1, 2 or 5",
                            "NSA's guide names these groups as outdated and says a tunnel using non-compliant algorithms should be investigated at once",
                            "use DH group 14 or larger, or an elliptic-curve group, and find out why the weak group was accepted"),
    "NSA-OFFER-OUTDATED-DH": ("the initiator still offers Diffie-Hellman group 1, 2 or 5",
                              "NSA's guide says leaving extra weak policies acceptable lets an attacker in the middle force a downgrade, and tells administrators to remove them",
                              "remove the weak groups from the IKE proposals on both ends, not only from the preferred one"),
    "NSA-ESP-OUTDATED": ("the data packets' sizes fit only DES or 3DES",
                         "NSA's guide names DES and 3DES as outdated",
                         "move the data (ESP) cipher to AES-GCM or AES-CBC"),
    "RFC9395-IKEV1-ENCR": ("the IKEv1 handshake negotiated a weak legacy cipher such as DES or 3DES",
                           "DES can be brute-forced directly and 3DES is legacy with 64-bit block limits; IKEv1 itself is deprecated",
                           "upgrade the cipher to AES (and migrate the tunnel to IKEv2)"),
    "RFC9395-IKEV1-PRF": ("the IKEv1 handshake negotiated a legacy hash or PRF (MD5 or SHA-1)",
                          "MD5 is forbidden and SHA-1 is deprecated due to collision weaknesses",
                          "configure SHA-256 or stronger (and migrate the tunnel to IKEv2)"),
    "RFC9395-IKEV1-DH": ("the IKEv1 handshake negotiated a discouraged Diffie-Hellman group (such as MODP-768, 1024, or 1536)",
                         "these small groups fall below modern security margins and are vulnerable to precomputation attacks",
                         "configure DH group 14 (MODP-2048) or stronger, and migrate to IKEv2"),
}

# what a status means, for gaps
_GAP = {"UNKNOWN": "could not be determined from this capture",
        "NOT_OBSERVABLE": "cannot be seen from a passive capture at all (it needs endpoint data)"}


def _posture_line(sa: dict) -> str:
    p = sa.get("posture") or "unknown"
    return f"Post-quantum posture: {p}."


def explain_sa(sa: dict, anomaly: dict | None = None, local_llm: bool | None = None,
               api_llm: bool | None = None) -> dict:
    """Stage 1. `sa` is one entry of api.server.analysis_json()['sas']."""
    fails = [v for v in sa["verdicts"] if v["verdict"] == "FAIL"]
    contras = [v for v in sa["verdicts"] if v["verdict"] == "CONTRADICTORY"]
    passes = [v for v in sa["verdicts"] if v["verdict"] == "PASS"]
    highs = [v for v in fails if v["severity"] == "high"]
    head = (f"This tunnel between {sa['src']} and {sa['dst']} was checked against {len(sa['verdicts'])} rules: "
            f"{len(passes)} passed, {len(fails)} failed"
            + (f", {len(highs)} of them high severity" if highs else "")
            + (f", {len(contras)} contradictory" if contras else "")
            + ", and the rest could not be judged from this capture.")
    points = []
    for v in sorted(contras, key=lambda v: v["rule_id"]):
        points.append({"kind": "contradiction", "rule_id": v["rule_id"], "severity": v["severity"],
                       "text": f"{v['rule_id']} (CONTRADICTORY): evidence sources disagree — {v.get('message') or v['title']}."})
    for v in sorted(fails, key=lambda v: ({"high": 0, "medium": 1}.get(v["severity"], 2), v["rule_id"])):
        g = GLOSSARY.get(v["rule_id"])
        ob = v.get("observed")
        ob = ", ".join(map(str, ob)) if isinstance(ob, list) else ob
        seen = f" (seen: {ob})" if ob not in (None, "") else ""
        if g:
            points.append({"kind": "fail", "rule_id": v["rule_id"], "severity": v["severity"],
                           "text": f"{v['rule_id']} ({v['severity']}): {g[0]}{seen}. Why it matters: {g[1]}. "
                                   f"What to do: {g[2]}."})
        else:
            points.append({"kind": "fail", "rule_id": v["rule_id"], "severity": v["severity"],
                           "text": f"{v['rule_id']} ({v['severity']}): {v['title']}{seen}."})
    f = {x["attribute"]: x for x in sa.get("findings", [])}
    tt = f.get("traffic_type")
    if tt and tt["status"] == "INFERRED":
        points.append({"kind": "exposure", "text": f"Traffic inside (model prediction, {round(100 * tt['value']['probability'])}% "
                                                   f"confidence): {tt['value']['label']}. {tt['note']}"})
    ax = f.get("attacker_exposure")
    if ax and ax["status"] == "MEASURED":
        points.append({"kind": "exposure", "text": f"Traffic shape: {ax['note']}"})
    unseen = [f"{x['attribute'].replace('_', ' ')} {_GAP[x['status']]}"
              for x in sa.get("findings", []) if x["status"] in _GAP]
    if anomaly and anomaly.get("status") == "anomalous":
        for a in anomaly["anomalies"]:
            if a["severity"] != "informational":
                points.append({"kind": "anomaly", "text": f"Change from this tunnel's usual behaviour: {a['message']}."})
    elif anomaly and anomaly.get("status") == "learning":
        points.append({"kind": "anomaly", "text": f"Still learning this tunnel's normal behaviour "
                                                  f"({anomaly['observations']} of {anomaly['needed']} observations)."})
    if not fails and not contras:
        points.insert(0, {"kind": "ok", "text": "No rule failed. That is not the same as secure: "
                                                "some checks could not be made from this capture (listed below)."})
    res = {"summary": head + " " + _posture_line(sa), "points": points, "unseen": unseen, "source": "template"}

    if local_llm is None:
        env_flag = os.environ.get("TUNNELSCOPE_LOCAL_LLM", "").strip().lower()
        use_llm = env_flag in ("1", "true", "yes", "on")
    else:
        use_llm = bool(local_llm)

    # DEC-055: a hosted model may do the same rewording, only when the operator chose it (server-side setting, or the
    # CLI flag); addresses are masked before anything is sent and every sentence passes the same fact check.
    if api_llm is None:
        use_api = os.environ.get("TUNNELSCOPE_REPHRASE_BACKEND", "").strip().lower() == "api"
    else:
        use_api = bool(api_llm)
    if use_api:
        try:
            from ..rephrase import api as _api
            texts = [res["summary"]] + [pt.get("text", "") for pt in res["points"]]
            outs, meta = _api.rephrase_many(texts)
            if outs[0] is not None:
                res["summary_rephrased"] = outs[0]
            for pt, o in zip(res["points"], outs[1:]):
                if o is not None:
                    pt["text_rephrased"] = o
            if any(o is not None for o in outs):
                res["rephrase_source"] = "api"
                res["rephrase_model"] = meta.get("model_id")
        except Exception:
            pass
    elif use_llm:
        try:
            from ..rephrase.rephrase import rephrase
            rephrased_sum = rephrase(res["summary"])
            if rephrased_sum is not None:
                res["summary_rephrased"] = rephrased_sum
            for pt in res["points"]:
                if "text" in pt:
                    rephrased_pt = rephrase(pt["text"])
                    if rephrased_pt is not None:
                        pt["text_rephrased"] = rephrased_pt
        except Exception:
            pass
    return res


def as_text(e: dict) -> str:
    lines = [e.get("summary", "")]
    how = "rephrased by an API model" if e.get("rephrase_source") == "api" else "rephrased locally"
    if e.get("summary_rephrased"):
        lines.append(f"  ({how}: {e['summary_rephrased']})")
    lines.append("")
    for p in e.get("points", []):
        lines.append(f"- {p.get('text', '')}")
        if p.get("text_rephrased"):
            lines.append(f"  ({how}: {p['text_rephrased']})")
    if e.get("unseen"):
        lines += ["", "Not visible in this capture:"] + [f"- {u}" for u in e["unseen"]]
    return "\n".join(lines)

