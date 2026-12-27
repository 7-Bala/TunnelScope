"""Zero-hardcode RFC 7296/7383/9242/9370 IKEv2 invariant verifier and self-supervised Protocol Twin.

Contains ZERO CVE IDs and ZERO vendor names. Every rule is a generic protocol law derived from
RFCs, so known AND future/zero-day pre-auth IKEv2 vulnerabilities surface automatically as
OBSERVED invariant violations (with timestamps so T1 daemon logs can be correlated cleanly).

Pairs with `tunnelscope.intel.compiler` and `tunnelscope.intel.dynamic_registry`.
"""
from __future__ import annotations

import json
import math
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

# IANA IKEv2 exchange types (RFC 7296 §3.1, RFC 9242, RFC 9370)
EX_INIT = 34
EX_AUTH = 35
EX_CREATE_CHILD = 36
EX_INFO = 37
EX_INTERMEDIATE = 43
EX_FOLLOWUP_KE = 44
KNOWN_EXCHANGES = {EX_INIT, EX_AUTH, EX_CREATE_CHILD, EX_INFO, EX_INTERMEDIATE, EX_FOLLOWUP_KE}
IKEV1_EXCHANGES = {2, 4, 5, 32}  # Main/Aggressive/Informational/Quick Mode (RFC 2409)
INIT_RETRY_NOTIFIES = {17, 16390}  # INVALID_KE_PAYLOAD, COOKIE (RFC 7296 §2.6)

# IANA IKEv2 payload type constants (RFC 7296 §3.2, RFC 7383 §2.5)
PL_SA = 33
PL_KE = 34
PL_NONCE = 40
PL_NOTIFY = 41
PL_SK = 46
PL_SKF = 53
KNOWN_PAYLOAD_MIN = 33
KNOWN_PAYLOAD_MAX = 53

# Singleton payloads that must not repeat inside one IKE_SA_INIT message (RFC 7296 §1.2)
INIT_SINGLETON_PAYLOADS = ((PL_SA, "SA"), (PL_KE, "KE"), (PL_NONCE, "Nonce"))

# Error/cookie notify types that legitimately abort IKE_SA_INIT without SA/KE/Nonce (RFC 7296 §3.10.1)
INIT_ABORT_NOTIFIES = {
    14,     # NO_PROPOSAL_CHOSEN
    17,     # INVALID_KE_PAYLOAD
    24,     # AUTHENTICATION_FAILED
    34,     # INVALID_MAJOR_VERSION
    35,     # INVALID_SYNTAX
    37,     # INVALID_MESSAGE_ID
    43,     # INVALID_SELECTORS
    44,     # TEMPORARY_FAILURE
    16390,  # COOKIE
}

# Expected DH / ECDH / Curve KE-data byte lengths (RFC 3526, RFC 5903, RFC 8031)
EXPECTED_KE_BYTES: dict[int, int] = {
    1: 96,      # MODP-768
    2: 128,     # MODP-1024
    5: 192,     # MODP-1536
    14: 256,    # MODP-2048
    15: 384,    # MODP-3072
    16: 512,    # MODP-4096
    17: 768,    # MODP-6144
    18: 1024,   # MODP-8192
    19: 64,     # ECP-256 (x, y)
    20: 96,     # ECP-384 (x, y)
    21: 132,    # ECP-521 (x, y)
    31: 32,     # Curve25519
    32: 56,     # Curve448
}
MODP_GROUPS = {1, 2, 5, 14, 15, 16, 17, 18}


@dataclass(frozen=True)
class InvariantViolation:
    invariant: str
    status: str            # always "OBSERVED" for deterministic RFC violations
    severity: str          # "high" | "medium" | "low"
    frame: int | None
    t: float | None
    exchange: int | None
    summary: str
    detail: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _is_zero_spi(spi: Any) -> bool:
    return isinstance(spi, str) and bool(spi) and set(spi.lower()) == {"0"}


def _pk_sig(p: dict[str, Any]) -> tuple[Any, ...]:
    return (
        p.get("exchange"),
        bool(p.get("is_response")),
        p.get("isakmp_len"),
        tuple(p.get("payloads") or ()),
    )


def _has_protected_wrapper(p: dict[str, Any]) -> bool:
    pls = set(p.get("payloads") or ())
    return bool(pls & {PL_SK, PL_SKF}) or p.get("sk_next") is not None


def _ke_violations(p: dict[str, Any]) -> list[InvariantViolation]:
    out: list[InvariantViolation] = []
    groups = p.get("ke_groups") or []
    datas = p.get("ke_data") or []
    frame = p.get("frame")
    ts = p.get("t")
    ex = p.get("exchange")
    for idx, raw_hex in enumerate(datas):
        if not isinstance(raw_hex, str) or not raw_hex:
            continue
        clean = raw_hex.replace(":", "").strip().lower()
        try:
            raw = bytes.fromhex(clean)
        except ValueError:
            continue
        grp = groups[idx] if idx < len(groups) else None
        if raw and all(b == 0 for b in raw):
            out.append(InvariantViolation(
                invariant="INV-KE-CRYPTO-BOUNDS",
                status="OBSERVED",
                severity="high",
                frame=frame,
                t=ts,
                exchange=ex,
                summary="Key Exchange public value is all zero bytes",
                detail="RFC 7296 §3.4 requires a non-degenerate group element; all-zero KE values trigger parser/math bugs.",
                evidence={"group": grp, "ke_bytes": len(raw), "pattern": "all-zero"},
            ))
            continue
        if len(raw) >= 16 and len(set(raw)) == 1:
            out.append(InvariantViolation(
                invariant="INV-KE-CRYPTO-BOUNDS",
                status="OBSERVED",
                severity="high",
                frame=frame,
                t=ts,
                exchange=ex,
                summary="Key Exchange public value repeats a single byte",
                detail="Trivial constant KE value violates Diffie-Hellman group expectations.",
                evidence={"group": grp, "ke_bytes": len(raw), "pattern": f"constant-0x{raw[0]:02x}"},
            ))
            continue
        if grp in MODP_GROUPS and int.from_bytes(raw, "big") <= 1:
            out.append(InvariantViolation(
                invariant="INV-KE-CRYPTO-BOUNDS",
                status="OBSERVED",
                severity="high",
                frame=frame,
                t=ts,
                exchange=ex,
                summary="MODP Key Exchange public value is <= 1",
                detail="Degenerate subgroup element (0 or 1) violates Diffie-Hellman safety.",
                evidence={"group": grp, "ke_bytes": len(raw), "pattern": "le-one"},
            ))
            continue
        expected = EXPECTED_KE_BYTES.get(grp) if isinstance(grp, int) else None
        if expected is not None and len(raw) != expected:
            out.append(InvariantViolation(
                invariant="INV-KE-CRYPTO-BOUNDS",
                status="OBSERVED",
                severity="high",
                frame=frame,
                t=ts,
                exchange=ex,
                summary=f"Key Exchange length mismatch for group {grp}: got {len(raw)} B, expected {expected} B",
                detail="RFC 7296 §3.4 / group RFCs fix the exact public-value length; wrong lengths trigger buffer/assertion bugs.",
                evidence={"group": grp, "ke_bytes": len(raw), "expected_bytes": expected},
            ))
    return out


def verify_ike_invariants(ike_pkts: list[dict[str, Any]], *, max_frags_per_msg: int = 16) -> dict[str, Any]:
    """Verify generic RFC 7296/7383/9242/9370 invariants over one IKE SA's parsed packet list."""
    if not ike_pkts:
        return {
            "checked": False,
            "packets_checked": 0,
            "violations": [],
            "violated_invariants": [],
            "final_state": "NO_IKE",
            "note": "no IKEv2 packets available to verify",
        }

    ordered = sorted(ike_pkts, key=lambda p: (p.get("frame") or 0, p.get("t") or 0.0))
    exs = {p.get("exchange") for p in ordered if isinstance(p.get("exchange"), int)}
    if exs and exs <= IKEV1_EXCHANGES:
        return {
            "checked": False,
            "protocol": "IKEv1",
            "packets_checked": len(ordered),
            "violations": [],
            "violated_invariants": [],
            "final_state": "IKEV1_UNCHECKED",
            "note": "IKEv1 exchange types detected; not evaluated by the IKEv2 state-machine verifier.",
        }
    violations: list[InvariantViolation] = []

    state = "INIT"
    init_req_seen = False
    init_resp_seen = False
    auth_req_seen = False
    auth_completed = False
    seen_reqs: dict[tuple[bool, int], tuple[Any, ...]] = {}
    seen_resps: dict[tuple[bool, int], tuple[Any, ...]] = {}
    max_req_msgid: dict[bool, int] = {}
    frag_counts: Counter[tuple[bool, bool, int]] = Counter()
    frag_flood_reported: set[tuple[bool, bool, int]] = set()

    for p in ordered:
        ex = p.get("exchange")
        is_resp = bool(p.get("is_response"))
        is_init = bool(p.get("is_initiator", not is_resp))
        msg_id = p.get("message_id")
        frame = p.get("frame")
        ts = p.get("t")
        pls = p.get("payloads") or []
        pl_set = set(pls)
        pl_counts = Counter(pls)
        notifies = set(p.get("notify_types") or ())
        is_frag = PL_SKF in pl_set

        # 1. Unknown exchange type
        if isinstance(ex, int) and ex not in KNOWN_EXCHANGES:
            violations.append(InvariantViolation(
                invariant="INV-EXCHANGE-ORDER",
                status="OBSERVED",
                severity="medium",
                frame=frame,
                t=ts,
                exchange=ex,
                summary=f"Unknown or non-standard IKEv2 exchange type {ex}",
                detail="Exchange type lies outside standard RFC 7296/9242/9370 types.",
                evidence={"exchange": ex},
            ))

        # 2. Fragment flood check (RFC 7383 SKF)
        if is_frag and isinstance(msg_id, int):
            fkey = (is_init, is_resp, msg_id)
            frag_counts[fkey] += 1
            if frag_counts[fkey] > max_frags_per_msg and fkey not in frag_flood_reported:
                frag_flood_reported.add(fkey)
                violations.append(InvariantViolation(
                    invariant="INV-FRAG-FLOOD",
                    status="OBSERVED",
                    severity="medium",
                    frame=frame,
                    t=ts,
                    exchange=ex,
                    summary=f"Excessive IKE fragment count ({frag_counts[fkey]}) for message_id={msg_id}",
                    detail="Abnormal SKF fragmentation may indicate a reassembly exhaustion or crash attempt.",
                    evidence={"message_id": msg_id, "fragment_count": frag_counts[fkey], "limit": max_frags_per_msg},
                ))

        # 3. Message-ID invariants (RFC 7383 SKF fragments legitimately share message_id)
        if isinstance(msg_id, int):
            key = (is_init, msg_id)
            sig = _pk_sig(p)
            table = seen_resps if is_resp else seen_reqs
            if key in table and table[key] != sig:
                prev_ex, prev_resp, _prev_len, prev_pls = table[key]
                both_same_frag = is_frag and (PL_SKF in prev_pls) and prev_ex == ex and prev_resp == is_resp
                if not both_same_frag:
                    violations.append(InvariantViolation(
                        invariant="INV-MSGID-PROTOCOL",
                        status="OBSERVED",
                        severity="medium",
                        frame=frame,
                        t=ts,
                        exchange=ex,
                        summary=f"Conflicting duplicate message_id={msg_id} in same direction",
                        detail="Valid retransmissions are byte-identical; changed exchange/length/payloads indicate injection or state confusion.",
                        evidence={"message_id": msg_id, "prev_sig": list(table[key][:3]), "new_sig": list(sig[:3])},
                    ))
            else:
                table[key] = sig

            if not is_resp:
                if ex == EX_INIT and msg_id != 0:
                    violations.append(InvariantViolation(
                        invariant="INV-MSGID-PROTOCOL",
                        status="OBSERVED",
                        severity="medium",
                        frame=frame,
                        t=ts,
                        exchange=ex,
                        summary=f"IKE_SA_INIT request uses non-zero message_id={msg_id}",
                        detail="RFC 7296 §2.2 mandates message_id 0 for IKE_SA_INIT.",
                        evidence={"message_id": msg_id},
                    ))
                # Pre-auth monotonic message_id check (window size is 1 before auth completes)
                if not auth_completed:
                    prev_max = max_req_msgid.get(is_init)
                    if (init_req_seen or auth_req_seen) and prev_max is not None and msg_id > prev_max + 1:
                        violations.append(InvariantViolation(
                            invariant="INV-MSGID-MONOTONIC",
                            status="OBSERVED",
                            severity="medium",
                            frame=frame,
                            t=ts,
                            exchange=ex,
                            summary=f"Pre-auth message_id jumped from {prev_max} to {msg_id}",
                            detail="RFC 7296 §2.3 keeps message-ID window size 1 during initial exchanges; skipped IDs violate state sequencing.",
                            evidence={"prev_msg_id": prev_max, "msg_id": msg_id},
                        ))
                    max_req_msgid[is_init] = max(prev_max, msg_id) if prev_max is not None else msg_id

            if is_resp and init_req_seen and ex != EX_INIT and (not is_init, msg_id) not in seen_reqs:
                violations.append(InvariantViolation(
                    invariant="INV-EXCHANGE-ORDER",
                    status="OBSERVED",
                    severity="medium",
                    frame=frame,
                    t=ts,
                    exchange=ex,
                    summary=f"Unsolicited response for message_id={msg_id} with no prior request",
                    detail="RFC 7296 §2.2 pairs every response with an outstanding request message_id.",
                    evidence={"message_id": msg_id, "exchange": ex},
                ))

        # 4. Optional nonce length bound when exposed by parser
        nonce_len = p.get("nonce_len")
        if isinstance(nonce_len, int) and (nonce_len < 16 or nonce_len > 256):
            violations.append(InvariantViolation(
                invariant="INV-NONCE-BOUNDS",
                status="OBSERVED",
                severity="high",
                frame=frame,
                t=ts,
                exchange=ex,
                summary=f"Nonce length {nonce_len} B outside RFC 7296 §3.9 bounds (16..256 B)",
                detail="Out-of-range Nonce payloads violate RFC 7296 and can trigger length/buffer bugs.",
                evidence={"nonce_len": nonce_len},
            ))

        # 5. Responder SPI invariants
        rspi = p.get("rspi")
        if ex == EX_INIT and not is_resp and isinstance(rspi, str) and not _is_zero_spi(rspi):
            violations.append(InvariantViolation(
                invariant="INV-RESPONDER-SPI",
                status="OBSERVED",
                severity="low",
                frame=frame,
                t=ts,
                exchange=ex,
                summary="Initial IKE_SA_INIT request carries a non-zero responder SPI",
                detail="RFC 7296 §3.1 specifies responder SPI 0 in initial IKE_SA_INIT requests.",
                evidence={"rspi": rspi},
            ))
        if ex in (EX_AUTH, EX_CREATE_CHILD, EX_INFO) and not is_resp and _is_zero_spi(rspi):
            violations.append(InvariantViolation(
                invariant="INV-RESPONDER-SPI",
                status="OBSERVED",
                severity="medium",
                frame=frame,
                t=ts,
                exchange=ex,
                summary=f"Post-INIT exchange {ex} carries zero responder SPI",
                detail="Post-INIT exchanges must address an established responder SPI.",
                evidence={"exchange": ex, "rspi": rspi},
            ))

        # 6. Payload range check (non-private non-standard payload types)
        for pt in pls:
            if isinstance(pt, int) and (pt < KNOWN_PAYLOAD_MIN or (pt > KNOWN_PAYLOAD_MAX and pt < 128)):
                violations.append(InvariantViolation(
                    invariant="INV-PAYLOAD-SCHEMA",
                    status="OBSERVED",
                    severity="low",
                    frame=frame,
                    t=ts,
                    exchange=ex,
                    summary=f"Unexpected IKEv2 payload type {pt}",
                    detail="Payload type is outside the IANA IKEv2 standardized range 33..53.",
                    evidence={"payload_type": pt, "exchange": ex},
                ))

        # 7. Exchange schema & state-machine transition rules
        if ex == EX_INIT:
            if not is_resp:
                init_req_seen = True
            else:
                init_resp_seen = True
                if notifies & INIT_RETRY_NOTIFIES:
                    # RFC 7296 §2.6: COOKIE / INVALID_KE_PAYLOAD legally restarts msg_id=0 negotiation
                    seen_reqs.pop((True, 0), None)
                    seen_resps.pop((False, 0), None)
                elif state == "INIT" and not (notifies & INIT_ABORT_NOTIFIES):
                    state = "INIT_DONE"
            if pls and not (is_resp and (notifies & INIT_ABORT_NOTIFIES)):
                missing = [name for num, name in INIT_SINGLETON_PAYLOADS if num not in pl_set]
                if missing:
                    violations.append(InvariantViolation(
                        invariant="INV-INIT-SCHEMA",
                        status="OBSERVED",
                        severity="high",
                        frame=frame,
                        t=ts,
                        exchange=ex,
                        summary=f"IKE_SA_INIT {'response' if is_resp else 'request'} missing required payload(s): {', '.join(missing)}",
                        detail="RFC 7296 §1.2 requires SA, KE, and Nonce in non-aborting IKE_SA_INIT messages.",
                        evidence={"missing": missing, "payloads": list(pls), "is_response": is_resp},
                    ))
                dups = [name for num, name in INIT_SINGLETON_PAYLOADS if pl_counts[num] > 1]
                if dups:
                    violations.append(InvariantViolation(
                        invariant="INV-DUPLICATE-PAYLOAD",
                        status="OBSERVED",
                        severity="high",
                        frame=frame,
                        t=ts,
                        exchange=ex,
                        summary=f"Duplicate singleton payload(s) in IKE_SA_INIT: {', '.join(dups)}",
                        detail="Repeated SA/KE/Nonce payloads inside one IKE_SA_INIT message can trigger parser confusion.",
                        evidence={"duplicates": dups, "payloads": list(pls)},
                    ))
            violations.extend(_ke_violations(p))

        elif ex == EX_INTERMEDIATE:
            if not init_resp_seen:
                violations.append(InvariantViolation(
                    invariant="INV-EXCHANGE-ORDER",
                    status="OBSERVED",
                    severity="high",
                    frame=frame,
                    t=ts,
                    exchange=ex,
                    summary="IKE_INTERMEDIATE appeared before IKE_SA_INIT completed",
                    detail="RFC 9242 permits IKE_INTERMEDIATE strictly between IKE_SA_INIT and IKE_AUTH.",
                    evidence={"state": state},
                ))
            elif auth_completed:
                violations.append(InvariantViolation(
                    invariant="INV-EXCHANGE-ORDER",
                    status="OBSERVED",
                    severity="high",
                    frame=frame,
                    t=ts,
                    exchange=ex,
                    summary="IKE_INTERMEDIATE appeared after IKE_AUTH completed",
                    detail="RFC 9242 forbids IKE_INTERMEDIATE after initial authentication completes.",
                    evidence={"state": state},
                ))

        elif ex == EX_AUTH:
            if not init_req_seen:
                violations.append(InvariantViolation(
                    invariant="INV-EXCHANGE-ORDER",
                    status="OBSERVED",
                    severity="high",
                    frame=frame,
                    t=ts,
                    exchange=ex,
                    summary="IKE_AUTH appeared without a preceding IKE_SA_INIT",
                    detail="RFC 7296 §1.2 requires IKE_SA_INIT before IKE_AUTH.",
                    evidence={"state": state},
                ))
            if not is_resp:
                auth_req_seen = True
                if state in ("INIT", "INIT_DONE"):
                    state = "AUTH_STARTED"
            else:
                auth_completed = True
                state = "ESTABLISHED"
            if not _has_protected_wrapper(p) and pls:
                violations.append(InvariantViolation(
                    invariant="INV-POST-AUTH-PROTECTED",
                    status="OBSERVED",
                    severity="high",
                    frame=frame,
                    t=ts,
                    exchange=ex,
                    summary="IKE_AUTH message lacks SK/SKF encrypted wrapper",
                    detail="RFC 7296 §1.2 mandates cryptographic protection for all IKE_AUTH payloads.",
                    evidence={"payloads": list(pls)},
                ))

        elif ex == EX_CREATE_CHILD:
            if (init_req_seen or init_resp_seen or auth_req_seen) and not auth_completed:
                violations.append(InvariantViolation(
                    invariant="INV-EXCHANGE-ORDER",
                    status="OBSERVED",
                    severity="high",
                    frame=frame,
                    t=ts,
                    exchange=ex,
                    summary="CREATE_CHILD_SA appeared before IKE_AUTH completed",
                    detail="RFC 7296 §1.3 permits CREATE_CHILD_SA only after initial authentication completes.",
                    evidence={"state": state, "auth_req_seen": auth_req_seen, "auth_completed": auth_completed},
                ))
            elif not (init_req_seen or init_resp_seen or auth_req_seen) and state == "INIT":
                state = "MID_SESSION_OBSERVED"
            if not _has_protected_wrapper(p) and pls:
                violations.append(InvariantViolation(
                    invariant="INV-POST-AUTH-PROTECTED",
                    status="OBSERVED",
                    severity="high",
                    frame=frame,
                    t=ts,
                    exchange=ex,
                    summary="CREATE_CHILD_SA message lacks SK/SKF encrypted wrapper",
                    detail="RFC 7296 §1.3 requires CREATE_CHILD_SA payloads to be encrypted inside SK/SKF.",
                    evidence={"payloads": list(pls)},
                ))

        elif ex == EX_INFO:
            if (init_req_seen or init_resp_seen or auth_req_seen) and not auth_completed:
                violations.append(InvariantViolation(
                    invariant="INV-EXCHANGE-ORDER",
                    status="OBSERVED",
                    severity="high",
                    frame=frame,
                    t=ts,
                    exchange=ex,
                    summary="INFORMATIONAL exchange appeared before IKE_AUTH completed",
                    detail="RFC 7296 §1.4 forbids INFORMATIONAL exchanges before initial exchanges complete.",
                    evidence={"state": state, "auth_req_seen": auth_req_seen, "auth_completed": auth_completed},
                ))
            elif not (init_req_seen or init_resp_seen or auth_req_seen) and state == "INIT":
                state = "MID_SESSION_OBSERVED"
            elif auth_completed and not _has_protected_wrapper(p) and pls:
                violations.append(InvariantViolation(
                    invariant="INV-POST-AUTH-PROTECTED",
                    status="OBSERVED",
                    severity="high",
                    frame=frame,
                    t=ts,
                    exchange=ex,
                    summary="Post-auth INFORMATIONAL message lacks SK/SKF encrypted wrapper",
                    detail="RFC 7296 §1.4 mandates encrypted protection for INFORMATIONAL exchanges.",
                    evidence={"payloads": list(pls)},
                ))

        elif ex == EX_FOLLOWUP_KE:
            if (init_req_seen or init_resp_seen or auth_req_seen) and not auth_completed:
                violations.append(InvariantViolation(
                    invariant="INV-EXCHANGE-ORDER",
                    status="OBSERVED",
                    severity="high",
                    frame=frame,
                    t=ts,
                    exchange=ex,
                    summary="IKE_FOLLOWUP_KE appeared before IKE_AUTH completed",
                    detail="RFC 9370 additional key-exchange follow-up occurs strictly after an established SA.",
                    evidence={"state": state},
                ))

    inv_ids = sorted({v.invariant for v in violations})
    return {
        "checked": True,
        "packets_checked": len(ordered),
        "violations": [v.to_dict() for v in violations],
        "violated_invariants": inv_ids,
        "final_state": state,
        "note": (
            "Generic RFC 7296/7383/9242/9370 invariant check (zero hardcoded CVE IDs). "
            "Violations are OBSERVED wire anomalies, never proof of a vulnerable daemon build."
        ),
    }


@dataclass
class StructuralBaseline:
    """Self-supervised Protocol Twin learned from clean IKEv2 handshakes (no hardcoded rules)."""

    edges: list[str]
    len_bounds: dict[str, list[int]]   # key: "exch:resp" -> [min_len, max_len]
    samples: int
    notify_sets: list[list[int]] = field(default_factory=list)
    max_frags_seen: int = 0

    def save_json(self, path: str | Path) -> Path:
        dest = Path(path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(asdict(self), indent=2) + "\n", encoding="utf-8")
        return dest

    @classmethod
    def load_json(cls, path: str | Path) -> "StructuralBaseline":
        d = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            edges=list(d["edges"]),
            len_bounds=dict(d["len_bounds"]),
            samples=int(d["samples"]),
            notify_sets=[list(x) for x in d.get("notify_sets", [])],
            max_frags_seen=int(d.get("max_frags_seen", 0)),
        )


def _node_label(p: dict[str, Any]) -> str:
    ex = p.get("exchange")
    resp = 1 if p.get("is_response") else 0
    pls = ",".join(str(x) for x in (p.get("payloads") or ()))
    return f"{ex}:{resp}:[{pls}]"


def fit_structural_baseline(sa_ike_lists: list[list[dict[str, Any]]]) -> StructuralBaseline:
    """Learn allowed transition edges, exchange size bounds, notify sets, and fragment count."""
    edges: set[str] = set()
    lens: dict[str, list[int]] = {}
    notify_sets: set[tuple[int, ...]] = set()
    max_frags = 0
    samples = 0
    for ike in sa_ike_lists:
        if not ike:
            continue
        samples += 1
        ordered = sorted(ike, key=lambda p: (p.get("frame") or 0, p.get("t") or 0.0))
        prev = "START"
        frags: Counter[tuple[bool, bool, Any]] = Counter()
        for p in ordered:
            cur = _node_label(p)
            edges.add(f"{prev}->{cur}")
            prev = cur
            lk = f"{p.get('exchange')}:{1 if p.get('is_response') else 0}"
            sz = p.get("isakmp_len")
            if isinstance(sz, int) and sz > 0:
                if lk not in lens:
                    lens[lk] = [sz, sz]
                else:
                    lens[lk][0] = min(lens[lk][0], sz)
                    lens[lk][1] = max(lens[lk][1], sz)
            nt = sorted(set(int(x) for x in (p.get("notify_types") or ())))
            if nt:
                notify_sets.add(tuple(nt))
            if PL_SKF in (p.get("payloads") or ()):
                fk = (bool(p.get("is_initiator", not p.get("is_response"))), bool(p.get("is_response")), p.get("message_id"))
                frags[fk] += 1
                max_frags = max(max_frags, frags[fk])
    return StructuralBaseline(
        edges=sorted(edges),
        len_bounds=lens,
        samples=samples,
        notify_sets=[list(x) for x in sorted(notify_sets)],
        max_frags_seen=max_frags,
    )


def score_structural_deviation(
    ike_pkts: list[dict[str, Any]],
    baseline: StructuralBaseline,
    *,
    size_slack_ratio: float = 0.50,
    min_slack_bytes: int = 128,
) -> dict[str, Any]:
    """Compare one SA against a learned Protocol Twin baseline (status INFERRED)."""
    if not ike_pkts or baseline.samples == 0:
        return {"checked": False, "anomalous": False, "anomaly_count": 0, "anomalies": []}
    edge_set = set(baseline.edges)
    known_notifies = {tuple(x) for x in baseline.notify_sets}
    ordered = sorted(ike_pkts, key=lambda p: (p.get("frame") or 0, p.get("t") or 0.0))
    anomalies: list[dict[str, Any]] = []
    frags: Counter[tuple[bool, bool, Any]] = Counter()
    prev = "START"
    for p in ordered:
        cur = _node_label(p)
        edge = f"{prev}->{cur}"
        if edge not in edge_set:
            anomalies.append({
                "kind": "unseen_transition",
                "status": "INFERRED",
                "frame": p.get("frame"),
                "t": p.get("t"),
                "exchange": p.get("exchange"),
                "edge": edge,
            })
        prev = cur
        lk = f"{p.get('exchange')}:{1 if p.get('is_response') else 0}"
        sz = p.get("isakmp_len")
        bounds = baseline.len_bounds.get(lk)
        if bounds is not None and isinstance(sz, int) and sz > 0:
            lo, hi = bounds
            pad = max(min_slack_bytes, int(math.ceil(hi * size_slack_ratio)))
            if sz < max(0, lo - pad) or sz > hi + pad:
                anomalies.append({
                    "kind": "out_of_envelope_size",
                    "status": "INFERRED",
                    "frame": p.get("frame"),
                    "t": p.get("t"),
                    "exchange": p.get("exchange"),
                    "observed_len": sz,
                    "baseline_bounds": [lo, hi],
                    "allowed_max": hi + pad,
                })
        nt = tuple(sorted(set(int(x) for x in (p.get("notify_types") or ()))))
        if nt and known_notifies and nt not in known_notifies:
            anomalies.append({
                "kind": "unseen_notify_set",
                "status": "INFERRED",
                "frame": p.get("frame"),
                "t": p.get("t"),
                "exchange": p.get("exchange"),
                "notify_types": list(nt),
            })
        if PL_SKF in (p.get("payloads") or ()):
            fk = (bool(p.get("is_initiator", not p.get("is_response"))), bool(p.get("is_response")), p.get("message_id"))
            frags[fk] += 1
            if baseline.max_frags_seen > 0 and frags[fk] > max(baseline.max_frags_seen * 2, baseline.max_frags_seen + 4):
                anomalies.append({
                    "kind": "fragment_count_spike",
                    "status": "INFERRED",
                    "frame": p.get("frame"),
                    "t": p.get("t"),
                    "exchange": p.get("exchange"),
                    "fragment_count": frags[fk],
                    "baseline_max": baseline.max_frags_seen,
                })
    return {
        "checked": True,
        "anomalous": bool(anomalies),
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
        "note": "Self-supervised structural deviation from fleet baseline (never assigns a CVE ID).",
    }
