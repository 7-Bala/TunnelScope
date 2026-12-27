"""Tests for EXP-55 TAC-Gate (RelMahal-Shape38D, JSD-Mix, residual cue, IP-TFS gate, tri-tier output)."""
from __future__ import annotations

import math
import pickle
from pathlib import Path

import numpy as np
import pytest
from sklearn.metrics import roc_auc_score

from tunnelscope.evidence.extract import build_records
from tunnelscope.leakage import attacker as at
from tunnelscope.leakage import tac_gate as tg

ROOT = Path(__file__).resolve().parents[1]
EXP51_R6 = ROOT / "experiments" / "exp51-rate-invariance" / "results" / "heldout_R6.pkl"
CAP_DG = ROOT / "testbed" / "captures" / "pq-downgrade.pcap"


def test_rate_cols_match_v2_feature_layout():
    pkts = [(i * 0.05, "out" if i % 2 == 0 else "in", 120 + (i % 5) * 40) for i in range(120)]
    w1 = np.array(at.window_features_v2(pkts), dtype=np.float64)
    assert w1.shape[1] == tg.N_V2_FEATURES == 46
    assert len(tg.RATE_COLS) == 8
    assert len(set(range(46)) - set(tg.RATE_COLS)) == 38
    assert tg.RATE_COLS == (0, 1, 15, 16, 31, 32, 43, 44)


def test_relmahal_shape38_rate_invariance_and_roundtrip(tmp_path):
    rng = np.random.default_rng(7)
    X_list, y_list = [], []
    classes = ["voip", "web", "bulk", "icmp"]
    for idx, c in enumerate(classes):
        Xc = rng.normal(loc=idx * 2.0, scale=0.4, size=(40, tg.N_V2_FEATURES))
        X_list.append(Xc)
        y_list.extend([c] * 40)
    X = np.vstack(X_list)
    y = np.array(y_list)

    ood = tg.RelMahalShapeOOD.fit(X, y, quantile=0.95)
    base_scores = ood.scores(X[:10])

    # Scaling all absolute volume/rate columns must leave scores EXACTLY unchanged
    X_fast = X[:10].copy()
    for col in tg.RATE_COLS:
        X_fast[:, col] = X_fast[:, col] * 100.0 + 5000.0
    fast_scores = ood.scores(X_fast)
    assert np.allclose(base_scores, fast_scores, atol=1e-12)

    # Save/load roundtrip with allow_pickle=False stays compact and exact
    dest = tmp_path / "ood.npz"
    ood.save_npz(dest)
    assert dest.stat().st_size < 128 * 1024
    loaded = tg.RelMahalShapeOOD.load_npz(dest)
    assert np.allclose(base_scores, loaded.scores(X[:10]), rtol=1e-4, atol=1e-4)
    assert loaded.class_names == ood.class_names
    assert loaded.threshold == pytest.approx(ood.threshold)


def test_shipped_ood_artifact_present_compact_and_rate_invariant():
    p = Path(tg.OOD_DATA)
    assert p.is_file(), "run `python -m tunnelscope.leakage.tac_gate` to generate ood_relmahal_shape38.npz"
    assert p.stat().st_size < 200 * 1024
    ood = tg.load_default_ood()
    assert ood is not None
    assert len(ood.shape_cols) == 38
    assert set(ood.class_names) == set(at.CLASSES)

    d = np.load(at.DATA, allow_pickle=False)
    sample = np.asarray(d["X"][:16], dtype=np.float64)
    s0 = ood.scores(sample)
    sample_scaled = sample.copy()
    sample_scaled[:, list(tg.RATE_COLS)] *= 50.0
    s1 = ood.scores(sample_scaled)
    assert np.allclose(s0, s1, atol=1e-12)


def test_jsd_mix_score_properties():
    p_const = np.tile([0.02, 0.72, 0.08, 0.04, 0.06, 0.03, 0.03, 0.02], (6, 1))
    m0 = tg.jsd_mix_score(p_const)
    assert m0["score"] == pytest.approx(0.0, abs=1e-9)
    assert m0["js_max"] == pytest.approx(0.0, abs=1e-9)
    assert m0["mutual_info"] == pytest.approx(0.0, abs=1e-9)

    p_switch = np.vstack([
        np.tile([0.85, 0.02, 0.02, 0.03, 0.02, 0.02, 0.02, 0.02], (3, 1)),
        np.tile([0.02, 0.02, 0.85, 0.03, 0.02, 0.02, 0.02, 0.02], (3, 1)),
    ])
    m1 = tg.jsd_mix_score(p_switch)
    assert m1["score"] > 0.40
    assert m1["js_max"] > 0.40
    assert m1["mutual_info"] > 0.30

    # Single-window edge case stays safe and zero
    assert tg.jsd_mix_score(p_const[:1])["score"] == 0.0


def test_constant_rate_shaped_pre_gate():
    # TFC MTU padding: constant 1472 B
    tfc = [(i * 0.02 + (0.01 if i % 2 else 0.0), "out", 1472) for i in range(15)]
    shaped, reason = tg.is_constant_rate_shaped(tfc)
    assert shaped is True and "TFC" in (reason or "")

    # RFC 9347 IP-TFS: constant size (e.g. 900 B) and constant pacing (10 ms)
    iptfs = [(i * 0.01, "out", 900) for i in range(40)]
    shaped2, reason2 = tg.is_constant_rate_shaped(iptfs)
    assert shaped2 is True and "IP-TFS" in (reason2 or "")

    # Normal bursty web/interactive traffic is NOT flagged as shaped
    rng = np.random.default_rng(42)
    normal = []
    t = 0.0
    for _ in range(50):
        t += float(rng.exponential(0.05))
        normal.append((t, "out", int(rng.choice([80, 140, 520, 1400]))))
    shaped3, _ = tg.is_constant_rate_shaped(normal)
    assert shaped3 is False

    # Short stream stays safe
    assert tg.is_constant_rate_shaped([(0.0, "out", 1400), (0.01, "out", 1400)])[0] is False


def test_residual_bimodality_exploratory_cue():
    # Pure bulk (large packets + exact uniform 52B TCP ACKs) -> low score
    bulk = []
    for i in range(120):
        t = i * 0.08
        bulk.append((t, "in", 1460))
        if i % 3 == 0:
            bulk.append((t + 0.005, "out", 52))
    r_bulk = tg.residual_bimodality_score(bulk)
    assert r_bulk["checked"] is True and r_bulk["exploratory"] is True
    assert r_bulk["score"] == 0.0

    # Bulk + persistent non-modal small SSH-like packets (92B, 108B) -> elevated score
    mixed = list(bulk)
    for w in range(10):
        mixed.append((w * 0.9 + 0.1, "out", 96))
        mixed.append((w * 0.9 + 0.3, "in", 112))
    r_mix = tg.residual_bimodality_score(mixed)
    assert r_mix["checked"] is True and r_mix["score"] >= 0.5


def test_tac_decide_all_tiers_and_honesty_invariants():
    cls = at.CLASSES
    p_single = np.tile([0.02, 0.72, 0.08, 0.04, 0.06, 0.03, 0.03, 0.02], (6, 1))
    p_margin_rescue = np.tile([0.06, 0.58, 0.08, 0.05, 0.07, 0.05, 0.06, 0.05], (6, 1))
    p_pair = np.tile([0.02, 0.44, 0.38, 0.02, 0.08, 0.02, 0.02, 0.02], (6, 1))
    p_mix = np.vstack([
        np.tile([0.85, 0.02, 0.02, 0.03, 0.02, 0.02, 0.02, 0.02], (3, 1)),
        np.tile([0.02, 0.02, 0.85, 0.03, 0.02, 0.02, 0.02, 0.02], (3, 1)),
    ])
    p_diff = np.tile([1.0 / 8] * 8, (6, 1))

    d_single = tg.tac_decide(p_single, cls)
    assert d_single["tier"] == "SINGLE" and d_single["set"] == ["web"] and d_single["label_suppressed"] is False

    d_rescue = tg.tac_decide(p_margin_rescue, cls)
    assert d_rescue["tier"] == "SINGLE" and d_rescue["set"] == ["web"]

    d_pair = tg.tac_decide(p_pair, cls)
    assert d_pair["tier"] == "BOUNDED_SET" and d_pair["set"] == ["web", "bulk"] and len(d_pair["labels"]) == 2

    d_mix = tg.tac_decide(p_mix, cls)
    assert d_mix["tier"] == "UNKNOWN" and d_mix["gate_stage"] == "jsd_mix" and d_mix["set"] == []

    d_diff = tg.tac_decide(p_diff, cls)
    assert d_diff["tier"] == "UNKNOWN" and d_diff["gate_stage"] == "diffuse" and d_diff["set"] == []

    d_tfs = tg.tac_decide(p_single, cls, is_shaped=True, shaped_reason="IP-TFS")
    assert d_tfs["tier"] == "UNKNOWN" and d_tfs["gate_stage"] == "ip_tfs" and d_tfs["set"] == []

    d_ood = tg.tac_decide(p_single, cls, ood_share=0.95)
    assert d_ood["tier"] == "UNKNOWN" and d_ood["gate_stage"] == "ood_shape" and d_ood["set"] == []

    # Residual cue is advisory unless enforce_residual=True
    assert tg.tac_decide(p_single, cls, residual_score=0.90, enforce_residual=False)["tier"] == "SINGLE"
    d_res = tg.tac_decide(p_single, cls, residual_score=0.90, enforce_residual=True)
    assert d_res["tier"] == "UNKNOWN" and d_res["gate_stage"] == "residual_mix"

    # Insufficient windows (<3)
    assert tg.tac_decide(p_single[:2], cls)["gate_stage"] == "insufficient_windows"


def test_jsd_mix_outperforms_shipped_mixed_rf_on_exp51_lofo():
    if EXP51_R6.is_file():
        with open(EXP51_R6, "rb") as f:
            rows = pickle.load(f)
        y_mixed = np.array([1 if r["kind"] != "single" else 0 for r in rows])
        rf_scores = np.array([float(r["mixed_score"]) for r in rows])
        # shape[6] = top_w_std, shape[10] = js_max
        jsd_scores = np.array([float(r["shape"][10]) + float(r["shape"][6]) for r in rows])
        auc_rf = roc_auc_score(y_mixed, rf_scores)
        auc_jsd = roc_auc_score(y_mixed, jsd_scores)
        assert auc_rf < 0.40, f"expected memorized RF LOFO degradation, got {auc_rf:.3f}"
        assert auc_jsd > 0.60, f"expected zero-param JSD-Mix > 0.60, got {auc_jsd:.3f}"
        return
    # CI runners do not carry gitignored *.pkl artifacts; verify against the committed EXP-55 summary
    # and live JSD-Mix discrimination on synthetic single vs temporal-switching windows.
    import json
    summary = json.loads((ROOT / "experiments" / "exp55-tac-gate" / "results" / "summary.json").read_text())
    p55_1 = summary["P55_1_jsd_mix"]
    assert p55_1["auc_jsd_mix_sw"] > p55_1["auc_rf_mix_sw"]
    assert p55_1["auc_jsd_all_mix"] > p55_1["auc_rf_all_mix"]
    p_single = np.tile([0.02, 0.72, 0.08, 0.04, 0.06, 0.03, 0.03, 0.02], (6, 1))
    p_switch = np.vstack([
        np.tile([0.85, 0.02, 0.02, 0.03, 0.02, 0.02, 0.02, 0.02], (3, 1)),
        np.tile([0.02, 0.02, 0.85, 0.03, 0.02, 0.02, 0.02, 0.02], (3, 1)),
    ])
    assert tg.jsd_mix_score(p_switch)["score"] > 0.40
    assert tg.jsd_mix_score(p_single)["score"] < 0.01


def test_assess_tac_gate_on_real_capture():
    recs = [r for r in build_records(str(CAP_DG)) if getattr(r, "_esp", [])]
    assert recs, "expected ESP packets in pq-downgrade.pcap"
    res = tg.assess_tac_gate(recs[0]._esp, recs[0].src)
    assert res["experimental"] is True
    assert res["status"] in ("measured", "abstained", "insufficient")
    dec = res["decision"]
    assert dec["tier"] in ("SINGLE", "BOUNDED_SET", "UNKNOWN")
    if dec["tier"] == "UNKNOWN":
        assert dec["set"] == [] and dec["label_suppressed"] is True
    elif dec["tier"] == "SINGLE":
        assert len(dec["set"]) == 1
    else:
        assert len(dec["set"]) == 2


def test_tac_gate_fail_closed_and_edge_cases():
    # 1. RelMahalShapeOOD.ood_share fails closed on NaN / Inf rows
    ood = tg.load_default_ood()
    assert ood is not None
    bad_nan = np.full((3, tg.N_V2_FEATURES), np.nan)
    bad_inf = np.full((2, tg.N_V2_FEATURES), np.inf)
    assert ood.ood_share(bad_nan) == 1.0
    assert ood.ood_share(bad_inf) == 1.0

    # RelMahalShapeOOD.fit rejects non-finite inputs
    with pytest.raises(ValueError, match="non-finite"):
        tg.RelMahalShapeOOD.fit(bad_nan, np.array(["a", "b", "c"]))

    # 2. tac_decide fails closed on NaN / out-of-range ood_share, residual_score, or P
    p_ok = np.tile([0.02, 0.72, 0.08, 0.04, 0.06, 0.03, 0.03, 0.02], (6, 1))
    for bad_ood in (math.nan, math.inf, -0.1, 1.5):
        d = tg.tac_decide(p_ok, at.CLASSES, ood_share=bad_ood)
        assert d["tier"] == "UNKNOWN" and d["gate_stage"] == "invalid_input" and d["label_suppressed"] is True

    for bad_res in (math.nan, math.inf):
        d = tg.tac_decide(p_ok, at.CLASSES, residual_score=bad_res, enforce_residual=False)
        assert d["tier"] == "UNKNOWN" and d["gate_stage"] == "invalid_input" and d["label_suppressed"] is True

    p_nan = p_ok.copy()
    p_nan[2, 1] = math.nan
    assert tg.tac_decide(p_nan, at.CLASSES)["gate_stage"] == "invalid_input"

    p_neg = p_ok.copy()
    p_neg[0, 0] = -0.1
    assert tg.tac_decide(p_neg, at.CLASSES)["gate_stage"] == "invalid_input"

    p_zero = p_ok.copy()
    p_zero[1, :] = 0.0
    assert tg.tac_decide(p_zero, at.CLASSES)["gate_stage"] == "invalid_input"

    # 3. tac_decide raises ValueError on classes length mismatch or empty classes
    with pytest.raises(ValueError, match="classes length"):
        tg.tac_decide(p_ok, at.CLASSES[:3])
    with pytest.raises(ValueError, match="non-empty"):
        tg.tac_decide(p_ok, [])

    # 4. jsd_mix_score raises ValueError on NaN, negative, or zero-sum rows instead of returning 0.0
    with pytest.raises(ValueError, match="non-finite or negative"):
        tg.jsd_mix_score(p_nan)
    with pytest.raises(ValueError, match="non-finite or negative"):
        tg.jsd_mix_score(p_neg)
    with pytest.raises(ValueError, match="zero-sum"):
        tg.jsd_mix_score(p_zero)

    # 5. is_constant_rate_shaped handles 1 stray control/ACK packet in TFC/MTU-padded stream
    tfc_stray = [(i * 0.02 + (0.01 if i % 2 else 0.0), "out", 1472) for i in range(50)]
    tfc_stray.append((1.05, "in", 60))
    shaped, reason = tg.is_constant_rate_shaped(tfc_stray)
    assert shaped is True and "TFC" in (reason or "")

    # But 10% small packets (like normal bulk with TCP ACKs) is NOT flagged as TFC
    not_tfc = [(i * 0.02, "out", 1472) for i in range(45)] + [(i * 0.02 + 0.005, "in", 60) for i in range(5)]
    assert tg.is_constant_rate_shaped(not_tfc)[0] is False

    # And asymmetric high-rate TCP bulk (98.4% 1500B data out, 100% 108B ACKs in) is NOT flagged as TFC
    asym_bulk = [(i * 0.001, "out", 1500) for i in range(500)] + [(i * 0.06, "in", 108) for i in range(8)]
    assert tg.is_constant_rate_shaped(asym_bulk)[0] is False
