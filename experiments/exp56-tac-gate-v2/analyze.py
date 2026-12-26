"""EXP-56 one-shot scorer for fresh unseen Lab K (PREREG: experiments/exp56-tac-gate-v2/PREREG.md)."""
from __future__ import annotations

import csv
import gzip
import json
import sys
from pathlib import Path

import numpy as np
from sklearn.metrics import roc_auc_score
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import StandardScaler

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

from tunnelscope.leakage import attacker as at  # noqa: E402
from tunnelscope.leakage import mixed as mx  # noqa: E402
from tunnelscope.leakage import tac_gate as tg  # noqa: E402

CAP = ROOT / "testbed" / "captures" / "exp56"
RES = HERE / "results"


def _load_pkts(tag: str) -> list[tuple[float, str, int]]:
    out = []
    with gzip.open(CAP / f"{tag}.pkts.csv.gz", "rt") as f:
        r = csv.reader(f)
        next(r, None)
        for row in r:
            if len(row) >= 3:
                out.append((float(row[0]), row[1], int(row[2])))
    return out


def _fit_knn46(max_train: int = 12000):
    d = np.load(at.DATA, allow_pickle=False)
    X = np.asarray(d["X"], dtype=np.float64)
    if len(X) > max_train:
        X = X[np.random.default_rng(0).choice(len(X), max_train, replace=False)]
    sc = StandardScaler().fit(X)
    Xs = sc.transform(X)
    nn = NearestNeighbors(n_neighbors=2, n_jobs=-1).fit(Xs)
    cut = float(np.quantile(nn.kneighbors(Xs)[0][:, 1], 0.99))
    return sc, nn, cut


def _knn46_ood(X: np.ndarray, sc, nn, cut: float) -> float:
    if len(X) == 0:
        return 1.0
    return float((nn.kneighbors(sc.transform(X), n_neighbors=1)[0][:, 0] > cut).mean())


def _safe_auc(y: list[int], s: list[float]) -> float | None:
    return round(float(roc_auc_score(y, s)), 4) if len(set(y)) >= 2 else None


def main() -> int:
    summary_path = RES / "summary.json"
    if "--reprint" in sys.argv:
        print(summary_path.read_text())
        return 0
    if summary_path.exists():
        print("REFUSING TO RE-SCORE: summary.json already exists.", file=sys.stderr)
        return 2

    rows = list(csv.DictReader(open(CAP / "manifest.csv")))
    rf = at._model()[0]
    classes = [str(c) for c in rf.classes_]
    ood38 = tg.load_default_ood()
    assert ood38 is not None
    sc46, nn46, cut46 = _fit_knn46()

    records = []
    for r in rows:
        tag = r["tag"]
        pkts = _load_pkts(tag)
        shaped, shaped_reason = tg.is_constant_rate_shaped(pkts, max_iat_cv=0.25)
        feats = at.window_features_v2(pkts)
        n_win = len(feats)
        rec = {
            "tag": tag, "group": r["group"], "suite": r["suite"], "profile": r["profile"],
            "true_class": r["class"], "variant": r["variant"], "packets": int(r["packets"]),
            "windows": n_win, "shaped": shaped, "shaped_reason": shaped_reason or "",
        }
        if n_win < at.MIN_WINDOWS:
            rec.update({
                "ungated_top": "", "ungated_ok": False, "p1": 0.0, "agree": 0.0,
                "rf_mix_score": 0.0, "dec066_answer": False, "dec066_ok": False,
                "jsd_mix_score": 0.0, "ood38_share": 1.0, "ood46_share": 1.0,
                "tac_tier": "UNKNOWN", "tac_stage": "ip_tfs" if shaped else "insufficient_windows",
                "tac_set": "", "tac_ok": False,
            })
            records.append(rec)
            continue
        X = np.asarray(feats, dtype=np.float64)
        P = rf.predict_proba(X)
        mean_p = P.mean(axis=0)
        order = np.argsort(mean_p)[::-1]
        c1, p1 = classes[int(order[0])], float(mean_p[int(order[0])])
        picks = [classes[int(i)] for i in P.argmax(axis=1)]
        agree = max(picks.count(c) for c in set(picks)) / len(picks)
        mix_res = mx.is_mixed(P)
        is_mix_rf, rf_mix = (bool(mix_res[0]), float(mix_res[1])) if mix_res is not None else (False, 0.0)
        dec066_ans = (p1 >= at.TAU) and (agree >= at.MIN_CONSISTENCY) and (not is_mix_rf)
        ood38_s = ood38.ood_share(X)
        ood46_s = _knn46_ood(X, sc46, nn46, cut46)
        jsd = tg.jsd_mix_score(P)
        tac = tg.tac_decide(
            P, classes, ood_share=ood38_s, is_shaped=shaped, shaped_reason=shaped_reason,
            th_mix=0.55, th_pair=0.80,
        )
        rec.update({
            "ungated_top": c1, "ungated_ok": (r["group"] == "single" and c1 == r["class"]),
            "p1": round(p1, 4), "agree": round(agree, 4), "rf_mix_score": round(rf_mix, 4),
            "dec066_answer": dec066_ans, "dec066_ok": (dec066_ans and r["group"] == "single" and c1 == r["class"]),
            "jsd_mix_score": round(jsd["score"], 4), "ood38_share": round(ood38_s, 4),
            "ood46_share": round(ood46_s, 4), "tac_tier": tac["tier"], "tac_stage": tac["gate_stage"],
            "tac_set": "|".join(tac["set"]), "tac_ok": (r["group"] == "single" and r["class"] in tac["set"]),
        })
        records.append(rec)

    singles = [r for r in records if r["group"] == "single" and r["windows"] >= at.MIN_WINDOWS]
    mix_sw = [r for r in records if r["group"] == "mix_sw" and r["windows"] >= at.MIN_WINDOWS]
    mix_sim = [r for r in records if r["group"] == "mix_sim" and r["windows"] >= at.MIN_WINDOWS]
    shaped_rows = [r for r in records if r["group"] == "shaped"]
    mix_all = mix_sw + mix_sim

    y_sw = [0] * len(singles) + [1] * len(mix_sw)
    d66_ans = [r for r in singles if r["dec066_answer"]]
    tac_s = [r for r in singles if r["tac_tier"] == "SINGLE"]
    tac_b = [r for r in singles if r["tac_tier"] == "BOUNDED_SET"]
    d_train = np.load(at.DATA, allow_pickle=False)
    sample = np.asarray(d_train["X"][:16], dtype=np.float64)
    s0 = ood38.scores(sample)
    sample2 = sample.copy()
    sample2[:, list(tg.RATE_COLS)] *= 50.0

    summary = {
        "counts": {
            "total_rows": len(records), "singles_scored": len(singles),
            "mix_sw_scored": len(mix_sw), "mix_sim_scored": len(mix_sim), "shaped_total": len(shaped_rows),
        },
        "ungated_single_acc": round(sum(r["ungated_ok"] for r in singles) / len(singles), 4) if singles else None,
        "dec066": {
            "single_answered": len(d66_ans),
            "single_cov": round(len(d66_ans) / len(singles), 4) if singles else None,
            "single_acc": round(sum(r["dec066_ok"] for r in d66_ans) / len(d66_ans), 4) if d66_ans else None,
            "mixed_leaked": sum(r["dec066_answer"] for r in mix_all),
            "mixed_total": len(mix_all),
        },
        "tac_gate_v2": {
            "single_count": len(tac_s),
            "single_cov": round(len(tac_s) / len(singles), 4) if singles else None,
            "single_acc": round(sum(r["tac_ok"] for r in tac_s) / len(tac_s), 4) if tac_s else None,
            "bounded_set_count": len(tac_b),
            "bounded_set_hit": round(sum(r["tac_ok"] for r in tac_b) / len(tac_b), 4) if tac_b else None,
            "combined_cov": round((len(tac_s) + len(tac_b)) / len(singles), 4) if singles else None,
            "mixed_leaked_single": sum(r["tac_tier"] == "SINGLE" for r in mix_all),
            "mixed_leaked_any": sum(r["tac_tier"] != "UNKNOWN" for r in mix_all),
            "mixed_total": len(mix_all),
        },
        "P56_1_jsd_mix": {
            "auc_rf_mix_sw": _safe_auc(y_sw, [r["rf_mix_score"] for r in singles] + [r["rf_mix_score"] for r in mix_sw]),
            "auc_jsd_mix_sw": _safe_auc(y_sw, [r["jsd_mix_score"] for r in singles] + [r["jsd_mix_score"] for r in mix_sw]),
            "mix_sw_blocked_by_jsd": sum(r["tac_stage"] == "jsd_mix" for r in mix_sw),
            "mix_sw_total": len(mix_sw),
            "single_blocked_by_jsd": sum(r["tac_stage"] == "jsd_mix" for r in singles),
        },
        "P56_4_shaped": {
            "shaped_ip_tfs_hits": sum(r["tac_stage"] == "ip_tfs" for r in shaped_rows),
            "shaped_total": len(shaped_rows),
            "single_shaped_fps": sum(r["shaped"] for r in singles),
            "rows": [
                {"tag": r["tag"], "shaped": r["shaped"], "tac_stage": r["tac_stage"], "reason": r["shaped_reason"]}
                for r in shaped_rows
            ],
        },
        "P56_5_ood": {
            "mean_ood38_singles": round(float(np.mean([r["ood38_share"] for r in singles])), 4) if singles else None,
            "mean_ood46_singles": round(float(np.mean([r["ood46_share"] for r in singles])), 4) if singles else None,
            "rate_invariance_max_abs_diff": float(np.max(np.abs(s0 - ood38.scores(sample2)))),
        },
    }
    RES.mkdir(parents=True, exist_ok=True)
    with open(RES / "lab_k_sessions.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(records[0].keys()))
        w.writeheader()
        w.writerows(records)
    summary_path.write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
