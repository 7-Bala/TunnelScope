"""EXP-55 one-shot scorer for fresh unseen Lab J (PREREG: experiments/exp55-tac-gate/PREREG.md).

Committed/written BEFORE any Lab J capture exists. Reads ONLY `testbed/captures/exp55/`
and compares:
  - Shipped DEC-066 baseline (`attacker.py`: SoftVote + `TAU=0.65` + `MIN_CONSISTENCY=0.70`
    + `mixed_windows.npz` RF + 46D standardized k-NN OOD distance), vs
  - Opt-in TAC-Gate (`tac_gate.py`: `RelMahal-Shape38D`, zero-parameter `JSD-Mix`,
    exploratory `residual_bimodality_score`, RFC 9347 IP-TFS / RFC 4303 TFC pre-gate,
    and tri-tier `SINGLE` / `BOUNDED_SET` / `UNKNOWN`).

Refuses to overwrite existing `experiments/exp55-tac-gate/results/summary.json` unless
`--reprint` is passed (prints saved summary without re-scoring).
"""
from __future__ import annotations

import csv
import gzip
import json
import sys
import time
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

CAP = ROOT / "testbed" / "captures" / "exp55"
RES = HERE / "results"


def _load_pkts(tag: str) -> list[tuple[float, str, int]]:
    out: list[tuple[float, str, int]] = []
    with gzip.open(CAP / f"{tag}.pkts.csv.gz", "rt") as f:
        r = csv.reader(f)
        next(r, None)
        for row in r:
            if len(row) >= 3:
                out.append((float(row[0]), row[1], int(row[2])))
    return out


def _fit_knn46(max_train: int = 12000) -> tuple[StandardScaler, NearestNeighbors, float]:
    d = np.load(at.DATA, allow_pickle=False)
    X = np.asarray(d["X"], dtype=np.float64)
    if len(X) > max_train:
        idx = np.random.default_rng(0).choice(len(X), max_train, replace=False)
        X = X[idx]
    sc = StandardScaler().fit(X)
    Xs = sc.transform(X)
    nn = NearestNeighbors(n_neighbors=2, n_jobs=-1).fit(Xs)
    dists, _ = nn.kneighbors(Xs)
    cut = float(np.quantile(dists[:, 1], 0.99))
    return sc, nn, cut


def _knn46_ood_share(X: np.ndarray, sc: StandardScaler, nn: NearestNeighbors, cut: float) -> float:
    if len(X) == 0:
        return 1.0
    d, _ = nn.kneighbors(sc.transform(X), n_neighbors=1)
    return float((d[:, 0] > cut).mean())


def _safe_auc(y: list[int], s: list[float]) -> float | None:
    if len(set(y)) < 2:
        return None
    return round(float(roc_auc_score(y, s)), 4)


def main() -> int:
    summary_path = RES / "summary.json"
    if "--reprint" in sys.argv:
        if not summary_path.is_file():
            print("no saved summary.json yet", file=sys.stderr)
            return 1
        print(summary_path.read_text())
        return 0
    if summary_path.exists():
        print("REFUSING TO RE-SCORE: experiments/exp55-tac-gate/results/summary.json already exists.", file=sys.stderr)
        print("Use --reprint to inspect saved results.", file=sys.stderr)
        return 2

    man_path = CAP / "manifest.csv"
    if not man_path.is_file():
        print(f"missing {man_path}; capture Lab J first", file=sys.stderr)
        return 1

    rows = list(csv.DictReader(open(man_path)))
    rf, _sc_at, _nn_at, _cut_at, _n = at._model()
    classes = [str(c) for c in rf.classes_]
    t0 = time.perf_counter()
    ood38 = tg.load_default_ood()
    ood_load_s = time.perf_counter() - t0
    if ood38 is None:
        print("missing ood_relmahal_shape38.npz", file=sys.stderr)
        return 1
    sc46, nn46, cut46 = _fit_knn46()

    records = []
    for r in rows:
        tag = r["tag"]
        pkts = _load_pkts(tag)
        shaped, shaped_reason = tg.is_constant_rate_shaped(pkts)
        feats = at.window_features_v2(pkts)
        res_cue = tg.residual_bimodality_score(pkts)
        n_win = len(feats)
        rec = {
            "tag": tag,
            "group": r["group"],
            "suite": r["suite"],
            "profile": r["profile"],
            "true_class": r["class"],
            "variant": r["variant"],
            "packets": int(r["packets"]),
            "windows": n_win,
            "shaped": shaped,
            "shaped_reason": shaped_reason or "",
            "residual_checked": bool(res_cue["checked"]),
            "residual_score": float(res_cue["score"]),
        }
        if n_win < at.MIN_WINDOWS:
            rec.update({
                "ungated_top": "",
                "ungated_ok": False,
                "p1": 0.0,
                "agree": 0.0,
                "rf_mix_score": 0.0,
                "dec066_answer": False,
                "dec066_ok": False,
                "jsd_mix_score": 0.0,
                "ood38_share": 1.0,
                "ood46_share": 1.0,
                "tac_tier": "UNKNOWN",
                "tac_stage": "ip_tfs" if shaped else "insufficient_windows",
                "tac_set": "",
                "tac_ok": False,
            })
            records.append(rec)
            continue

        X = np.asarray(feats, dtype=np.float64)
        P = rf.predict_proba(X)
        mean_p = P.mean(axis=0)
        order = np.argsort(mean_p)[::-1]
        c1 = classes[int(order[0])]
        p1 = float(mean_p[int(order[0])])
        picks = [classes[int(i)] for i in P.argmax(axis=1)]
        agree = max(picks.count(c) for c in set(picks)) / len(picks)
        mix_res = mx.is_mixed(P)
        is_mix_rf, rf_mix = (bool(mix_res[0]), float(mix_res[1])) if mix_res is not None else (False, 0.0)
        dec066_ans = (p1 >= at.TAU) and (agree >= at.MIN_CONSISTENCY) and (not is_mix_rf)
        ood38_s = ood38.ood_share(X)
        ood46_s = _knn46_ood_share(X, sc46, nn46, cut46)
        jsd_info = tg.jsd_mix_score(P)
        tac = tg.tac_decide(
            P,
            classes,
            ood_share=ood38_s,
            is_shaped=shaped,
            shaped_reason=shaped_reason,
            residual_score=float(res_cue["score"]),
            enforce_residual=False,
        )
        tset = tac["set"]
        rec.update({
            "ungated_top": c1,
            "ungated_ok": (r["group"] in ("single", "neg_ctrl") and c1 == r["class"]),
            "p1": round(p1, 4),
            "agree": round(agree, 4),
            "rf_mix_score": round(rf_mix, 4),
            "dec066_answer": dec066_ans,
            "dec066_ok": (dec066_ans and r["group"] in ("single", "neg_ctrl") and c1 == r["class"]),
            "jsd_mix_score": round(jsd_info["score"], 4),
            "ood38_share": round(ood38_s, 4),
            "ood46_share": round(ood46_s, 4),
            "tac_tier": tac["tier"],
            "tac_stage": tac["gate_stage"],
            "tac_set": "|".join(tset),
            "tac_ok": (r["group"] in ("single", "neg_ctrl") and r["class"] in tset),
        })
        records.append(rec)

    singles = [r for r in records if r["group"] == "single" and r["windows"] >= at.MIN_WINDOWS]
    mix_sw = [r for r in records if r["group"] == "mix_sw" and r["windows"] >= at.MIN_WINDOWS]
    mix_sim = [r for r in records if r["group"] == "mix_sim" and r["windows"] >= at.MIN_WINDOWS]
    shaped_rows = [r for r in records if r["group"] == "shaped"]
    neg_a = {r["variant"]: r for r in records if r["group"] == "neg_ctrl"}
    neg_b = {r["variant"]: r for r in records if r["group"] == "single" and r["suite"] == "aes256gcm" and r["profile"] == "j40"}

    # P55-1: temporal mixing (mix_sw vs single) + all mixed (mix_sw + mix_sim vs single)
    y_sw = [0] * len(singles) + [1] * len(mix_sw)
    auc_rf_sw = _safe_auc(y_sw, [r["rf_mix_score"] for r in singles] + [r["rf_mix_score"] for r in mix_sw])
    auc_jsd_sw = _safe_auc(y_sw, [r["jsd_mix_score"] for r in singles] + [r["jsd_mix_score"] for r in mix_sw])
    y_all = [0] * len(singles) + [1] * len(mix_sw + mix_sim)
    auc_rf_all = _safe_auc(y_all, [r["rf_mix_score"] for r in singles] + [r["rf_mix_score"] for r in mix_sw + mix_sim])
    auc_jsd_all = _safe_auc(y_all, [r["jsd_mix_score"] for r in singles] + [r["jsd_mix_score"] for r in mix_sw + mix_sim])

    # Recall of mix_sw at <= 12% single FPR
    s_sorted = sorted(r["jsd_mix_score"] for r in singles)
    cut_12 = s_sorted[max(0, int(np.floor(0.88 * len(s_sorted))) - 1)] if s_sorted else 1.0
    sw_rec_at_12 = round(sum(r["jsd_mix_score"] > cut_12 for r in mix_sw) / len(mix_sw), 4) if mix_sw else None
    sw_fpr_at_12 = round(sum(r["jsd_mix_score"] > cut_12 for r in singles) / len(singles), 4) if singles else None

    # DEC-066 baseline on singles
    d66_ans = [r for r in singles if r["dec066_answer"]]
    d66_acc = round(sum(r["dec066_ok"] for r in d66_ans) / len(d66_ans), 4) if d66_ans else None
    d66_cov = round(len(d66_ans) / len(singles), 4) if singles else None

    # TAC-Gate tiers on singles (P55-2, P55-3)
    tac_s = [r for r in singles if r["tac_tier"] == "SINGLE"]
    tac_b = [r for r in singles if r["tac_tier"] == "BOUNDED_SET"]
    tac_u = [r for r in singles if r["tac_tier"] == "UNKNOWN"]
    single_acc = round(sum(r["tac_ok"] for r in tac_s) / len(tac_s), 4) if tac_s else None
    bset_hit = round(sum(r["tac_ok"] for r in tac_b) / len(tac_b), 4) if tac_b else None
    comb_cov = round((len(tac_s) + len(tac_b)) / len(singles), 4) if singles else None

    # Mixed leakage (answered as SINGLE or BOUNDED_SET)
    mix_all = mix_sw + mix_sim
    d66_mix_leaked = sum(r["dec066_answer"] for r in mix_all)
    tac_mix_leaked_single = sum(r["tac_tier"] == "SINGLE" for r in mix_all)
    tac_mix_leaked_any = sum(r["tac_tier"] != "UNKNOWN" for r in mix_all)

    # P55-4: RelMahal-Shape38D vs 46D k-NN on singles
    mean_ood38 = round(float(np.mean([r["ood38_share"] for r in singles])), 4) if singles else None
    mean_ood46 = round(float(np.mean([r["ood46_share"] for r in singles])), 4) if singles else None
    ungated_acc = round(sum(r["ungated_ok"] for r in singles) / len(singles), 4) if singles else None
    # Fit timing check
    d_train = np.load(at.DATA, allow_pickle=False)
    tf0 = time.perf_counter()
    tg.RelMahalShapeOOD.fit(d_train["X"], d_train["y"], quantile=0.99)
    fit_s = round(time.perf_counter() - tf0, 4)
    npz_bytes = Path(tg.OOD_DATA).stat().st_size

    # P55-5: exact rate invariance
    sample = np.asarray(d_train["X"][:16], dtype=np.float64)
    s0 = ood38.scores(sample)
    sample2 = sample.copy()
    sample2[:, list(tg.RATE_COLS)] *= 50.0
    max_diff = float(np.max(np.abs(s0 - ood38.scores(sample2))))

    # P55-6: IP-TFS / TFC abstention
    shaped_unknown = sum(r["tac_tier"] == "UNKNOWN" for r in shaped_rows)
    shaped_iptfs_stage = sum(r["tac_stage"] == "ip_tfs" for r in shaped_rows)

    # P55-7: aes128 vs aes256 negative control (matched variant on j40)
    neg_pairs = []
    for var, ra in sorted(neg_a.items()):
        rb = neg_b.get(var)
        if rb:
            neg_pairs.append({
                "variant": var,
                "aes128_top": ra["ungated_top"],
                "aes256_top": rb["ungated_top"],
                "aes128_p1": ra["p1"],
                "aes256_p1": rb["p1"],
                "delta_p1": round(abs(ra["p1"] - rb["p1"]), 4),
            })

    # P55-8: residual bimodality FPR on single bulk/voip vs mix_sim
    res_single_bv = [r for r in singles if r["true_class"] in ("bulk", "voip") and r["residual_checked"]]
    res_mix_sim = [r for r in mix_sim if r["residual_checked"]]
    res_fpr = round(sum(r["residual_score"] >= 0.60 for r in res_single_bv) / len(res_single_bv), 4) if res_single_bv else None
    res_tpr = round(sum(r["residual_score"] >= 0.60 for r in res_mix_sim) / len(res_mix_sim), 4) if res_mix_sim else None

    summary = {
        "counts": {
            "total_rows": len(records),
            "singles_scored": len(singles),
            "mix_sw_scored": len(mix_sw),
            "mix_sim_scored": len(mix_sim),
            "shaped_total": len(shaped_rows),
            "neg_ctrl_pairs": len(neg_pairs),
        },
        "ungated_single_acc": ungated_acc,
        "dec066_baseline": {
            "single_answered": len(d66_ans),
            "single_cov": d66_cov,
            "single_acc": d66_acc,
            "mixed_leaked": d66_mix_leaked,
            "mixed_total": len(mix_all),
        },
        "tac_gate": {
            "single_count": len(tac_s),
            "single_cov": round(len(tac_s) / len(singles), 4) if singles else None,
            "single_acc": single_acc,
            "bounded_set_count": len(tac_b),
            "bounded_set_hit": bset_hit,
            "combined_cov": comb_cov,
            "unknown_count": len(tac_u),
            "mixed_leaked_single": tac_mix_leaked_single,
            "mixed_leaked_any": tac_mix_leaked_any,
            "mixed_total": len(mix_all),
        },
        "P55_1_jsd_mix": {
            "auc_rf_mix_sw": auc_rf_sw,
            "auc_jsd_mix_sw": auc_jsd_sw,
            "auc_rf_all_mix": auc_rf_all,
            "auc_jsd_all_mix": auc_jsd_all,
            "mix_sw_recall_at_le12pct_fpr": sw_rec_at_12,
            "single_fpr_at_cut": sw_fpr_at_12,
            "cut_value": round(cut_12, 4),
        },
        "P55_4_ood": {
            "mean_ood38_share_singles": mean_ood38,
            "mean_ood46_share_singles": mean_ood46,
            "ood38_npz_bytes": npz_bytes,
            "ood38_fit_seconds": fit_s,
            "ood38_load_seconds": round(ood_load_s, 4),
        },
        "P55_5_rate_invariance": {"max_abs_diff": max_diff},
        "P55_6_shaped": {
            "total": len(shaped_rows),
            "unknown_count": shaped_unknown,
            "ip_tfs_stage_count": shaped_iptfs_stage,
            "rows": [
                {"tag": r["tag"], "true_class": r["true_class"], "shaped": r["shaped"],
                 "tac_tier": r["tac_tier"], "tac_stage": r["tac_stage"], "reason": r["shaped_reason"]}
                for r in shaped_rows
            ],
        },
        "P55_7_neg_ctrl": neg_pairs,
        "P55_8_residual_cue": {
            "single_bv_checked": len(res_single_bv),
            "single_bv_fpr_at_060": res_fpr,
            "mix_sim_checked": len(res_mix_sim),
            "mix_sim_tpr_at_060": res_tpr,
        },
    }

    RES.mkdir(parents=True, exist_ok=True)
    if records:
        with open(RES / "lab_j_sessions.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(records[0].keys()))
            w.writeheader()
            w.writerows(records)
    summary_path.write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
