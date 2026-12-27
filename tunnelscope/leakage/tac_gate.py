"""TAC-Gate: Tri-Tier Adaptive Conformal & Information-Theoretic Abstention Gate (EXP-55).

Opt-in replacement gate designed after the EXP-51 cutoff audit; DEC-066 (`attacker.py`,
`TAU = 0.65`, `mixed_windows.npz`) remains the shipped default until a fresh unseen lab
(`Lab J`) scores `experiments/exp55-tac-gate/PREREG.md`.

Four components (pure numpy + scikit-learn, `allow_pickle=False`, zero new dependencies):
  1. RelMahalShapeOOD: class-conditional Ledoit-Wolf Relative Mahalanobis Distance
     (Ren et al., 2021) over the 38 rate-free shape columns of `window_features_v2()`.
     Absolute volume/rate columns (`RATE_COLS`) stay inside the *classifier* (EXP-51 showed
     removing them hurts classification) and are excluded only from *OOD detection*.
  2. jsd_mix_score(P): zero-parameter temporal mixing detector (`js_max + top_w_std`),
     plus Jensen mutual information `I(W;Y) = H(mean) - mean(H_w)`.
  3. residual_bimodality_score(pkts): exploratory sub-window cue for simultaneous
     high-rate + low-rate mixtures (`bulk + ssh`, `voip + tmux`, `bulk + icmp`). Advisory
     only (disabled from hard rejection by default until Lab J validates FPR <= 10%).
  4. is_constant_rate_shaped(pkts): deterministic RFC 9347 IP-TFS / RFC 4303 TFC
     constant-rate and MTU-padding abstention pre-gate.
"""
from __future__ import annotations

import math
import os
import threading
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from . import attacker as _at

# Exact indices in `attacker.window_features_v2()` (46 columns total):
#   out block [0..14]: 0=out_n, 1=out_sum
#   in  block [15..29]: 15=in_n, 16=in_sum
#   share [30]
#   v2 extra [31..45]: 31=pps, 32=bps, 43=ctx_pps, 44=ctx_bps
RATE_COLS: tuple[int, ...] = (0, 1, 15, 16, 31, 32, 43, 44)
N_V2_FEATURES = 46
OOD_DATA = os.path.join(os.path.dirname(os.path.dirname(__file__)), "models", "ood_relmahal_shape38.npz")

_OOD_LOCK = threading.Lock()
_OOD_CACHE: dict[str, "RelMahalShapeOOD"] = {}


@dataclass
class RelMahalShapeOOD:
    """Class-conditional Ledoit-Wolf Relative Mahalanobis OOD over 38 shape features."""

    shape_cols: np.ndarray
    scaler_mean: np.ndarray
    scaler_scale: np.ndarray
    bg_mean: np.ndarray
    bg_prec: np.ndarray
    class_names: tuple[str, ...]
    class_means: np.ndarray
    class_precs: np.ndarray
    threshold: float
    quantile: float = 0.99

    @classmethod
    def fit(cls, X: np.ndarray, y: np.ndarray, *, quantile: float = 0.99) -> "RelMahalShapeOOD":
        from sklearn.covariance import LedoitWolf

        X_arr = np.asarray(X, dtype=np.float64)
        y_arr = np.asarray(y)
        if X_arr.ndim != 2 or X_arr.shape[1] != N_V2_FEATURES:
            raise ValueError(f"expected (n, {N_V2_FEATURES}) feature matrix, got {X_arr.shape}")
        if not np.all(np.isfinite(X_arr)):
            raise ValueError("feature matrix contains non-finite values")
        if not (0.0 < quantile < 1.0):
            raise ValueError("quantile must be in (0, 1)")

        shape_cols = np.array([i for i in range(X_arr.shape[1]) if i not in RATE_COLS], dtype=np.int32)
        Xs_raw = X_arr[:, shape_cols]
        mean = Xs_raw.mean(axis=0)
        scale = Xs_raw.std(axis=0)
        scale = np.where(scale > 1e-12, scale, 1.0)
        Xs = (Xs_raw - mean) / scale

        bg_mean = Xs.mean(axis=0)
        bg_prec = LedoitWolf().fit(Xs).precision_

        names = tuple(sorted(set(str(c) for c in y_arr.tolist())))
        c_means, c_precs = [], []
        y_str = np.array([str(c) for c in y_arr.tolist()])
        for c in names:
            Xc = Xs[y_str == c]
            c_means.append(Xc.mean(axis=0))
            c_precs.append(LedoitWolf().fit(Xc).precision_ if len(Xc) >= 10 else bg_prec.copy())

        inst = cls(
            shape_cols=shape_cols,
            scaler_mean=mean,
            scaler_scale=scale,
            bg_mean=bg_mean,
            bg_prec=bg_prec,
            class_names=names,
            class_means=np.stack(c_means),
            class_precs=np.stack(c_precs),
            threshold=0.0,
            quantile=float(quantile),
        )
        inst.threshold = float(np.quantile(inst.scores(X_arr), quantile))
        return inst

    def scores(self, X: np.ndarray) -> np.ndarray:
        """Relative Mahalanobis score per row: min_c d_M(x, c) - d_M(x, background). Higher = more alien."""
        X_arr = np.asarray(X, dtype=np.float64)
        if X_arr.ndim == 1:
            X_arr = X_arr.reshape(1, -1)
        if X_arr.shape[1] != N_V2_FEATURES:
            raise ValueError(f"expected {N_V2_FEATURES} features, got {X_arr.shape[1]}")
        Z = (X_arr[:, self.shape_cols] - self.scaler_mean) / self.scaler_scale
        diff_bg = Z - self.bg_mean
        db = np.einsum("ij,jk,ik->i", diff_bg, self.bg_prec, diff_bg)
        best = np.full(len(Z), np.inf, dtype=np.float64)
        for i in range(len(self.class_names)):
            diff = Z - self.class_means[i]
            dc = np.einsum("ij,jk,ik->i", diff, self.class_precs[i], diff)
            best = np.minimum(best, dc)
        return best - db

    def ood_share(self, X: np.ndarray) -> float:
        """Fraction of windows exceeding the threshold or non-finite (fail-closed: 1.0 when empty)."""
        X_arr = np.asarray(X, dtype=np.float64)
        if X_arr.size == 0:
            return 1.0
        s = self.scores(X_arr)
        return float((~np.isfinite(s) | (s > self.threshold)).mean())

    def save_npz(self, path: str | os.PathLike[str]) -> Path:
        dest = Path(path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        np.savez_compressed(
            dest,
            shape_cols=self.shape_cols.astype(np.int32),
            scaler_mean=self.scaler_mean.astype(np.float32),
            scaler_scale=self.scaler_scale.astype(np.float32),
            bg_mean=self.bg_mean.astype(np.float32),
            bg_prec=self.bg_prec.astype(np.float32),
            class_names=np.array(self.class_names),
            class_means=self.class_means.astype(np.float32),
            class_precs=self.class_precs.astype(np.float32),
            threshold=np.array(self.threshold, dtype=np.float64),
            quantile=np.array(self.quantile, dtype=np.float64),
        )
        return dest

    @classmethod
    def load_npz(cls, path: str | os.PathLike[str]) -> "RelMahalShapeOOD":
        d = np.load(str(path), allow_pickle=False)
        return cls(
            shape_cols=d["shape_cols"].astype(np.int32),
            scaler_mean=d["scaler_mean"].astype(np.float64),
            scaler_scale=d["scaler_scale"].astype(np.float64),
            bg_mean=d["bg_mean"].astype(np.float64),
            bg_prec=d["bg_prec"].astype(np.float64),
            class_names=tuple(str(x) for x in d["class_names"].tolist()),
            class_means=d["class_means"].astype(np.float64),
            class_precs=d["class_precs"].astype(np.float64),
            threshold=float(d["threshold"]),
            quantile=float(d["quantile"]) if "quantile" in d.files else 0.99,
        )


def build_ood_artifact(data_path: str | os.PathLike[str] = _at.DATA, out_path: str | os.PathLike[str] = OOD_DATA,
                       *, quantile: float = 0.99) -> RelMahalShapeOOD:
    """Deterministically build and save `ood_relmahal_shape38.npz` from the shipped v2 training array."""
    d = np.load(str(data_path), allow_pickle=False)
    ood = RelMahalShapeOOD.fit(d["X"], d["y"], quantile=quantile)
    ood.save_npz(out_path)
    return ood


def load_default_ood(path: str | os.PathLike[str] = OOD_DATA) -> RelMahalShapeOOD | None:
    """Thread-safe cached loader for the shipped RelMahal-Shape38D artifact."""
    key = str(Path(path).resolve())
    with _OOD_LOCK:
        cached = _OOD_CACHE.get(key)
        if cached is not None:
            return cached
        if not os.path.isfile(path):
            return None
        loaded = RelMahalShapeOOD.load_npz(path)
        _OOD_CACHE[key] = loaded
        return loaded


def _entropy(p: np.ndarray) -> float:
    return float(-np.sum(p * np.log(p + 1e-12)))


def _js(a: np.ndarray, b: np.ndarray) -> float:
    m = 0.5 * (a + b)
    kl = lambda p, q: float(np.sum(p * np.log((p + 1e-12) / (q + 1e-12))))
    return 0.5 * (kl(a, m) + kl(b, m))


def jsd_mix_score(P: np.ndarray) -> dict[str, float]:
    """Zero-parameter temporal mixing score from per-window probability vectors `P`.

    Returns dict with:
      - `score`: `js_max + top_w_std` (EXP-51 LOFO pooled AUROC 0.663 vs RF 0.301)
      - `js_max`: maximum pairwise Jensen-Shannon divergence between windows
      - `js_mean`: mean pairwise Jensen-Shannon divergence
      - `top_w_std`: standard deviation of per-window max probability
      - `mutual_info`: Jensen gap `H(mean) - mean(H_w)` >= 0
    """
    P_arr = np.asarray(P, dtype=np.float64)
    if P_arr.size > 0 and (not np.all(np.isfinite(P_arr)) or np.any(P_arr < 0.0)):
        raise ValueError("probability matrix contains non-finite or negative values")
    if P_arr.ndim != 2 or len(P_arr) < 2:
        return {"score": 0.0, "js_max": 0.0, "js_mean": 0.0, "top_w_std": 0.0, "mutual_info": 0.0}
    row_sums = P_arr.sum(axis=1, keepdims=True)
    if np.any(row_sums <= 0.0):
        raise ValueError("probability matrix contains a zero-sum row")
    P_norm = P_arr / row_sums
    top_w = P_norm.max(axis=1)
    top_w_std = float(top_w.std())
    js_vals = [_js(P_norm[i], P_norm[j]) for i in range(len(P_norm)) for j in range(i + 1, len(P_norm))]
    js_max = float(max(js_vals, default=0.0))
    js_mean = float(np.mean(js_vals)) if js_vals else 0.0
    mean_p = P_norm.mean(axis=0)
    mi = max(0.0, _entropy(mean_p) - float(np.mean([_entropy(row) for row in P_norm])))
    return {
        "score": js_max + top_w_std,
        "js_max": js_max,
        "js_mean": js_mean,
        "top_w_std": top_w_std,
        "mutual_info": mi,
    }


def is_constant_rate_shaped(
    pkts: list[tuple[float, str, int]],
    *,
    min_pkts: int = 20,
    min_tfc_len: int = 1200,
    max_size_cv: float = 0.03,
    max_iat_cv: float = 0.10,
) -> tuple[bool, str | None]:
    """Deterministic RFC 9347 IP-TFS / RFC 4303 TFC shaping pre-gate.

    Distinguishes:
      - TFC MTU padding: all packet lengths identical at >= min_tfc_len (or >= 98% padded
        in each direction with >= 5 packets), OR minimum length >= min_tfc_len with tight
        size CV <= max_size_cv (covers strongSwan tfc_padding < MTU, e.g. {1456, 1500}).
      - Constant-rate IP-TFS: both packet size CV and inter-arrival CV collapse
        (callers may raise max_iat_cv, e.g. 0.25, to tolerate bridged timer jitter).
    """
    if len(pkts) < 5:
        return False, None
    ordered = sorted((p for p in pkts if math.isfinite(p[0]) and p[2] > 0), key=lambda p: p[0])
    if len(ordered) < 5:
        return False, None
    sizes = np.array([p[2] for p in ordered], dtype=np.float64)
    size_mean = float(sizes.mean())
    size_cv = float(sizes.std() / size_mean) if size_mean > 0 else 1.0
    mode_sz, mode_n = Counter(int(s) for s in sizes.tolist()).most_common(1)[0]
    mode_share = mode_n / len(ordered)
    if float(sizes.min()) >= min_tfc_len and size_cv <= max_size_cv:
        return (
            True,
            f"all packets >= {int(sizes.min())} B (size CV {size_cv:.3f}): TFC/MTU padding hides size channel",
        )
    if mode_sz >= min_tfc_len and (mode_n == len(ordered) or (len(ordered) >= 10 and mode_share >= 0.98)):
        # In bidirectional captures, real TFC/MTU padding pads BOTH directions to >= min_tfc_len,
        # whereas high-rate TCP bulk has >= 95% MTU data in one direction and tiny ACKs in the other.
        out_sz = [int(p[2]) for p in ordered if p[1] == "out"]
        in_sz = [int(p[2]) for p in ordered if p[1] == "in"]
        bidir_tfc = True
        if len(out_sz) >= 5 and len(in_sz) >= 5:
            o_mode, o_n = Counter(out_sz).most_common(1)[0]
            i_mode, i_n = Counter(in_sz).most_common(1)[0]
            bidir_tfc = (
                o_mode >= min_tfc_len and i_mode >= min_tfc_len
                and (o_n / len(out_sz)) >= 0.98 and (i_n / len(in_sz)) >= 0.98
            )
        if bidir_tfc:
            if mode_n == len(ordered):
                return True, f"constant packet size ({mode_sz} B): TFC/MTU padding hides size channel"
            return (
                True,
                f"near-constant packet size ({mode_sz} B, {mode_share:.1%} of packets): TFC/MTU padding hides size channel",
            )
    if len(ordered) < min_pkts:
        return False, None
    ts = np.array([p[0] for p in ordered], dtype=np.float64)
    iats = np.diff(ts)
    size_mean = float(sizes.mean())
    iat_mean = float(iats.mean())
    if size_mean <= 0 or iat_mean <= 0:
        return False, None
    size_cv = float(sizes.std() / size_mean)
    iat_cv = float(iats.std() / iat_mean)
    if size_cv <= max_size_cv and iat_cv <= max_iat_cv:
        return True, (
            f"near-constant packet size (CV {size_cv:.3f}) and pacing (IAT CV {iat_cv:.3f}): "
            "consistent with RFC 9347 IP-TFS constant-rate shaping"
        )
    return False, None


def residual_bimodality_score(
    pkts: list[tuple[float, str, int]],
    *,
    win_s: float = _at.WIN,
    min_pkts: int = 30,
    min_windows: int = 3,
) -> dict[str, Any]:
    """Exploratory T0 cue for simultaneous high-rate + low-rate traffic mixing.

    Targets flows such as `bulk + ssh`, `voip + tmux`, or `bulk + icmp` where a dominant
    stream drowns out a sparse secondary stream in aggregate 2-second window averages.
    Counts distinct non-modal small packets (`60 <= ip_len <= 180` B, excluding the single
    most frequent small size to suppress uniform pure TCP ACKs) co-occurring inside windows
    dominated by either large packets (`>= 1000` B) or a tight steady cadence (`200..420` B
    or uniform packet-size core).

    Exploratory only: must NOT hard-reject traffic until EXP-55 Lab J verifies FPR <= 10%.
    """
    if len(pkts) < min_pkts:
        return {"checked": False, "score": 0.0, "active_window_share": 0.0, "note": "too few packets"}
    ordered = sorted(pkts, key=lambda p: p[0])
    t0 = ordered[0][0]
    last_full = int((ordered[-1][0] - t0) // win_s) - 1
    buckets: dict[int, list[int]] = {}
    for t, _d, sz in ordered:
        idx = int((t - t0) // win_s)
        if idx <= last_full:
            buckets.setdefault(idx, []).append(int(sz))
    if len(buckets) < min_windows:
        return {"checked": False, "score": 0.0, "active_window_share": 0.0, "note": "too few complete windows"}

    # Identify the single most common small packet size globally (typically pure TCP ACK)
    all_small = [sz for szs in buckets.values() for sz in szs if 52 <= sz <= 180]
    modal_small = Counter(all_small).most_common(1)[0][0] if all_small else None

    flagged = 0
    total = 0
    for szs in buckets.values():
        if len(szs) < 5:
            continue
        total += 1
        arr = np.array(szs, dtype=np.float64)
        large_share = float((arr >= 1000).mean())
        # Tight steady medium/voice core (e.g. G.711/G.722/Opus constant-ish frames)
        med_core = arr[(arr >= 180) & (arr < 1000)]
        steady_core = (len(med_core) >= 8 and len(med_core) / len(arr) >= 0.70
                       and float(med_core.std() / max(med_core.mean(), 1.0)) <= 0.12)
        if large_share < 0.60 and not steady_core:
            continue
        # Non-modal small packets (exclude exact modal TCP ACK size to reduce bulk-only FPs)
        non_modal = [sz for sz in szs if 60 <= sz <= 180 and (modal_small is None or abs(sz - modal_small) > 4)]
        if len(non_modal) >= 2 and len(set(non_modal)) >= 1:
            flagged += 1
    if total < min_windows:
        return {"checked": False, "score": 0.0, "active_window_share": 0.0, "note": "too few dense windows"}
    share = flagged / total
    return {
        "checked": True,
        "score": round(float(share), 4),
        "active_window_share": round(float(share), 4),
        "flagged_windows": flagged,
        "checked_windows": total,
        "exploratory": True,
        "note": (
            "exploratory sub-window residual cue: detects non-modal small packets co-occurring "
            "with a dominant large or steady stream (uncalibrated until EXP-55 Lab J)"
        ),
    }


def tac_decide(
    P: np.ndarray,
    classes: list[str] | tuple[str, ...],
    *,
    ood_share: float = 0.0,
    is_shaped: bool = False,
    shaped_reason: str | None = None,
    residual_score: float = 0.0,
    enforce_residual: bool = False,
    th_single: float = 0.65,
    th_single_margin_js: float = 0.45,
    th_pair: float = 0.70,
    th_agree: float = 0.70,
    th_mix: float = 0.35,
    th_residual: float = 0.60,
    th_ood_hard: float = 0.90,
) -> dict[str, Any]:
    """Tri-tier honest classification decision: `SINGLE` | `BOUNDED_SET` | `UNKNOWN`."""
    P_arr = np.asarray(P, dtype=np.float64)
    if len(classes) == 0:
        raise ValueError("classes must be non-empty")
    if P_arr.ndim == 2 and P_arr.shape[1] != len(classes):
        raise ValueError(f"classes length ({len(classes)}) does not match P columns ({P_arr.shape[1]})")
    if is_shaped:
        return {
            "tier": "UNKNOWN",
            "gate_stage": "ip_tfs",
            "set": [],
            "labels": [],
            "label_suppressed": True,
            "reason": shaped_reason or "constant-rate IP-TFS/TFC shaping flattens size and timing",
        }
    if P_arr.ndim != 2 or len(P_arr) < _at.MIN_WINDOWS:
        return {
            "tier": "UNKNOWN",
            "gate_stage": "insufficient_windows",
            "set": [],
            "labels": [],
            "label_suppressed": True,
            "reason": f"fewer than {_at.MIN_WINDOWS} complete windows",
        }
    ood_f = float(ood_share)
    res_f = float(residual_score)
    if not math.isfinite(ood_f) or not (0.0 <= ood_f <= 1.0):
        return {
            "tier": "UNKNOWN",
            "gate_stage": "invalid_input",
            "set": [],
            "labels": [],
            "label_suppressed": True,
            "reason": "non-finite or out-of-range OOD share",
        }
    if not math.isfinite(res_f):
        return {
            "tier": "UNKNOWN",
            "gate_stage": "invalid_input",
            "set": [],
            "labels": [],
            "label_suppressed": True,
            "reason": "non-finite residual mixing score",
        }
    row_sums = P_arr.sum(axis=1, keepdims=True)
    if not np.all(np.isfinite(P_arr)) or np.any(P_arr < 0.0) or np.any(row_sums <= 0.0):
        return {
            "tier": "UNKNOWN",
            "gate_stage": "invalid_input",
            "set": [],
            "labels": [],
            "label_suppressed": True,
            "reason": "invalid probability matrix (non-finite, negative, or zero-sum row)",
        }

    P_norm = P_arr / row_sums
    mix = jsd_mix_score(P_norm)
    mean_p = P_norm.mean(axis=0)
    order = np.argsort(mean_p)[::-1]
    p1 = float(mean_p[order[0]])
    p2 = float(mean_p[order[1]]) if len(order) > 1 else 0.0
    margin = p1 - p2
    c1 = str(classes[order[0]])
    c2 = str(classes[order[1]]) if len(order) > 1 else c1
    picks = P_norm.argmax(axis=1)
    agree = Counter(picks.tolist()).most_common(1)[0][1] / len(picks)
    common = {
        "p1": round(p1, 3),
        "p2": round(p2, 3),
        "p_set_top2": round(p1 + p2, 3),
        "margin": round(margin, 3),
        "agree": round(float(agree), 3),
        "mix_score": round(mix["score"], 4),
        "js_max": round(mix["js_max"], 4),
        "top_w_std": round(mix["top_w_std"], 4),
        "mutual_info": round(mix["mutual_info"], 4),
        "ood_share": round(ood_f, 3),
        "residual_score": round(res_f, 4),
    }

    if mix["score"] >= th_mix:
        return {
            **common,
            "tier": "UNKNOWN",
            "gate_stage": "jsd_mix",
            "set": [],
            "labels": [],
            "label_suppressed": True,
            "reason": "window probabilities diverge (likely temporally mixed traffic)",
        }
    if enforce_residual and res_f >= th_residual:
        return {
            **common,
            "tier": "UNKNOWN",
            "gate_stage": "residual_mix",
            "set": [],
            "labels": [],
            "label_suppressed": True,
            "reason": "persistent small non-modal packets inside a dominant stream (exploratory residual cue)",
        }
    if ood_f >= th_ood_hard:
        return {
            **common,
            "tier": "UNKNOWN",
            "gate_stage": "ood_shape",
            "set": [],
            "labels": [],
            "label_suppressed": True,
            "reason": "shape features lie far outside all known traffic classes (RelMahal-Shape38D)",
        }
    if agree >= th_agree and (p1 >= th_single or margin * (1.0 - mix["js_max"]) >= th_single_margin_js):
        return {
            **common,
            "tier": "SINGLE",
            "gate_stage": "accepted_single",
            "set": [c1],
            "labels": [_at.LABEL.get(c1, c1)],
            "label_suppressed": False,
            "reason": None,
        }
    if len(order) > 1 and (p1 + p2) >= th_pair:
        return {
            **common,
            "tier": "BOUNDED_SET",
            "gate_stage": "accepted_pair",
            "set": [c1, c2],
            "labels": [_at.LABEL.get(c1, c1), _at.LABEL.get(c2, c2)],
            "label_suppressed": False,
            "reason": "top class alone did not clear SINGLE threshold; narrowed honestly to top 2 candidates",
        }
    return {
        **common,
        "tier": "UNKNOWN",
        "gate_stage": "diffuse",
        "set": [],
        "labels": [],
        "label_suppressed": True,
        "reason": "probability mass is spread across more than two traffic classes",
    }


def assess_tac_gate(
    esp: list[dict],
    out_src: str | None = None,
    *,
    ood_model: RelMahalShapeOOD | None = None,
    enforce_residual: bool = False,
) -> dict[str, Any]:
    """Run the opt-in EXP-55 TAC-Gate pipeline over one tunnel's ESP packets."""
    if out_src is None and esp:
        out_src = esp[0]["src"]
    pkts = _at._packets(esp, out_src)
    shaped, shaped_reason = is_constant_rate_shaped(pkts)
    if shaped:
        return {
            "status": "abstained",
            "windows": 0,
            "experimental": True,
            "residual": residual_bimodality_score(pkts),
            "decision": tac_decide(np.empty((0, len(_at.CLASSES))), _at.CLASSES,
                                   is_shaped=True, shaped_reason=shaped_reason),
        }
    feats = _at.window_features_v2(pkts)
    if len(feats) < _at.MIN_WINDOWS:
        return {
            "status": "insufficient",
            "windows": len(feats),
            "experimental": True,
            "residual": residual_bimodality_score(pkts),
            "decision": tac_decide(np.empty((len(feats), len(_at.CLASSES))), _at.CLASSES),
        }
    rf, _sc, _nn, _cut, _n = _at._model()
    X = np.asarray(feats, dtype=np.float64)
    P = rf.predict_proba(X)
    ood = ood_model if ood_model is not None else load_default_ood()
    ood_s = ood.ood_share(X) if ood is not None else 0.0
    residual = residual_bimodality_score(pkts)
    dec = tac_decide(
        P,
        [str(c) for c in rf.classes_],
        ood_share=ood_s,
        residual_score=residual["score"],
        enforce_residual=enforce_residual and bool(residual["checked"]),
    )
    return {
        "status": "measured",
        "windows": len(feats),
        "experimental": True,
        "ood_model_loaded": ood is not None,
        "residual": residual,
        "decision": dec,
    }


def _main() -> None:
    ood = build_ood_artifact()
    sz = Path(OOD_DATA).stat().st_size
    print(f"wrote {OOD_DATA} ({sz:,} B, {len(ood.class_names)} classes, threshold={ood.threshold:.4f})")


if __name__ == "__main__":
    _main()
