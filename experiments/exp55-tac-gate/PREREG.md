# EXP-55 — TAC-Gate: RelMahal-Shape38D OOD, JSD-Mix, Residual Bimodality, IP-TFS Gate, and Tri-Tier Conformal Abstention (PREREG)

**Status:** Pre-registered before building `tunnelscope/leakage/tac_gate.py` or capturing any new unseen test lab (`Lab J`).  
**Branch:** `task/tac-gate-exp55` (branched from `main` at `8a62dd5`).  
**Does not alter shipped defaults:** `DEC-066` (`tunnelscope/leakage/attacker.py`, `TAU = 0.65`, `MIN_CONSISTENCY = 0.70`, `mixed_windows.npz`) remains untouched and default until `Lab J` passes every pre-registered ship bar below and the owner approves a new decision record.

## Background (already observed on spent data — NOT test evidence)

Auditing EXP-51's saved `heldout_R6.pkl` (`2,455` single sessions across `10` families + `92` mixed sessions) and `lab_g_sessions.csv` (`64` single + `16` mixed sessions; **spent** in EXP-51) exposed three root causes behind the harsh coverage–accuracy wall:

1. **`mixed_windows.npz` RF fails out-of-family:** In-sample on `mixed_windows.npz` it scores `AUROC = 1.000` (`92/92` mixed `>= 0.65`), yet in strict LOFO it blocks `0/92` mixed sessions at `tau = 0.65` (max `0.3455`, pooled `AUROC = 0.301`), and on spent Lab G it blocked `0/16` (max `0.5599 < 0.65`). All `14` blocked Lab G mixed sessions were stopped solely by `p1 < 0.65`.
2. **Global standardized 46D k-NN OOD conflates link speed with alien traffic:** EXP-51 falsified removing rate features *from the classifier* (`R1: 0.467` vs `R0: 0.514`). Keeping absolute rate/volume columns inside the classifier while excluding the 8 exact rate/volume columns `(0, 1, 15, 16, 31, 32, 43, 44)` (`out_n`, `out_sum`, `in_n`, `in_sum`, `pps`, `bps`, `ctx_pps`, `ctx_bps`) from the OOD detector only — using class-conditional Ledoit-Wolf Relative Mahalanobis Distance (Ren et al., 2021) — substantially reduces false OOD alarms on accurate unseen families while keeping alien-family detection high.
3. **Binary accept-or-abstain throws away valid narrowing:** When `SINGLE` abstains (`2,051` sessions in LOFO), `p1 + p2 >= 0.70` covers `502` additional sessions (`c1` alone right in `257/502 = 51.2%`); exact top-2 set hit rate was NOT saved in `heldout_R6.pkl` and is therefore **TBD until scored on fresh `Lab J`**.

## Design Under Test (`tunnelscope/leakage/tac_gate.py`)

Zero new runtime dependencies (`numpy` + `scikit-learn` only; `allow_pickle=False`).

1. **`RelMahalShapeOOD` (`tunnelscope/models/ood_relmahal_shape38.npz`):**
   - Shape columns: the `38` columns of `window_features_v2()` excluding `RATE_COLS = (0, 1, 15, 16, 31, 32, 43, 44)`.
   - Fit: standardize shape columns, compute Ledoit-Wolf shrinkage precision matrix for background and each class `c`, compute `s(x) = min_c d_M(x, c) - d_M(x, bg)`, calibrate `threshold` at the `99th` percentile of training-family windows.
2. **`jsd_mix_score(P)` (zero-parameter temporal mixing detector):**
   - `score = js_max + top_w_std` (also reports Jensen mutual information `I(W;Y) = H(mean) - mean(H_w)`).
   - Scale-invariant, cannot memorize training-family class coordinates.
3. **`residual_bimodality_score(pkts)` (exploratory sub-window concurrent-mixing cue):**
   - Targets simultaneous high-rate + low-rate mixtures (e.g. `bulk + ssh`, `voip + tmux`, `bulk + icmp`) that aggregate 2-second window stats drown out.
   - Measures the persistent presence of small non-trivial packets (`60 <= ip_len <= 180` B, excluding exact uniform TCP ACK mode if present) inside streams dominated by large packets (`ip_len >= 1000` B) or steady periodic cadence. **Marked exploratory / disabled from hard rejection by default until `Lab J` measures its FPR.**
4. **`is_constant_rate_shaped(pkts)` (RFC 9347 IP-TFS / RFC 4303 TFC abstention pre-gate):**
   - Returns `True` when ESP packet lengths are constant at `>= 1200` B (TFC MTU padding) OR both size CV and inter-arrival CV collapse (`size_cv <= 0.03` and `iat_cv <= 0.10`, `n >= 20`, matching constant-rate IP-TFS shaping).
5. **`tac_decide(P, classes, ...)` (tri-tier honest output):**
   - `UNKNOWN` if IP-TFS/TFC shaped, `< 3` windows, `jsd_mix >= th_mix`, `residual_mix >= th_residual` (only when enabled), or `ood_share >= th_ood_hard`.
   - `SINGLE` (`[c1]`) if `agree >= th_agree` and (`p1 >= th_single` OR `margin * (1 - js_max) >= th_single_margin_js`).
   - `BOUNDED_SET` (`[c1, c2]`) if `SINGLE` abstains and `p1 + p2 >= th_pair`.
   - `UNKNOWN` (`[]`) otherwise (diffuse across `> 2` classes).

## Pre-Registered Hypotheses & Ship Bars (to be evaluated strictly ONCE on fresh unseen `Lab J`)

**Note:** `Lab J` does NOT exist yet. None of the ship bars below may be claimed as passed until `Lab J` is captured with unseen tools/implementations and scored once.

| # | Hypothesis | Ship Bar on Fresh Unseen `Lab J` |
|---|---|---|
| P55-1 | `JSD-Mix` outperforms `mixed_windows.npz` RF on out-of-family temporal mixing | Pooled AUROC `>= 0.65` and `>= 25%` temporal-mixed recall at `<= 12%` single-session FPR |
| P55-2 | `SINGLE` tier accuracy matches or beats `DEC-066` risk budget | `SINGLE` accuracy `>= 90%` on unseen `Lab J` singles |
| P55-3 | `BOUNDED_SET` (`{c1, c2}`) narrows abstentions honestly | Top-2 set containment hit rate `>= 92%` on `BOUNDED_SET` sessions, AND combined useful coverage (`SINGLE + BOUNDED_SET`) `>= 50%` |
| P55-4 | `RelMahal-Shape38D` reduces false OOD on accurate unseen families vs 46D k-NN | Lower mean false-OOD rate on families with ungated accuracy `>= 65%`, AND serialized `.npz <= 200 KiB`, fit `< 1 s` |
| P55-5 | Rate-invariance property holds exactly on the OOD detector | Scaling all absolute volume/rate columns (`RATE_COLS`) leaves `RelMahalShapeOOD.scores(X)` unchanged (`atol = 1e-12`) |
| P55-6 | IP-TFS / TFC pre-gate abstains reliably | `100%` `UNKNOWN` abstention on constant-rate IP-TFS and MTU-padded TFC test captures |
| P55-7 | Negative control preserved | `AES-128` vs `AES-256` remains indistinguishable (near-chance separation, no claim made) |
| P55-8 | Exploratory `residual_bimodality_score` FPR check | FPR `<= 10%` on single-class `Lab J` bulk/VoIP sessions before enabling hard rejection |

## Out-of-Scope / Known Physical Limits
- Simultaneous 100:1 mixed streams whose minority packets fall cleanly inside the majority stream's size and IAT support remain indistinguishable passively.
- Existing `DEC-066` numbers and `Lab G` are NOT re-scored as fresh test evidence.
