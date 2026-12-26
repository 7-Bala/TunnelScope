# EXP-56 — TAC-Gate v2: TFC Floor Guard, Jitter-Tolerant IP-TFS, and Calibrated JSD-Mix (PREREG)

**Status:** Pre-registered before updating `tunnelscope/leakage/tac_gate.py` or capturing fresh unseen `Lab K`.  
**Branch:** `task/exp56-tac-gate-v2` (branched from `task/tac-gate-exp55` at `5ca8bf5`).  
**Does not alter shipped defaults yet:** `DEC-066` remains default until fresh unseen `Lab K` clears every ship bar below and a new decision record is approved.

## Development Basis (spent data only — NOT `EXP-56` test evidence)

`EXP-55` scored `Lab J` (`51` sessions, now **spent**; `experiments/exp55-tac-gate/RESULT.md`) and exposed three concrete real-wire defects:

1. **StrongSwan `tfc_padding = 1400 < MTU 1500`:** `exp55-J-tfc1400-j40-bulk.tarssh` contained `81,463 × 1500 B` + `100 × 1456 B` (`out`) and `41,167 × 1456 B` + `2 × 1500 B` (`in`), so `min(len) = 1456 B` and `size_cv = 0.0140`, yet single-mode share across both directions was only `66.4%`, bypassing the `>= 98%` mode check.
   - Development check of `min(len) >= 1200 and size_cv <= 0.03` across `753` prior captures: `exp05` `20/20` real TFC (`0` FP), `exp15/traffic` `32/32` real TFC (`0` FP), `exp16` `0/64` FP, `exp51` `0/218` FP, `exp55` `2/2` real TFC (`0` FP), `exp45` `1/184` (`icmp.pingrand-rep1`, single-size `1416 B` ping).
2. **Bridged constant-rate IP-TFS jitter:** `exp55-J-aes256gcm-j40-iptfs.sim` had `size_cv = 0.0000` and `iat_cv = 0.1968` (`> 0.10`).
   - Development check of `size_cv <= 0.03 and iat_cv <= 0.25` (`n >= 20`) across `702` non-shaped captures in `exp05`/`exp15`/`exp16`/`exp45`/`exp51`/`exp55`: **`0` false positives** (`1/1` hit on `iptfs.sim`).
3. **`JSD-Mix` threshold `th_mix = 0.35` over-fired on bursty single-class sessions:**
   - At `th_mix = 0.55`: `EXP-51` LOFO single FPR dropped `15.4% -> 5.8%` (mixed TPR `19.6%` vs shipped RF `0.0%`); spent `Lab J` single FPR dropped `31.2% -> 12.5%` while keeping `6/6` `mix_sw` recall (`100%`).
4. **Disabled components:** `residual_bimodality_score` (`37.5%` FPR on `Lab J` single `bulk`) remains disabled from hard rejection. `BOUNDED_SET` is reported separately at `p1 + p2 >= 0.80` (advisory, not a gating blocker for `SINGLE` + `JSD-Mix` + `RelMahal-Shape38D` + `IP-TFS/TFC`).

## Exact Changes Under Test (`tunnelscope/leakage/tac_gate.py`)
1. `is_constant_rate_shaped`:
   - Add TFC-floor rule: `len(ordered) >= 5` and `min(sizes) >= min_tfc_len` and `size_cv <= max_size_cv` (default `min_tfc_len = 1200`, `max_size_cv = 0.03`).
   - Raise default `max_iat_cv` from `0.10` to `0.25` (constant-rate IP-TFS check: `n >= 20`, `size_cv <= 0.03`, `iat_cv <= 0.25`).
2. `tac_decide`:
   - Raise default `th_mix` from `0.35` to `0.55`.
   - Raise default `th_pair` from `0.70` to `0.80` (reported separately as advisory narrowing).

## Fresh Unseen `Lab K` (to be captured AFTER committing this PREREG)
- `32` single sessions (`8` classes × `2` variants × `2` fresh link profiles: `k4` = `delay 20ms rate 4mbit limit 120` under `aes128gcm16`; `k30` = `delay 10ms rate 30mbit limit 120` under `aes256gcm16`). All variants distinct from `Lab J` and prior labs.
- `6` temporal-switching mixed (`mix_sw`) + `6` simultaneous mixed (`mix_sim`) sessions on `k30`.
- `4` shaped sessions: `tfc1400-bulk`, `tfc1400-interactive`, `tfc1500-web` (real strongSwan `tfc_padding`), and `iptfs.sim700` (`700 B @ 50 pps` constant-rate UDP).
- Total: `48` sessions.

## Pre-Registered Ship Bars (evaluated strictly ONCE on fresh unseen `Lab K`)

| # | Hypothesis | Ship Bar on Fresh Unseen `Lab K` |
|---|---|---|
| P56-1 | `JSD-Mix` (`th_mix=0.55`) beats shipped RF on temporal mixing | `mix_sw` AUROC `>= 0.85` AND `>= 75%` `mix_sw` blocked by `jsd_mix` AND total mixed leakage `<= DEC-066` |
| P56-2 | `SINGLE` accuracy matches `DEC-066` risk budget | `SINGLE` accuracy `>= 90%` on unseen `Lab K` singles |
| P56-3 | `SINGLE` coverage recovers with `th_mix=0.55` | `SINGLE` coverage `>= 50%` on unseen `Lab K` singles (and `>= DEC-066 - 5 pp`) |
| P56-4 | `IP-TFS / TFC` pre-gate catches all shaped captures with low FP | `4/4 = 100%` shaped captures return `UNKNOWN` via `gate_stage == "ip_tfs"`, AND `<= 1/32` (`<= 3.1%`) single-class false positive |
| P56-5 | `RelMahal-Shape38D` cuts false OOD vs 46D k-NN | Lower mean false OOD on `Lab K` singles than 46D k-NN, AND `max_abs_diff <= 1e-12` under `RATE_COLS` scaling |

Advisory metric (reported, does not gate promotion): `BOUNDED_SET` (`th_pair = 0.80`) hit rate and combined coverage.

**Implementation note (before capture):** `tac_gate.py` defaults (`th_mix=0.35`, `th_pair=0.70`, `max_iat_cv=0.10`) stay unchanged so `EXP-55`'s contract test (`tests/test_tac_gate.py`) stays untouched; `experiments/exp56-tac-gate-v2/analyze.py` passes `max_iat_cv=0.25, th_mix=0.55, th_pair=0.80` explicitly until `Lab K` passes.
