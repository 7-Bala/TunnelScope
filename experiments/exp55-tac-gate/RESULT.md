# EXP-55 — RESULT (2026-12-26)

**Verdict: `DEC-066` remains the shipped default.** `TAC-Gate` (`tunnelscope/leakage/tac_gate.py`) remains opt-in. `P55-2`, `P55-4`, `P55-5`, and `P55-7` passed cleanly on fresh unseen `Lab J`; `P55-1` beat the shipped RF markedly on temporal-switching mixing (`AUROC 0.9688` vs `0.8021`, `6/6` recall) at a discrete single FPR of `4/32 = 12.5%` (slightly over the `12.0%` bar); `P55-3`, `P55-6`, and `P55-8` failed their pre-registered ship bars and surfaced concrete real-wire issues for a future `EXP-56`.

No threshold, feature, or gate rule was modified after scoring `Lab J`.

## Setup
- Branch: `task/tac-gate-exp55` (PREREG `11fa395`, initial module `1d956a7`, fail-closed hardening + Lab J harness in subsequent commits on this branch).
- **Fresh unseen `Lab J` (`51` sessions, all `attempts=1`, `0` retries):** `testbed/images/labj/` (`debian:bookworm-slim`, zero overlap with Labs A–H tools):
  - `bulk`: `nuttcp`, `tar | ssh`
  - `web`: `elinks` (HTTPS/Apache2), `links` (HTTP/Apache2)
  - `interactive`: `sqlite3` over SSH, `lua5.4` over SSH
  - `video`: `libvpx-vp9` over RTP/UDP, `libx265` over MPEG-TS/UDP
  - `voip`: `opus` with DTX, `PCMU` 40 ms talk-spurts
  - `messaging`: STOMP 1.2 chat, length-prefixed TLS JSON chat
  - `email`: `fetchmail` (IMAPS), `mbsync` (`isync`, IMAPS)
  - `icmp`: PMTU-style varying-size ICMP, intermittent probe bursts
- Link profiles & suites: `j3` (`delay 30ms rate 3mbit limit 120`, `aes128gcm16`), `j40` (`rate 40mbit limit 120`, `aes256gcm16`).
- Additional sets: `6` simultaneous mixed (`mix_sim`), `6` temporal-switching mixed (`mix_sw`), `4` matched `aes128gcm16` vs `aes256gcm16` negative-control pairs on `j40`, `2` real strongSwan `tfc_padding = 1400` sessions, `1` constant-rate IP-TFS UDP simulator (`iptfs.sim`).
- Capture tables: `testbed/captures/exp55/*.pkts.csv.gz` (largest `446 KiB`), hashed in `testbed/captures/exp55/manifest.csv`.
- Scorer (strictly one-shot): `.venv/bin/python experiments/exp55-tac-gate/analyze.py` → `experiments/exp55-tac-gate/results/summary.json`, `lab_j_sessions.csv`.

## Pre-Registered Hypothesis Scorecard

| # | Hypothesis | Ship Bar | Fresh Unseen `Lab J` Result | Verdict |
|---|---|---|---|---|
| P55-1 | `JSD-Mix` outperforms `mixed_windows.npz` RF on out-of-family temporal mixing | Pooled AUROC `>= 0.65` AND `>= 25%` temporal-mixed recall at `<= 12%` single FPR | `mix_sw` AUROC **`0.9688`** (RF `0.8021`), all-mixed AUROC **`0.7813`** (RF `0.7578`), `mix_sw` recall **`1.0000` (`6/6`)** at cut `0.5468` where single FPR = **`0.1250` (`4/32`)** (discrete step vs `12.0%` bar) | **PARTIAL / BORDERLINE FPR (`4/32 = 12.5%`)** |
| P55-2 | `SINGLE` tier accuracy | `>= 90%` | **`1.0000` (`13/13`)** (`40.6%` coverage; `DEC-066`: `17/17 = 100.0%`, `53.1%` coverage) | **PASS** |
| P55-3 | `BOUNDED_SET` narrowing | Top-2 hit `>= 92%` AND combined coverage `>= 50%` | Combined coverage **`0.5312` (`17/32`)**, `BOUNDED_SET` top-2 hit **`0.7500` (`3/4`)** (missed `web.links` → `{messaging, video}`) | **FAIL** |
| P55-4 | `RelMahal-Shape38D` vs 46D k-NN OOD | Lower false OOD on singles, `.npz <= 200 KiB`, fit `< 1 s` | Mean false OOD **`0.0139` vs `0.0920`** (**6.6× reduction**; `j40` `bulk` dropped `1.0 → 0.0`), `.npz` **`41,709 B`**, fit **`0.4359 s`**, load **`0.0009 s`** | **PASS** |
| P55-5 | Rate-invariance property | `atol = 1e-12` on `RATE_COLS` scaling | `max_abs_diff = 0.0` | **PASS** |
| P55-6 | IP-TFS / TFC pre-gate | `100%` `UNKNOWN` abstention on shaped captures | **`2/3` (`66.7%`) `UNKNOWN`** (`1` by `ip_tfs`, `1` by `ood_shape`, **`1` leaked `SINGLE: bulk`**) | **FAIL** |
| P55-7 | Negative control (`aes128gcm` vs `aes256gcm`) | No cipher-strength separation | `4/4` matched pairs predict identical class (`bulk`/`interactive`/`voip`/`web`), `|Δp1|` = `0.0025`, `0.0309`, `0.0960`, `0.0221` | **PASS** |
| P55-8 | Exploratory `residual_bimodality_score` FPR | FPR `<= 10%` on single `bulk`/`voip` | **`0.3750` (`3/8`) FPR** (`bulk.tarssh` `0.9–1.0`, `bulk.nuttcp` `0.9`), `0.5000` (`3/6`) TPR on `mix_sim` | **FAIL (remains disabled)** |

## Comparison Summary (`Lab J`)
- Ungated `Lab J` single accuracy: **`0.8125` (`26/32`)**.
- **`DEC-066` shipped baseline:** `17/32` (`53.1%`) answered, **`17/17` (`100.0%`)** right, **`4/12` mixed leaked** (`3/6` `mix_sim`: `bulk.tarssh+interactive.sshsqlite`, `voip.pcmu40+interactive.sshlua`, `bulk.nuttcp+icmp.burst`; `1/6` `mix_sw`: `bulk.nuttcp+icmp.burst`).
- **`TAC-Gate` (opt-in):** `13/32` (`40.6%`) `SINGLE` (`13/13 = 100.0%` right) + `4/32` `BOUNDED_SET` (`3/4 = 75.0%` hit) = `17/32` (`53.1%`) combined, **`2/12` mixed leaked** (`0/6` `mix_sw`, `2/6` 100:1 `mix_sim`: `bulk.tarssh+interactive.sshsqlite` and `bulk.nuttcp+icmp.burst`).

## Real-Wire Root Causes Discovered (inputs for a future `EXP-56`; NOT patched onto `Lab J`)
1. **`tfc_padding = 1400 < MTU 1500` (`exp55-J-tfc1400-j40-bulk.tarssh`, `shaped=False`, leaked `SINGLE: bulk`):**
   - `out`: `81,463 × 1500 B`, `100 × 1456 B`; `in`: `41,167 × 1456 B`, `2 × 1500 B`; `size_cv = 0.0140`, `iat_cv = 1.5247`.
   - Zero packets fell below `1456 B` in either direction! strongSwan pads packets smaller than `tfc_padding` up to `1456 B` while full-MTU packets stay `1500 B`, so the single-mode share across both directions was only `66.4%` (`< 98%`). Future `EXP-56` fix: test `min(len) >= min_tfc_len and size_cv <= 0.03`.
2. **Bridged constant-rate IP-TFS jitter (`exp55-J-aes256gcm-j40-iptfs.sim`, `shaped=False`, caught only by `ood_shape = 1.0`):**
   - `2,500 × 956 B` (`size_cv = 0.0000`), `iat_mean = 0.01000 s`, **`iat_cv = 0.1968`** (`> 0.10`). Real timer/bridge jitter pushes constant-rate pacing CV near `0.20` (still far below normal bursty TCP `> 1.0`).
3. **`th_mix = 0.35` over-fires on bursty single-class flows:**
   - Bursty singles (`interactive.sshsqlite` `0.53`, `interactive.sshlua` `0.501`, `messaging.stomp` `0.466`, `messaging.tlschat` `0.353`, `icmp.pmtu` `0.757`, `icmp.burst` `0.761`, `voip.opus_dtx` `0.607`) tripped `jsd_mix >= 0.35` even though they are single-class, lowering `SINGLE` coverage from `53.1%` to `40.6%`. A future `EXP-56` should evaluate a higher `th_mix` (around `0.55`–`0.65`) or require class-switching across windows rather than confidence oscillation alone.
4. **`residual_bimodality_score` `37.5%` FPR on single `bulk`:**
   - Encrypted TCP SACK/window-update/SSH keepalive packets vary slightly beyond `±4 B` from `modal_small`, tripping the non-modal small-packet detector on `bulk.tarssh` (`0.9–1.0`) and `bulk.nuttcp` (`0.9`). Must remain disabled from hard rejection until redesigned.
5. **Small `BOUNDED_SET` sample (`n=4`):**
   - `web.links` (`messaging|video`, `p1=0.4229`) pulled `BOUNDED_SET` hit rate to `3/4 = 75.0%`. Not enough evidence to ship `BOUNDED_SET` as reliable `>= 92%` narrowing.

## Files Written
- `experiments/exp55-tac-gate/results/summary.json`
- `experiments/exp55-tac-gate/results/lab_j_sessions.csv`
- `testbed/captures/exp55/manifest.csv` and `51` `*.pkts.csv.gz` tables (raw `*.pcap` ignored by `.gitignore`)
- `testbed/docker-compose.exp55.yml`, `testbed/images/labj/`, `testbed/configs/exp55/`, `testbed/scripts/labj_gen.sh`, `testbed/scripts/run_exp55.sh`
