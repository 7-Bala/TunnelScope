# EXP-56 — RESULT (2026-12-26)

**Verdict: `DEC-066` remains the shipped default.** `TAC-Gate` (`tunnelscope/leakage/tac_gate.py`) remains opt-in (keeping `EXP-55` defaults intact; `EXP-56` v2 parameters `max_iat_cv=0.25, th_mix=0.55, th_pair=0.80` were passed explicitly in `analyze.py`). On fresh unseen `Lab K` (`48` sessions, `29` scorable singles, all `attempts=1`), `TAC-Gate v2` beat `DEC-066` on `SINGLE` coverage (`10/29` vs `9/29`, both `100.0%` accurate), mixed leakage (`5/12` vs `6/12`), `mix_sw` AUROC (`0.9368` vs `0.8822`), and shaped abstention (`4/4` `UNKNOWN` vs `DEC-066` leaking `iptfs.sim700` as `SINGLE: voip`), with **`0/29`** single-class false alarms from `jsd_mix` or `ip_tfs` — but missed the absolute `P56-3` (`>= 50%` coverage), `P56-1` (`>= 75%` `mix_sw` blocked by `jsd_mix`), `P56-4` (`4/4` `ip_tfs` stage specifically; `3/4` `ip_tfs` + `1/4` `ood_shape`), and `P56-5` (`0.0383` vs `0.0306` 46D k-NN) pre-registered bars.

No threshold, feature, or gate rule was modified after scoring `Lab K`.

## Pre-Registered Hypothesis Scorecard (`Lab K`, scored strictly once)

| # | Hypothesis | Ship Bar | Fresh Unseen `Lab K` Result | Verdict |
|---|---|---|---|---|
| P56-1 | `JSD-Mix` (`th_mix=0.55`) | `mix_sw` AUROC `>= 0.85`, `>= 75%` `mix_sw` blocked by `jsd_mix`, mixed leakage `<= DEC-066` | `mix_sw` AUROC **`0.9368`** (RF `0.8822`), leakage **`5/12 <= 6/12`**, `0/29` singles blocked by `jsd_mix`, **BUT `3/6` (`50%`) `mix_sw` blocked by `jsd_mix`** (`< 75%`) | **FAIL (`3/6` `jsd_mix` count)** |
| P56-2 | `SINGLE` accuracy | `>= 90%` | **`10/10 = 100.0%`** (`DEC-066`: `9/9 = 100.0%`) | **PASS** |
| P56-3 | `SINGLE` coverage | `>= 50%` and `>= DEC-066 - 5 pp` | **`10/29 = 34.5%`** (beats `DEC-066` `9/29 = 31.0%`, below absolute `50%` bar) | **FAIL (`34.5% < 50%`)** |
| P56-4 | `IP-TFS / TFC` pre-gate | `4/4` `ip_tfs` stage AND `<= 1/32` single FP | **`4/4` `UNKNOWN`**, **`3/4` via `ip_tfs`** (`tfc1400-bulk`, `tfc1400-interactive`, `tfc1500-web`), **`1/4` via `ood_shape`** (`iptfs.sim700`), **`0/29` single FPs** | **FAIL (`3/4` `ip_tfs` stage)** |
| P56-5 | `RelMahal-Shape38D` OOD | Lower mean false OOD than 46D k-NN & `<= 1e-12` invariance | **`0.0383` vs `0.0306`** (46D k-NN; `max_abs_diff = 0.0`) | **FAIL (`+0.77 pp` vs 46D)** |

Advisory metric (`BOUNDED_SET`, `th_pair = 0.80`): **`2/2 = 100.0%` hit rate**, combined useful coverage **`12/29 = 41.4%`**.

## Key Diagnosis (read-only; no re-scoring)
- **`iptfs.sim700`:** `1,000 × 756 B` outbound packets + `14 × 136 B` ICMP port-unreachable replies pushed `size_cv` from `0.000` to `0.0907` (`> 0.03`), while `iat_cv = 0.1141` (`<= 0.25`). `TAC-Gate v2` still abstained (`UNKNOWN`, `ood_shape = 1.0`), whereas `DEC-066` answered **`SINGLE: voip` (`p1 = 0.7446`, `agree = 1.0`)**.
- **`mix_sw` pairs not reaching `jsd_mix >= 0.55`:** Two pairs paired a high-volume stream (`bulk.socat_tls` `55k` pkts, `video.mpeg1ts` `1,335` pkts) with a sparse `interactive.sshdc` (`~30` pkts) yielding only `8` complete windows dominated by the loud stream; `messaging.udp_ack+email.pyimap_idle` scored `0.391` and was safely held back as `UNKNOWN` (`diffuse`).
- **TFC floor guard proven cleanly:** All `3/3` real strongSwan TFC captures (`tfc_padding = 1400` and `1500`) were caught with `0/29` single-class false positives (`all packets >= 1456 B / 1500 B`).

## Combined Across Unseen `Lab J` + `Lab K` (`99` sessions, descriptive only)
- `SINGLE` accuracy: `TAC-Gate` **`23/23 (100.0%)`** vs `DEC-066` **`26/26 (100.0%)`**
- `mixed` leaked: `TAC-Gate` **`7/24`** vs `DEC-066` **`10/24`**
- `shaped` abstained `UNKNOWN`: `TAC-Gate` **`6/7`** vs `DEC-066` (did not gate `iptfs.sim700` or `tfc1400-bulk.tarssh`)

## Files Written
- `experiments/exp56-tac-gate-v2/results/summary.json`, `lab_k_sessions.csv`
- `testbed/captures/exp56/manifest.csv` and `48` `*.pkts.csv.gz` tables (largest `257 KiB`, raw `*.pcap` gitignored)
- `testbed/configs/exp56/`, `testbed/images/labk/labk_tool.py`, `testbed/scripts/labk_gen.sh`, `testbed/scripts/run_exp56.sh`
