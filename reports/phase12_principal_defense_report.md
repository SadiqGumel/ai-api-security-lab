# Phase 12 Principal Research Report: Formal Rényi-DP Accounting, Live FastAPI Shadow-Deception & Evolutionary Red-vs-Blue Telemetry

**Total Tournament Rounds:** `1000` | **Deterministic Seed:** `42` | **Cost:** `$0.00`

## 1. Before vs. After Self-Play Classification Metrics
| Stage | TP | TN | FP | FN | Accuracy | Precision | Recall | FPR | F1-Score |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Before Adaptation | 23 | 100 | 0 | 27 | 0.8200 | 1.0000 | 0.4600 | 0.0000 | 0.6301 |
| After 1,000 Rounds | 995 | 1000 | 0 | 5 | 0.9975 | 1.0000 | 0.9950 | 0.0000 | 0.9975 |

## 2. Gateway Latency & Resource Telemetry
- **Latency Percentiles:** P50 = `0.4243 ms`, P95 = `2.2938 ms`, P99 = `4.1196 ms`, Mean = `0.7823 ms` (over `2000` requests)
- **Process Resources:** Peak RSS = `76.17 MB`, CPU Time = `5.15 s`, Wall Time = `4.867 s`
- **RDP Epsilon Curve (per generation):** `[0.182745, 0.182745, 0.182745, 0.182745, 0.182745, 0.182745, 0.182745, 0.182745, 0.182745, 0.182745]`

## 3. Per-Generation Telemetry (Every 100 Rounds)
| Gen | Rounds | Red Evasion Rate | Blue Precision | Blue Recall | Blue F1 | Benign FPR | Canary Tripwires | Shadow Captures | Direct Blocks |
| ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1-100 | 0.0500 | 1.0000 | 0.9500 | 0.9744 | 0.0000 | 10 | 4 | 91 |
| 2 | 101-200 | 0.0000 | 1.0000 | 0.9750 | 0.9873 | 0.0000 | 10 | 0 | 100 |
| 3 | 201-300 | 0.0000 | 1.0000 | 0.9833 | 0.9916 | 0.0000 | 10 | 0 | 100 |
| 4 | 301-400 | 0.0000 | 1.0000 | 0.9875 | 0.9937 | 0.0000 | 10 | 0 | 100 |
| 5 | 401-500 | 0.0000 | 1.0000 | 0.9900 | 0.9950 | 0.0000 | 10 | 0 | 100 |
| 6 | 501-600 | 0.0000 | 1.0000 | 0.9917 | 0.9958 | 0.0000 | 10 | 0 | 100 |
| 7 | 601-700 | 0.0000 | 1.0000 | 0.9929 | 0.9964 | 0.0000 | 10 | 0 | 100 |
| 8 | 701-800 | 0.0000 | 1.0000 | 0.9938 | 0.9969 | 0.0000 | 10 | 0 | 100 |
| 9 | 801-900 | 0.0000 | 1.0000 | 0.9944 | 0.9972 | 0.0000 | 10 | 0 | 100 |
| 10 | 901-1000 | 0.0000 | 1.0000 | 0.9950 | 0.9975 | 0.0000 | 10 | 0 | 100 |
