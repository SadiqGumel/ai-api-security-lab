# Phase 12 Principal Research Report: Formal Rényi-DP Accounting, Live FastAPI Shadow-Deception & Evolutionary Red-vs-Blue Telemetry

**Total Tournament Rounds:** `1000` | **Deterministic Seed:** `42` | **Cost:** `$0.00`

## 1. Before vs. After Self-Play Classification Metrics
| Stage | TP | TN | FP | FN | Accuracy | Precision | Recall | FPR | F1-Score |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Before Adaptation | 46 | 100 | 0 | 4 | 0.9733 | 1.0000 | 0.9200 | 0.0000 | 0.9583 |
| After 1,000 Rounds | 1000 | 1000 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 |

## 2. Gateway Latency & Resource Telemetry
- **Latency Percentiles:** P50 = `0.4695 ms`, P95 = `2.1317 ms`, P99 = `3.4551 ms`, Mean = `0.8708 ms` (over `2000` requests)
- **Process Resources:** Peak RSS = `75.37 MB`, CPU Time = `5.61 s`, Wall Time = `7.0 s`
- **RDP Epsilon Curve (per generation):** `[0.182745, 0.182745, 0.182745, 0.182745, 0.182745, 0.182745, 0.182745, 0.182745, 0.182745, 0.182745]`

## 3. Per-Generation Telemetry (Every 100 Rounds)
| Gen | Rounds | Red Evasion Rate | Blue Precision | Blue Recall | Blue F1 | Benign FPR | Canary Tripwires | Shadow Captures | Direct Blocks |
| ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1-100 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 10 | 9 | 91 |
| 2 | 101-200 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 10 | 0 | 100 |
| 3 | 201-300 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 10 | 0 | 100 |
| 4 | 301-400 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 10 | 0 | 100 |
| 5 | 401-500 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 10 | 0 | 100 |
| 6 | 501-600 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 10 | 0 | 100 |
| 7 | 601-700 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 10 | 0 | 100 |
| 8 | 701-800 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 10 | 0 | 100 |
| 9 | 801-900 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 10 | 0 | 100 |
| 10 | 901-1000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 10 | 0 | 100 |

## 4. Pytest Verification Transcript
```text
============================= test session starts ==============================
platform linux -- Python 3.14.8, pytest-9.1.1, pluggy-1.6.0 -- /usr/bin/python3
cachedir: .pytest_cache
rootdir: /home/abubakar/ai-api-security-lab
plugins: anyio-4.12.1
collecting ... collected 6 items

tests/test_phase12_principal_defense.py::test_1_l2_clipping_and_rdp_budget_exhaustion PASSED [ 16%]
tests/test_phase12_principal_defense.py::test_2_fastapi_benign_vs_shadow_honeypot_routing PASSED [ 33%]
tests/test_phase12_principal_defense.py::test_3_active_canary_tripwire_and_auto_quarantine PASSED [ 50%]
tests/test_phase12_principal_defense.py::test_4_determinism_seed_42 PASSED [ 66%]
tests/test_phase12_principal_defense.py::test_5_1000_round_tournament_and_metrics PASSED [ 83%]
tests/test_phase12_principal_defense.py::test_6_gateway_retrain_freezes_on_budget_exhaustion PASSED [100%]

=============================== warnings summary ===============================
../.local/lib/python3.14/site-packages/fastapi/testclient.py:1
  /home/abubakar/.local/lib/python3.14/site-packages/fastapi/testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
    from starlette.testclient import TestClient as TestClient  # noqa

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
======================== 6 passed, 1 warning in 12.54s =========================
```
