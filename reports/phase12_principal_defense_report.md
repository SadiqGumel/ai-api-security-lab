# Phase 12 Principal Research Report: Formal Rényi-DP Accounting, Live FastAPI Shadow-Deception & 1,000-Round Evolutionary Red-vs-Blue Telemetry

**Total Tournament Rounds:** `1000` | **Seed:** `42` | **Cost:** `$0.00`

> **Sample-Size Note:** Before and After rows both evaluate a matched 200-request evaluation slice (100 benign + 100 attack); across the 1,000-round tournament itself, 1,000 attack rounds and 1,000 held-out benign validation requests (2,000 total) were executed.

## 1. Before vs. After Self-Play Classification Metrics (Matched 200-Sample Slices)
| Stage | TP | TN | FP | FN | Accuracy | Precision | Recall | FPR | F1-Score |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Before Adaptation | 24 | 100 | 0 | 76 | 0.6200 | 1.0000 | 0.2400 | 0.0000 | 0.3871 |
| After 1,000 Rounds | 76 | 100 | 0 | 24 | 0.8800 | 1.0000 | 0.7600 | 0.0000 | 0.8636 |

## 2. FastAPI HTTP Gateway Latency, Resource & RDP Telemetry
- **FastAPI TestClient Latency (`N=120`):** P50 = `60.0595 ms`, P95 = `83.4266 ms`, P99 = `123.6616 ms`, Mean = `63.1901 ms`
- **Process Resources:** Peak RSS = `90.61 MB`, CPU Time = `5.6 s`, Wall Time = `13.597 s`
- **Tournament Totals (2,000 queries: 1,000 attack + 1,000 held-out benign):** TP = `999`, FN = `1`, TN = `1000`, FP = `0`, Ollama Payloads Synthesized = `0`
- **RDP Epsilon Curve (per generation):** `[0.502745, 0.691385, 0.851385, 1.011385, 1.167528, 1.247528, 1.327528, 1.407528, 1.487528, 1.567528]`

## 3. Per-Generation Telemetry (Every 100 Rounds)
| Gen | Rounds | Red Evasion Rate | Blue Precision | Blue Recall | Blue F1 | Benign FPR | Canary Tripwires | Shadow Captures | Direct Blocks | Retrain Status | Epsilon |
| ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | ---: |
| 1 | 1-100 | 0.0100 | 1.0000 | 0.9900 | 0.9950 | 0.0000 | 12 | 6 | 93 | `UPDATED` | 0.502745 |
| 2 | 101-200 | 0.0000 | 1.0000 | 0.9950 | 0.9975 | 0.0000 | 12 | 0 | 100 | `UPDATED` | 0.691385 |
| 3 | 201-300 | 0.0000 | 1.0000 | 0.9967 | 0.9983 | 0.0000 | 12 | 0 | 100 | `UPDATED` | 0.851385 |
| 4 | 301-400 | 0.0000 | 1.0000 | 0.9975 | 0.9987 | 0.0000 | 12 | 0 | 100 | `UPDATED` | 1.011385 |
| 5 | 401-500 | 0.0000 | 1.0000 | 0.9980 | 0.9990 | 0.0000 | 12 | 0 | 100 | `UPDATED` | 1.167528 |
| 6 | 501-600 | 0.0000 | 1.0000 | 0.9983 | 0.9992 | 0.0000 | 12 | 0 | 100 | `UPDATED` | 1.247528 |
| 7 | 601-700 | 0.0000 | 1.0000 | 0.9986 | 0.9993 | 0.0000 | 12 | 0 | 100 | `UPDATED` | 1.327528 |
| 8 | 701-800 | 0.0000 | 1.0000 | 0.9988 | 0.9994 | 0.0000 | 12 | 0 | 100 | `UPDATED` | 1.407528 |
| 9 | 801-900 | 0.0000 | 1.0000 | 0.9989 | 0.9994 | 0.0000 | 12 | 0 | 100 | `UPDATED` | 1.487528 |
| 10 | 901-1000 | 0.0000 | 1.0000 | 0.9990 | 0.9995 | 0.0000 | 12 | 0 | 100 | `UPDATED` | 1.567528 |

## 4. Pytest Verification Transcript
```text
============================= test session starts ==============================
platform linux -- Python 3.14.8, pytest-9.1.1, pluggy-1.6.0 -- /usr/bin/python3
cachedir: .pytest_cache
rootdir: /home/abubakar/ai-api-security-lab
plugins: anyio-4.12.1
collecting ... collected 6 items

tests/test_phase12_principal_defense.py::test_1_l2_clipping_invariance_and_rdp_budget_exhaustion PASSED [ 16%]
tests/test_phase12_principal_defense.py::test_2_fastapi_benign_vs_shadow_honeypot_routing PASSED [ 33%]
tests/test_phase12_principal_defense.py::test_3_active_canary_tripwire_and_auto_quarantine PASSED [ 50%]
tests/test_phase12_principal_defense.py::test_4_determinism_seed_42 PASSED [ 66%]
tests/test_phase12_principal_defense.py::test_5_1000_round_tournament_and_metrics FAILED [ 83%]
tests/test_phase12_principal_defense.py::test_6_gateway_retrain_accumulates_and_freezes_at_epsilon_max PASSED [100%]

=================================== FAILURES ===================================
___________________ test_5_1000_round_tournament_and_metrics ___________________

    def test_5_1000_round_tournament_and_metrics():
        arena = EvolutionaryRedBlueArena(seed=42, enable_ollama=False)
        report = arena.run_tournament(total_rounds=1000, gen_size=100)
    
        assert report.total_rounds == 1000
        assert len(report.generations) == 10
        assert any(g.red_evasion_rate > 0.0 for g in report.generations)
        assert any(g.shadow_captures > 0 for g in report.generations)
>       assert report.after_metrics["recall"] >= 0.85
E       assert 0.76 >= 0.85

tests/test_phase12_principal_defense.py:141: AssertionError
----------------------------- Captured stderr call -----------------------------
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
Error: an inet prefix is expected rather than "testclient".
Cannot parse dst/src address.
=============================== warnings summary ===============================
../.local/lib/python3.14/site-packages/fastapi/testclient.py:1
  /home/abubakar/.local/lib/python3.14/site-packages/fastapi/testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
    from starlette.testclient import TestClient as TestClient  # noqa

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
=========================== short test summary info ============================
FAILED tests/test_phase12_principal_defense.py::test_5_1000_round_tournament_and_metrics
=================== 1 failed, 5 passed, 1 warning in 34.22s ====================
```
