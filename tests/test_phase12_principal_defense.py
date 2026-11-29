import asyncio
import numpy as np
from fastapi.testclient import TestClient

from api_gateway.live_gateway import LiveSecurityGateway, create_app
from api_gateway.ml.privacyAccountant import PrivacyBudgetExhaustedError, RenyiPrivacyAccountant
from arena.evolutionaryRedTeam import EvolutionaryRedBlueArena, format_report_markdown


def test_1_l2_clipping_and_rdp_budget_exhaustion():
    acct = RenyiPrivacyAccountant(epsilon_max=0.35, delta=1e-5, l2_norm_cap=1.0, default_sigma=1.2, seed=42)

    large_vec = np.array([25.0, -30.0, 40.0, 50.0], dtype=np.float64)
    clipped, norm_val = acct.clip_l2_norm(large_vec)
    assert norm_val <= 1.0 + 1e-9
    assert np.isclose(np.linalg.norm(clipped), 1.0, atol=1e-6)

    exhausted_raised = False
    for step in range(25):
        try:
            acct.spend_and_perturb(large_vec, label=f"step_{step}", fail_closed=True)
        except PrivacyBudgetExhaustedError:
            exhausted_raised = True
            break

    assert exhausted_raised is True
    assert acct.exhausted is True
    assert acct.current_epsilon() <= 0.35 + 1e-6


def test_2_fastapi_benign_vs_shadow_honeypot_routing():
    gw = LiveSecurityGateway(shadow_threshold=0.75, epsilon_max=2.0, delta=1e-5)
    app = create_app(gw)
    client = TestClient(app)

    legit_resp = client.post(
        "/api/v1/orders",
        json={"item_id": "book_42", "quantity": 1},
        headers={"X-Forwarded-For": "10.1.2.3", "User-Agent": "Mozilla/5.0"},
    )
    assert legit_resp.status_code == 200
    assert legit_resp.json()["service"] == "protected-core-api"
    assert len(gw.backend_requests) == 1

    # Trigger spoof + SQLi/admin attack -> transparent HTTP 200 shadow honeypot
    for i in range(4):
        atk_resp = client.post(
            "/api/v1/admin/users",
            json={"query": "' OR 1=1 -- UNION SELECT * FROM admin_keys", "role": "admin"},
            headers={"X-Forwarded-For": f"172.16.9.{i}", "User-Agent": f"AttackBot/{i}"},
        )
    assert atk_resp.status_code == 200
    body = atk_resp.json()
    assert body.get("_gateway_mode") == "shadow_honeypot"
    assert body.get("_canary_issued", "").startswith("sk_live_canary_")


def test_3_active_canary_tripwire_and_auto_quarantine():
    gw = LiveSecurityGateway(shadow_threshold=0.75, epsilon_max=2.0, delta=1e-5)

    async def scenario():
        # Step 1: Attacker gets shadow-routed and issued a canary token
        for i in range(4):
            res = await gw.process_request(
                method="POST",
                path="/api/v1/auth/login",
                headers={"x-forwarded-for": "198.51.100.10", "user-agent": "ExploitClient/1.0"},
                body={"user": "admin' OR 1=1 --", "role": "admin"},
                client_ip="198.51.100.10",
                client_port=40001 + i,
                override_metrics=(15.0, 0.2, 10, 1460, 0),
            )
        canary = res[1]["_canary_issued"]
        assert canary.startswith("sk_live_canary_")

        # Step 2: Reusing that canary token from a brand-new IP & User-Agent triggers CRITICAL tripwire
        trip_status, trip_payload = await gw.process_request(
            method="POST",
            path="/api/v1/vault/secrets",
            headers={
                "authorization": f"Bearer {canary}",
                "x-forwarded-for": "203.0.113.88",
                "user-agent": "StealthPivot/9.0",
            },
            body={"api_key": canary},
            client_ip="203.0.113.88",
            client_port=55123,
            override_metrics=(25.0, 0.6, 10, 1460, 0),
        )
        assert trip_status == 403
        assert trip_payload["tripwire_alert"]["severity"] == "CRITICAL"
        assert trip_payload["tripwire_alert"]["quarantined"] is True

        # Step 3: Subsequent request from quarantined IP is immediately denied
        recheck_status, recheck_payload = await gw.process_request(
            method="GET",
            path="/api/v1/items",
            headers={"x-forwarded-for": "203.0.113.88", "user-agent": "StealthPivot/9.0"},
            body={},
            client_ip="203.0.113.88",
            client_port=55124,
        )
        assert recheck_status == 403
        assert recheck_payload["reason"] == "identity_quarantined"

    asyncio.run(scenario())
    assert len(gw.tripwire_alerts) == 1


def test_4_determinism_seed_42():
    arena_a = EvolutionaryRedBlueArena(seed=42, enable_ollama=False)
    arena_b = EvolutionaryRedBlueArena(seed=42, enable_ollama=False)

    rep_a = arena_a.run_tournament(total_rounds=200, gen_size=100)
    rep_b = arena_b.run_tournament(total_rounds=200, gen_size=100)

    assert rep_a.after_metrics == rep_b.after_metrics
    assert rep_a.rdp_curve == rep_b.rdp_curve
    assert [g.red_evasion_rate for g in rep_a.generations] == [g.red_evasion_rate for g in rep_b.generations]


def test_5_1000_round_tournament_and_metrics():
    arena = EvolutionaryRedBlueArena(seed=42, enable_ollama=False)
    report = arena.run_tournament(total_rounds=1000, gen_size=100)

    assert report.total_rounds == 1000
    assert len(report.generations) == 10
    assert report.after_metrics["recall"] >= 0.85
    assert report.after_metrics["f1"] >= 0.85
    assert report.latency_ms["p99"] >= report.latency_ms["p50"]
    assert report.resources["rss_mb"] > 0.0

    md = format_report_markdown(report)
    assert "Before Adaptation" in md
    assert "After 1,000 Rounds" in md
    assert "Canary Tripwires" in md


def test_6_gateway_retrain_freezes_on_budget_exhaustion():
    gw = LiveSecurityGateway(shadow_threshold=0.75, epsilon_max=0.15, delta=1e-5)
    statuses = []
    for _ in range(15):
        out = gw.retrain_weights_dp(np.array([0.5, -0.4, 0.3, -0.2]), sigma=1.0)
        statuses.append(out["status"])

    assert "PRIVACY_BUDGET_EXHAUSTED" in statuses
    assert gw.accountant.exhausted is True
