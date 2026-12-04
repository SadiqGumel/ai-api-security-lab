import asyncio
import numpy as np
from fastapi.testclient import TestClient

from api_gateway.live_gateway import LiveSecurityGateway, create_app
from api_gateway.ml.privacyAccountant import PrivacyBudgetExhaustedError, RenyiPrivacyAccountant
from arena.evolutionaryRedTeam import EvolutionaryRedBlueArena, format_report_markdown


def test_1_l2_clipping_invariance_and_rdp_budget_exhaustion():
    acct = RenyiPrivacyAccountant(
        epsilon_max=2.0,
        delta=1e-5,
        l2_norm_cap=0.25,
        default_sigma=2.5,
        seed=42,
    )

    # L2-clipping invariance across scaled vectors above the L2 norm cap
    v1 = np.array([3.0, -4.0, 0.0, 0.0], dtype=np.float64)  # norm = 5.0
    v2 = v1 * 10.0  # norm = 50.0, same direction
    c1, n1 = acct.clip_l2_norm(v1, max_norm=0.25)
    c2, n2 = acct.clip_l2_norm(v2, max_norm=0.25)
    assert np.isclose(n1, 0.25, atol=1e-9)
    assert np.isclose(n2, 0.25, atol=1e-9)
    assert np.allclose(c1, c2, atol=1e-9)

    # Genuine monotonic RDP composition until epsilon_max = 2.0 freeze
    eps_steps = []
    exhausted_raised = False
    for step in range(80):
        try:
            _, rec = acct.spend_and_perturb(v2, label=f"step_{step}", fail_closed=True)
            eps_steps.append(rec.cumulative_epsilon)
        except PrivacyBudgetExhaustedError:
            exhausted_raised = True
            break

    assert len(eps_steps) >= 5, f"Expected gradual accumulation across multiple steps, got {len(eps_steps)}"
    assert all(eps_steps[i] <= eps_steps[i + 1] for i in range(len(eps_steps) - 1))
    assert eps_steps[-1] <= 2.0 + 1e-6
    assert exhausted_raised is True
    assert acct.exhausted is True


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
        for i in range(4):
            res = await gw.process_request(
                method="POST",
                path="/api/v1/auth/login",
                headers={"x-forwarded-for": f"198.51.100.{10 + i}", "user-agent": f"ExploitClient/{i}"},
                body={"user": "admin' OR 1=1 -- UNION SELECT", "role": "admin"},
                client_ip="198.51.100.10",
                client_port=40001 + i,
                override_metrics=(15.0, 0.2, 10, 1460, 0),
            )
        canary = res[1]["_canary_issued"]
        assert canary.startswith("sk_live_canary_")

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
    assert any(g.red_evasion_rate > 0.0 for g in report.generations)
    assert any(g.shadow_captures > 0 for g in report.generations)
    assert report.after_metrics["recall"] >= 0.85
    assert report.after_metrics["f1"] >= 0.85
    assert report.latency_ms["p99"] >= report.latency_ms["p50"]
    assert report.resources["rss_mb"] > 0.0

    md = format_report_markdown(report)
    assert "Before Adaptation" in md
    assert "After 1,000 Rounds" in md
    assert "Canary Tripwires" in md


def test_6_gateway_retrain_accumulates_and_freezes_at_epsilon_max():
    gw = LiveSecurityGateway(
        shadow_threshold=0.75,
        epsilon_max=2.0,
        delta=1e-5,
        l2_norm_cap=0.25,
        default_sigma=2.5,
    )
    statuses = []
    eps_values = []
    for i in range(60):
        out = gw.retrain_weights_dp(np.array([0.8, -0.6, 0.4, -0.3]), label=f"step_{i}")
        statuses.append(out["status"])
        eps_values.append(out["cumulative_epsilon"])

    assert "UPDATED" in statuses
    assert "PRIVACY_BUDGET_EXHAUSTED" in statuses
    assert gw.accountant.exhausted is True
    assert max(eps_values) <= 2.0 + 1e-6
