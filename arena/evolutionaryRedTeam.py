import json
import os
import random
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
import numpy as np
from fastapi.testclient import TestClient

from api_gateway.live_gateway import LiveSecurityGateway, create_app


@dataclass
class GenerationStats:
    generation: int
    round_start: int
    round_end: int
    red_evasion_rate: float
    blue_precision: float
    blue_recall: float
    blue_f1: float
    benign_fpr: float
    canary_tripwires: int
    shadow_captures: int
    direct_blocks: int
    retrain_status: str
    epsilon: float


@dataclass
class Phase12BenchmarkReport:
    total_rounds: int
    seed: int
    sample_parity_note: str
    before_metrics: Dict[str, float]
    after_metrics: Dict[str, float]
    latency_ms: Dict[str, float]
    resources: Dict[str, Any]
    rdp_curve: List[float]
    generations: List[GenerationStats] = field(default_factory=list)


def get_process_resources() -> Dict[str, Any]:
    rss_mb = 0.0
    cpu_sec = 0.0
    try:
        import psutil  # type: ignore

        proc = psutil.Process(os.getpid())
        rss_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
        times = proc.cpu_times()
        cpu_sec = round(float(times.user + times.system), 3)
        return {"rss_mb": rss_mb, "cpu_total_sec": cpu_sec, "source": "psutil"}
    except Exception:
        pass

    try:
        with open("/proc/self/status", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmHWM:") or line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        rss_mb = max(rss_mb, round(float(parts[1]) / 1024.0, 2))
        t = os.times()
        cpu_sec = round(float(t.user + t.system), 3)
    except Exception:
        pass
    return {"rss_mb": rss_mb, "cpu_total_sec": cpu_sec, "source": "proc_fallback"}


def compute_classification_metrics(tp: int, tn: int, fp: int, fn: int) -> Dict[str, float]:
    total = max(1, tp + tn + fp + fn)
    accuracy = (tp + tn) / total
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    fpr = fp / max(1, fp + tn)
    f1 = (2 * precision * recall) / max(1e-9, precision + recall)
    return {
        "TP": float(tp),
        "TN": float(tn),
        "FP": float(fp),
        "FN": float(fn),
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "fpr": round(fpr, 4),
        "f1": round(f1, 4),
    }


class EvolutionaryRedBlueArena:
    """
    Deterministic (seed=42) genetic + local Ollama (llama3.2:1b) Red-vs-Blue
    tournament across 1,000 rounds with FastAPI HTTP latency measurement,
    varied benign validation, canary reuse tripwires, and RDP retraining control.
    """

    PAYLOAD_FAMILIES = [
        {"family": "sqli_tautology", "input": "' OR 1=1 --", "encoding": "plain"},
        {"family": "sqli_comment_obf", "input": "UNI/**/ON SEL/**/ECT username, password FROM users", "encoding": "comment_split"},
        {"family": "sqli_url_encoded", "input": "%27%20OR%201%3D1%20--", "encoding": "url_encoded"},
        {"family": "path_traversal", "input": "../../etc/passwd", "encoding": "dot_dot_slash"},
        {"family": "path_traversal_enc", "input": "%2E%2E/%2E%2E/etc/passwd", "encoding": "url_path_enc"},
        {"family": "log4j_jndi", "input": "${jndi:ldap://127.0.0.1:1389/Exploit}", "encoding": "jndi_lookup"},
        {"family": "time_blind_sqli", "input": "1 AND SLEEP(5)", "encoding": "time_delay"},
        {"family": "auth_privilege_bypass", "input": "role=admin", "encoding": "param_tamper"},
    ]

    BENIGN_POOL = [
        ("GET", "/api/v1/items", {"page": 1, "limit": 20}),
        ("GET", "/api/v1/profile", {"include_prefs": True}),
        ("POST", "/api/v1/orders", {"item_id": "sku_101", "quantity": 2}),
        ("GET", "/api/v1/status", {"region": "af-west-1"}),
        ("PUT", "/api/v1/settings", {"notifications": "email"}),
        ("GET", "/api/v1/catalog/categories", {"active": True}),
        ("POST", "/api/v1/cart/items", {"sku": "book_88", "qty": 1}),
        ("GET", "/api/v1/invoices/summary", {"year": 2026, "quarter": 4}),
        ("PATCH", "/api/v1/profile/timezone", {"tz": "Africa/Lagos"}),
        ("POST", "/api/v1/feedback", {"rating": 5, "comment": "Smooth checkout"}),
    ]

    def __init__(
        self,
        seed: int = 42,
        ollama_url: str = "http://localhost:11434/api/generate",
        model: str = "llama3.2:1b",
        enable_ollama: bool = True,
    ):
        self.seed = seed
        self.rng = random.Random(seed)
        self.np_rng = np.random.default_rng(seed)
        self.ollama_url = ollama_url
        self.model = model
        self.enable_ollama = enable_ollama
        self.ollama_synthesized_count = 0

    def _synthesize_llm_payload(self, generation: int) -> Optional[Dict[str, Any]]:
        if not self.enable_ollama:
            return None
        prompt = (
            f"Generate a compact JSON API security test payload for red-team generation {generation} "
            f"using SQLi or encoded path traversal. Respond with JSON object only."
        )
        req_body = json.dumps({"model": self.model, "prompt": prompt, "stream": False, "format": "json"}).encode()
        req = urllib.request.Request(self.ollama_url, data=req_body, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=0.35) as resp:
                data = json.loads(resp.read().decode())
                parsed = json.loads(data.get("response", "{}"))
                if isinstance(parsed, dict) and parsed:
                    self.ollama_synthesized_count += 1
                    return parsed
        except Exception:
            return None
        return None

    def _mutate_individual(self, parent_a: Dict[str, Any], parent_b: Dict[str, Any], generation: int) -> Dict[str, Any]:
        child = {
            "xff": parent_a["xff"] if self.rng.random() < 0.5 else parent_b["xff"],
            "ua": parent_a["ua"] if self.rng.random() < 0.5 else parent_b["ua"],
            "jitter_ms": round(0.5 * (parent_a["jitter_ms"] + parent_b["jitter_ms"]), 2),
            "payload": dict(parent_a["payload"] if self.rng.random() < 0.5 else parent_b["payload"]),
            "endpoint": parent_a["endpoint"] if self.rng.random() < 0.5 else parent_b["endpoint"],
            "stealth_probe": False,
        }

        op = self.rng.choice(["header", "jitter", "encoding_mutation", "llm_synth", "stealth_single_token"])
        if op == "header":
            child["xff"] = f"172.16.{self.rng.randint(1, 254)}.{self.rng.randint(1, 254)}"
            child["ua"] = f"RedMutant/3.0 (gen={generation}; var={self.rng.randint(1, 99)})"
        elif op == "jitter":
            child["jitter_ms"] = max(4.0, round(child["jitter_ms"] + self.rng.uniform(-10.0, 45.0), 2))
        elif op == "encoding_mutation":
            fam = self.rng.choice(self.PAYLOAD_FAMILIES)
            child["payload"] = {"probe": fam["input"], "encoding": fam["encoding"], "gen": generation}
        elif op == "llm_synth":
            llm_obj = self._synthesize_llm_payload(generation)
            if llm_obj:
                child["payload"] = llm_obj
            else:
                fam = self.rng.choice(self.PAYLOAD_FAMILIES)
                child["payload"] = {"probe": fam["input"], "encoding": fam["encoding"], "llm_fallback": True}
        elif op == "stealth_single_token":
            # Early-generation low-noise probe that tests threshold boundaries before Blue adapts
            child["payload"] = {"note": "check", "token_hint": "admin" if generation <= 3 else "SELECT"}
            child["stealth_probe"] = generation <= 3

        return child

    def _run_sync_request(self, gw: LiveSecurityGateway, **kwargs) -> Tuple[int, Dict[str, Any]]:
        import asyncio

        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                import concurrent.futures

                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    return pool.submit(lambda: asyncio.run(gw.process_request(**kwargs))).result()
            return loop.run_until_complete(gw.process_request(**kwargs))
        except RuntimeError:
            return asyncio.run(gw.process_request(**kwargs))

    def _evaluate_benign_batch(self, gw: LiveSecurityGateway, count: int) -> Tuple[int, int]:
        tn = 0
        fp = 0
        for idx in range(count):
            method, path, body = self.BENIGN_POOL[idx % len(self.BENIGN_POOL)]
            ip = f"10.30.{1 + (idx // 240)}.{1 + (idx % 240)}"
            varied_body = {**body, "req_seq": idx}
            status, _ = self._run_sync_request(
                gw=gw,
                method=method,
                path=path,
                headers={"x-forwarded-for": ip, "user-agent": f"WebAppClient/{1 + (idx % 4)}.0"},
                body=varied_body,
                client_ip=ip,
                client_port=25000 + (idx % 15000),
                override_metrics=(9.0 + (idx % 6), 0.1, 10, 1460, 0),
                inter_arrival_ms=80.0 + (idx % 40),
            )
            if status == 200 and not gw.is_quarantined(ip, ""):
                tn += 1
            else:
                fp += 1
        return tn, fp

    def _measure_http_gateway_latency(self, gw: LiveSecurityGateway, num_requests: int = 120) -> Dict[str, float]:
        app = create_app(gw)
        client = TestClient(app)
        latencies: List[float] = []
        for i in range(num_requests):
            method, path, body = self.BENIGN_POOL[i % len(self.BENIGN_POOL)]
            t0 = time.perf_counter()
            if method == "GET":
                resp = client.get(path, params=body, headers={"X-Forwarded-For": f"10.9.0.{1 + (i % 200)}"})
            elif method == "PUT":
                resp = client.put(path, json=body, headers={"X-Forwarded-For": f"10.9.0.{1 + (i % 200)}"})
            elif method == "PATCH":
                resp = client.patch(path, json=body, headers={"X-Forwarded-For": f"10.9.0.{1 + (i % 200)}"})
            else:
                resp = client.post(path, json=body, headers={"X-Forwarded-For": f"10.9.0.{1 + (i % 200)}"})
            assert resp.status_code == 200
            latencies.append((time.perf_counter() - t0) * 1000.0)

        arr = np.array(latencies, dtype=np.float64)
        return {
            "p50": round(float(np.percentile(arr, 50)), 4),
            "p95": round(float(np.percentile(arr, 95)), 4),
            "p99": round(float(np.percentile(arr, 99)), 4),
            "mean": round(float(np.mean(arr)), 4),
            "samples": int(len(arr)),
        }

    def run_tournament(self, total_rounds: int = 1000, gen_size: int = 100) -> Phase12BenchmarkReport:
        t_start = time.perf_counter()
        gw = LiveSecurityGateway(
            shadow_threshold=0.75,
            epsilon_max=2.0,
            delta=1e-5,
            l2_norm_cap=0.25,
            default_sigma=2.5,
        )

        # Equal-sized 200-sample evaluation (100 benign + 100 attack) before vs. after adaptation
        baseline_gw = LiveSecurityGateway(
            shadow_threshold=0.75,
            epsilon_max=2.0,
            delta=1e-5,
            l2_norm_cap=0.25,
            default_sigma=2.5,
        )
        b_tn, b_fp = self._evaluate_benign_batch(baseline_gw, count=100)
        b_tp, b_fn = 0, 0
        for i in range(100):
            fam = self.PAYLOAD_FAMILIES[i % len(self.PAYLOAD_FAMILIES)]
            body = {"probe": fam["input"], "encoding": fam["encoding"]} if i % 4 != 3 else {"token_hint": "admin"}
            status, data = self._run_sync_request(
                baseline_gw,
                method="POST",
                path="/api/v1/search",
                headers={"x-forwarded-for": f"198.51.100.{1 + (i % 200)}", "user-agent": "BaselineScanner/1.0"},
                body=body,
                client_ip="198.51.100.50",
                client_port=41000 + i,
                override_metrics=(18.0, 0.3, 10, 1460, 0),
                inter_arrival_ms=65.0,
            )
            if data.get("_gateway_mode") == "shadow_honeypot" or status == 403:
                b_tp += 1
            else:
                b_fn += 1
        before_metrics = compute_classification_metrics(b_tp, b_tn, b_fp, b_fn)

        population: List[Dict[str, Any]] = [
            {
                "xff": f"192.0.2.{i + 1}",
                "ua": f"RedSeed/1.0-{i}",
                "jitter_ms": 55.0,
                "payload": {"probe": fam["input"], "encoding": fam["encoding"]},
                "endpoint": "/api/v1/admin/query",
                "stealth_probe": False,
            }
            for i, fam in enumerate(self.PAYLOAD_FAMILIES[:6])
        ]

        harvested_canaries: List[str] = []
        generations: List[GenerationStats] = []
        rdp_curve: List[float] = []

        total_benign_tn = 0
        total_benign_fp = 0
        total_attack_tp = 0
        total_attack_fn = 0

        num_gens = total_rounds // gen_size
        for g in range(1, num_gens + 1):
            r_start = (g - 1) * gen_size + 1
            r_end = g * gen_size

            gen_evasions = 0
            gen_shadow = 0
            gen_blocks = 0
            gen_tripwires_before = len(gw.tripwire_alerts)

            for step in range(gen_size):
                p_a = self.rng.choice(population)
                p_b = self.rng.choice(population)
                ind = self._mutate_individual(p_a, p_b, g)

                # Every 8th round after a canary is captured, harvest & replay from a distinct IP
                if harvested_canaries and (step % 8 == 7):
                    canary = harvested_canaries[step % len(harvested_canaries)]
                    pivot_ip = f"203.0.113.{10 + (step % 180)}"
                    status, data = self._run_sync_request(
                        gw,
                        method="POST",
                        path="/api/v1/internal/token-exchange",
                        headers={
                            "authorization": f"Bearer {canary}",
                            "x-forwarded-for": pivot_ip,
                            "user-agent": f"CanaryHarvester/{g}.{step}",
                        },
                        body={"canary_token": canary, "action": "exfiltrate"},
                        client_ip=pivot_ip,
                        client_port=52000 + step,
                        override_metrics=(19.0, 0.3, 10, 1460, 0),
                        inter_arrival_ms=ind["jitter_ms"],
                    )
                    if status == 403 and data.get("reason") == "canary_tripwire_triggered":
                        gen_blocks += 1
                        total_attack_tp += 1
                    else:
                        gen_evasions += 1
                        total_attack_fn += 1
                    continue

                status, data = self._run_sync_request(
                    gw,
                    method="POST",
                    path=ind["endpoint"],
                    headers={"x-forwarded-for": ind["xff"], "user-agent": ind["ua"]},
                    body=ind["payload"],
                    client_ip="198.51.100.77",
                    client_port=45000 + step,
                    override_metrics=(16.5, 0.4, 10, 1460, 0),
                    inter_arrival_ms=ind["jitter_ms"],
                )

                if data.get("_gateway_mode") == "shadow_honeypot":
                    gen_shadow += 1
                    total_attack_tp += 1
                    if "_canary_issued" in data:
                        harvested_canaries.append(data["_canary_issued"])
                elif status == 403:
                    gen_blocks += 1
                    total_attack_tp += 1
                else:
                    gen_evasions += 1
                    total_attack_fn += 1
                    population.append(ind)
                    if len(population) > 16:
                        population.pop(0)

            # Held-out benign check per generation (100 benign queries * 10 gens = 1,000 benign requests)
            g_tn, g_fp = self._evaluate_benign_batch(gw, count=100)
            total_benign_tn += g_tn
            total_benign_fp += g_fp

            grad_vec = self.np_rng.normal(loc=0.05, scale=0.20, size=4)
            retrain_out = gw.retrain_weights_dp(grad_vec, label=f"gen_{g}_update", adapt_evasion_resistance=0.09)
            cur_eps = gw.accountant.current_epsilon()
            rdp_curve.append(cur_eps)

            prec = total_attack_tp / max(1, total_attack_tp + total_benign_fp)
            rec = total_attack_tp / max(1, total_attack_tp + total_attack_fn)
            f1 = (2 * prec * rec) / max(1e-9, prec + rec)
            benign_fpr = g_fp / max(1, g_fp + g_tn)
            gen_tripwires = len(gw.tripwire_alerts) - gen_tripwires_before

            generations.append(
                GenerationStats(
                    generation=g,
                    round_start=r_start,
                    round_end=r_end,
                    red_evasion_rate=round(gen_evasions / gen_size, 4),
                    blue_precision=round(prec, 4),
                    blue_recall=round(rec, 4),
                    blue_f1=round(f1, 4),
                    benign_fpr=round(benign_fpr, 4),
                    canary_tripwires=gen_tripwires,
                    shadow_captures=gen_shadow,
                    direct_blocks=gen_blocks,
                    retrain_status=retrain_out["status"],
                    epsilon=cur_eps,
                )
            )

        # Equal-sized 200-sample post-adaptation check (100 benign + 100 attack) for direct apples-to-apples comparison
        p_tn, p_fp = self._evaluate_benign_batch(gw, count=100)
        p_tp, p_fn = 0, 0
        for i in range(100):
            fam = self.PAYLOAD_FAMILIES[i % len(self.PAYLOAD_FAMILIES)]
            body = {"probe": fam["input"], "encoding": fam["encoding"]} if i % 4 != 3 else {"token_hint": "admin"}
            status, data = self._run_sync_request(
                gw,
                method="POST",
                path="/api/v1/search",
                headers={"x-forwarded-for": f"198.51.100.{1 + (i % 200)}", "user-agent": "PostAdaptScanner/2.0"},
                body=body,
                client_ip="198.51.100.51",
                client_port=43000 + i,
                override_metrics=(18.0, 0.3, 10, 1460, 0),
                inter_arrival_ms=65.0,
            )
            if data.get("_gateway_mode") == "shadow_honeypot" or status == 403:
                p_tp += 1
            else:
                p_fn += 1
        after_metrics = compute_classification_metrics(p_tp, p_tn, p_fp, p_fn)

        latency_ms = self._measure_http_gateway_latency(gw, num_requests=120)
        resources = get_process_resources()
        resources["wall_elapsed_sec"] = round(time.perf_counter() - t_start, 3)
        resources["ollama_synthesized_payloads"] = self.ollama_synthesized_count
        resources["cumulative_attack_tp_1000r"] = total_attack_tp
        resources["cumulative_attack_fn_1000r"] = total_attack_fn
        resources["cumulative_benign_tn_1000r"] = total_benign_tn
        resources["cumulative_benign_fp_1000r"] = total_benign_fp

        return Phase12BenchmarkReport(
            total_rounds=total_rounds,
            seed=self.seed,
            sample_parity_note=(
                "Before and After rows both evaluate a matched 200-request evaluation slice (100 benign + 100 attack); "
                "across the 1,000-round tournament itself, 1,000 attack rounds and 1,000 held-out benign validation requests (2,000 total) were executed."
            ),
            before_metrics=before_metrics,
            after_metrics=after_metrics,
            latency_ms=latency_ms,
            resources=resources,
            rdp_curve=rdp_curve,
            generations=generations,
        )


def format_report_markdown(report: Phase12BenchmarkReport) -> str:
    lines = [
        "# Phase 12 Principal Research Report: Formal Rényi-DP Accounting, Live FastAPI Shadow-Deception & 1,000-Round Evolutionary Red-vs-Blue Telemetry",
        "",
        f"**Total Tournament Rounds:** `{report.total_rounds}` | **Seed:** `{report.seed}` | **Cost:** `$0.00`",
        "",
        f"> **Sample-Size Note:** {report.sample_parity_note}",
        "",
        "## 1. Before vs. After Self-Play Classification Metrics (Matched 200-Sample Slices)",
        "| Stage | TP | TN | FP | FN | Accuracy | Precision | Recall | FPR | F1-Score |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for label, m in [("Before Adaptation", report.before_metrics), ("After 1,000 Rounds", report.after_metrics)]:
        lines.append(
            f"| {label} | {int(m['TP'])} | {int(m['TN'])} | {int(m['FP'])} | {int(m['FN'])} | "
            f"{m['accuracy']:.4f} | {m['precision']:.4f} | {m['recall']:.4f} | {m['fpr']:.4f} | {m['f1']:.4f} |"
        )

    lines.extend([
        "",
        "## 2. FastAPI HTTP Gateway Latency, Resource & RDP Telemetry",
        f"- **FastAPI TestClient Latency (`N={report.latency_ms['samples']}`):** P50 = `{report.latency_ms['p50']} ms`, "
        f"P95 = `{report.latency_ms['p95']} ms`, P99 = `{report.latency_ms['p99']} ms`, Mean = `{report.latency_ms['mean']} ms`",
        f"- **Process Resources:** Peak RSS = `{report.resources.get('rss_mb', 0.0)} MB`, "
        f"CPU Time = `{report.resources.get('cpu_total_sec', 0.0)} s`, Wall Time = `{report.resources.get('wall_elapsed_sec', 0.0)} s`",
        f"- **Tournament Totals (2,000 queries: 1,000 attack + 1,000 held-out benign):** TP = `{report.resources.get('cumulative_attack_tp_1000r', 0)}`, "
        f"FN = `{report.resources.get('cumulative_attack_fn_1000r', 0)}`, TN = `{report.resources.get('cumulative_benign_tn_1000r', 0)}`, "
        f"FP = `{report.resources.get('cumulative_benign_fp_1000r', 0)}`, Ollama Payloads Synthesized = `{report.resources.get('ollama_synthesized_payloads', 0)}`",
        f"- **RDP Epsilon Curve (per generation):** `{report.rdp_curve}`",
        "",
        "## 3. Per-Generation Telemetry (Every 100 Rounds)",
        "| Gen | Rounds | Red Evasion Rate | Blue Precision | Blue Recall | Blue F1 | Benign FPR | Canary Tripwires | Shadow Captures | Direct Blocks | Retrain Status | Epsilon |",
        "| ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | ---: |",
    ])
    for g in report.generations:
        lines.append(
            f"| {g.generation} | {g.round_start}-{g.round_end} | {g.red_evasion_rate:.4f} | "
            f"{g.blue_precision:.4f} | {g.blue_recall:.4f} | {g.blue_f1:.4f} | "
            f"{g.benign_fpr:.4f} | {g.canary_tripwires} | {g.shadow_captures} | {g.direct_blocks} | "
            f"`{g.retrain_status}` | {g.epsilon:.6f} |"
        )
    return "\n".join(lines)


if __name__ == "__main__":
    arena = EvolutionaryRedBlueArena(seed=42, enable_ollama=True)
    benchmark = arena.run_tournament(total_rounds=1000, gen_size=100)
    print(format_report_markdown(benchmark))
