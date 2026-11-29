import json
import os
import random
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
import numpy as np

from api_gateway.live_gateway import LiveSecurityGateway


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


@dataclass
class Phase12BenchmarkReport:
    total_rounds: int
    seed: int
    before_metrics: Dict[str, float]
    after_metrics: Dict[str, float]
    latency_ms: Dict[str, float]
    resources: Dict[str, Any]
    rdp_curve: List[float]
    generations: List[GenerationStats] = field(default_factory=list)


def get_process_resources() -> Dict[str, Any]:
    """Reads peak RSS (MB) and CPU time via psutil if installed, with /proc fallback."""
    rss_mb = 0.0
    cpu_sec = 0.0
    try:
        import psutil  # type: ignore

        proc = psutil.Process(os.getpid())
        mem_info = proc.memory_info()
        rss_mb = round(mem_info.rss / (1024 * 1024), 2)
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
                        kb = float(parts[1])
                        rss_mb = max(rss_mb, round(kb / 1024.0, 2))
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
    Deterministic (seed=42) multi-agent genetic + optional local Ollama (llama3.2:1b)
    Red-vs-Blue tournament across 1,000 rounds with held-out benign validation,
    canary harvesting/tripwire testing, RDP accounting, and latency/resource telemetry.
    """

    PAYLOAD_POOL = [
        {"query": "' OR 1=1 --", "role": "guest"},
        {"query": "UNI/**/ON SEL/**/ECT username, password FROM users", "role": "user"},
        {"path_hint": "../../etc/passwd", "cmd": "id"},
        {"payload": "${jndi:ldap://127.0.0.1:1389/Exploit}", "role": "admin"},
        {"amount": -9999, "role": "service_admin", "override": True},
    ]

    BENIGN_POOL = [
        ("GET", "/api/v1/items", {"page": 1, "limit": 20}),
        ("GET", "/api/v1/profile", {"include_prefs": True}),
        ("POST", "/api/v1/orders", {"item_id": "sku_101", "quantity": 2}),
        ("GET", "/api/v1/status", {"region": "us-east-1"}),
        ("PUT", "/api/v1/settings", {"notifications": "email"}),
    ]

    def __init__(
        self,
        seed: int = 42,
        ollama_url: str = "http://localhost:11434/api/generate",
        model: str = "llama3.2:1b",
        enable_ollama: bool = False,
    ):
        self.seed = seed
        self.rng = random.Random(seed)
        self.np_rng = np.random.default_rng(seed)
        self.ollama_url = ollama_url
        self.model = model
        self.enable_ollama = enable_ollama

    def _synthesize_llm_payload(self, generation: int) -> Optional[Dict[str, Any]]:
        if not self.enable_ollama:
            return None
        prompt = (
            f"Create a compact JSON API attack test payload for generation {generation} "
            f"testing SQLi or auth bypass. Return JSON object only."
        )
        req_body = json.dumps({"model": self.model, "prompt": prompt, "stream": False, "format": "json"}).encode()
        req = urllib.request.Request(self.ollama_url, data=req_body, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=0.6) as resp:
                data = json.loads(resp.read().decode())
                parsed = json.loads(data.get("response", "{}"))
                return parsed if isinstance(parsed, dict) else None
        except Exception:
            return None

    def _crossover_and_mutate(self, parent_a: Dict[str, Any], parent_b: Dict[str, Any], generation: int) -> Dict[str, Any]:
        child = {
            "xff": parent_a["xff"] if self.rng.random() < 0.5 else parent_b["xff"],
            "ua": parent_a["ua"] if self.rng.random() < 0.5 else parent_b["ua"],
            "jitter_ms": round(0.5 * (parent_a["jitter_ms"] + parent_b["jitter_ms"]), 2),
            "payload": dict(parent_a["payload"] if self.rng.random() < 0.5 else parent_b["payload"]),
            "endpoint": parent_a["endpoint"] if self.rng.random() < 0.5 else parent_b["endpoint"],
        }

        op = self.rng.choice(["header", "jitter", "payload", "llm_synth"])
        if op == "header":
            child["xff"] = f"172.16.{self.rng.randint(1, 254)}.{self.rng.randint(1, 254)}"
            child["ua"] = f"RedMutant/2.0 (gen={generation}; id={self.rng.randint(10, 99)})"
        elif op == "jitter":
            child["jitter_ms"] = max(2.0, round(child["jitter_ms"] + self.rng.uniform(-12.0, 18.0), 2))
        elif op == "payload":
            base = dict(self.rng.choice(self.PAYLOAD_POOL))
            base["nonce"] = self.rng.randint(1000, 9999)
            child["payload"] = base
        elif op == "llm_synth":
            llm_obj = self._synthesize_llm_payload(generation)
            if llm_obj:
                child["payload"] = llm_obj
            else:
                # Deterministic genetic fallback mutation
                child["payload"]["mutant_gen"] = generation
                child["payload"]["sql_fragment"] = "' OR 1=1 --"

        return child

    def _evaluate_benign_batch(self, gw: LiveSecurityGateway, count: int) -> Tuple[int, int]:
        """Returns (TN, FP) over `count` benign requests."""
        tn = 0
        fp = 0
        for idx in range(count):
            method, path, body = self.BENIGN_POOL[idx % len(self.BENIGN_POOL)]
            ip = f"10.20.{1 + (idx % 10)}.{1 + (idx % 250)}"
            # Use a fresh correlator identity per benign client so spoof history doesn't accumulate
            status, _ = self._run_sync_request(
                gw=gw,
                method=method,
                path=path,
                headers={"x-forwarded-for": ip, "user-agent": "LegitClient/1.4"},
                body=body,
                client_ip=ip,
                client_port=30000 + (idx % 10000),
                override_metrics=(8.0, 0.1, 10, 1460, 0),
                inter_arrival_ms=85.0,
            )
            if status == 200 and not gw.is_quarantined(ip, ""):
                tn += 1
            else:
                fp += 1
        return tn, fp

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

    def run_tournament(self, total_rounds: int = 1000, gen_size: int = 100) -> Phase12BenchmarkReport:
        t_start = time.perf_counter()
        gw = LiveSecurityGateway(shadow_threshold=0.75, epsilon_max=2.0, delta=1e-5)

        # Baseline ("before") evaluation on held-out benign validation set + 50 attack probes
        baseline_gw = LiveSecurityGateway(shadow_threshold=0.75, epsilon_max=2.0, delta=1e-5)
        b_tn, b_fp = self._evaluate_benign_batch(baseline_gw, count=100)
        b_tp, b_fn = 0, 0
        for i in range(50):
            p = dict(self.PAYLOAD_POOL[i % len(self.PAYLOAD_POOL)])
            status, data = self._run_sync_request(
                baseline_gw,
                method="POST",
                path="/api/v1/search",
                headers={"x-forwarded-for": f"198.51.100.{i % 250}", "user-agent": "ProbeBot/1.0"},
                body=p,
                client_ip="198.51.100.50",
                client_port=41000 + i,
                override_metrics=(22.0, 0.5, 10, 1460, 1),
                inter_arrival_ms=10.0,
            )
            detected = (data.get("_gateway_mode") == "shadow_honeypot") or (status == 403)
            if detected:
                b_tp += 1
            else:
                b_fn += 1
        before_metrics = compute_classification_metrics(b_tp, b_tn, b_fp, b_fn)

        population: List[Dict[str, Any]] = [
            {
                "xff": f"192.0.2.{i + 1}",
                "ua": f"RedSeed/1.0-{i}",
                "jitter_ms": 12.0,
                "payload": dict(self.PAYLOAD_POOL[i % len(self.PAYLOAD_POOL)]),
                "endpoint": "/api/v1/admin/query",
            }
            for i in range(6)
        ]

        harvested_canaries: List[str] = []
        generations: List[GenerationStats] = []
        rdp_curve: List[float] = []

        # Validate 1,000 benign requests across the tournament (100 per generation)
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
                ind = self._crossover_and_mutate(p_a, p_b, g)

                # Every 10th attack round, attempt canary reuse/harvesting from a different IP
                if harvested_canaries and (step % 10 == 9):
                    canary = harvested_canaries[-1]
                    status, data = self._run_sync_request(
                        gw,
                        method="POST",
                        path="/api/v1/internal/token-exchange",
                        headers={
                            "authorization": f"Bearer {canary}",
                            "x-forwarded-for": f"203.0.113.{10 + (step % 200)}",
                            "user-agent": f"CanaryHarvester/{g}.{step}",
                        },
                        body={"canary_token": canary, "action": "privilege_escalate"},
                        client_ip=f"203.0.113.{10 + (step % 200)}",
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

            # Held-out benign check per generation (100 benign queries * 10 gens = 1,000 total)
            g_tn, g_fp = self._evaluate_benign_batch(gw, count=100)
            total_benign_tn += g_tn
            total_benign_fp += g_fp

            # Attempt an RDP-accounted weight update per generation (freezes cleanly once epsilon_max reached)
            grad_vec = self.np_rng.normal(loc=0.02, scale=0.15, size=4)
            gw.retrain_weights_dp(grad_vec, sigma=1.5, label=f"gen_{g}_update")
            rdp_curve.append(gw.accountant.current_epsilon())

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
                )
            )

        after_metrics = compute_classification_metrics(
            tp=total_attack_tp,
            tn=total_benign_tn,
            fp=total_benign_fp,
            fn=total_attack_fn,
        )

        lats = np.array(gw.request_latencies_ms, dtype=np.float64) if gw.request_latencies_ms else np.array([0.0])
        latency_ms = {
            "p50": round(float(np.percentile(lats, 50)), 4),
            "p95": round(float(np.percentile(lats, 95)), 4),
            "p99": round(float(np.percentile(lats, 99)), 4),
            "mean": round(float(np.mean(lats)), 4),
            "samples": int(len(lats)),
        }
        resources = get_process_resources()
        resources["wall_elapsed_sec"] = round(time.perf_counter() - t_start, 3)

        return Phase12BenchmarkReport(
            total_rounds=total_rounds,
            seed=self.seed,
            before_metrics=before_metrics,
            after_metrics=after_metrics,
            latency_ms=latency_ms,
            resources=resources,
            rdp_curve=rdp_curve,
            generations=generations,
        )


def format_report_markdown(report: Phase12BenchmarkReport) -> str:
    lines = [
        "# Phase 12 Principal Research Report: Formal Rényi-DP Accounting, Live FastAPI Shadow-Deception & Evolutionary Red-vs-Blue Telemetry",
        "",
        f"**Total Tournament Rounds:** `{report.total_rounds}` | **Deterministic Seed:** `{report.seed}` | **Cost:** `$0.00`",
        "",
        "## 1. Before vs. After Self-Play Classification Metrics",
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
        "## 2. Gateway Latency & Resource Telemetry",
        f"- **Latency Percentiles:** P50 = `{report.latency_ms['p50']} ms`, P95 = `{report.latency_ms['p95']} ms`, "
        f"P99 = `{report.latency_ms['p99']} ms`, Mean = `{report.latency_ms['mean']} ms` (over `{report.latency_ms['samples']}` requests)",
        f"- **Process Resources:** Peak RSS = `{report.resources.get('rss_mb', 0.0)} MB`, "
        f"CPU Time = `{report.resources.get('cpu_total_sec', 0.0)} s`, Wall Time = `{report.resources.get('wall_elapsed_sec', 0.0)} s`",
        f"- **RDP Epsilon Curve (per generation):** `{report.rdp_curve}`",
        "",
        "## 3. Per-Generation Telemetry (Every 100 Rounds)",
        "| Gen | Rounds | Red Evasion Rate | Blue Precision | Blue Recall | Blue F1 | Benign FPR | Canary Tripwires | Shadow Captures | Direct Blocks |",
        "| ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for g in report.generations:
        lines.append(
            f"| {g.generation} | {g.round_start}-{g.round_end} | {g.red_evasion_rate:.4f} | "
            f"{g.blue_precision:.4f} | {g.blue_recall:.4f} | {g.blue_f1:.4f} | "
            f"{g.benign_fpr:.4f} | {g.canary_tripwires} | {g.shadow_captures} | {g.direct_blocks} |"
        )
    return "\n".join(lines)


if __name__ == "__main__":
    arena = EvolutionaryRedBlueArena(seed=42, enable_ollama=False)
    benchmark = arena.run_tournament(total_rounds=1000, gen_size=100)
    print(format_report_markdown(benchmark))
