import hashlib
import json
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple
import numpy as np

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

from api_gateway.deception.shadowHoneypot import StatefulShadowHoneypot
from api_gateway.ml.dpDefense import DifferentialPrivacyDefense
from api_gateway.ml.privacyAccountant import PrivacyBudgetExhaustedError, RenyiPrivacyAccountant
from api_gateway.telemetry.kernelCorrelator import KernelSocketCorrelator


SUSPICIOUS_MARKERS = (
    "UNION",
    "SELECT",
    "OR 1=1",
    "DROP TABLE",
    "JNDI",
    "LDAP://",
    "../",
    "ETC/PASSWD",
    "ADMIN",
    "/**/",
)


class EnsembleThreatScorer:
    """
    Combines Phase 10-style lexical/structural/sequence heuristics with Phase 11
    kernel TCP socket telemetry and RDP-accounted scoring.
    """

    def __init__(self, weights: Optional[np.ndarray] = None):
        # [payload_score, spoof_score, cadence_score, rtt_anomaly_score]
        self.weights = (
            np.array([0.52, 0.22, 0.14, 0.12], dtype=np.float64)
            if weights is None
            else np.asarray(weights, dtype=np.float64)
        )

    def score_request(
        self,
        method: str,
        path: str,
        body: Dict[str, Any],
        spoof_detected: bool,
        rtt_ms: float,
        retransmits: int,
        inter_arrival_ms: float = 45.0,
    ) -> Tuple[float, Dict[str, float]]:
        serialized = f"{method} {path} {json.dumps(body, sort_keys=True)}".upper()
        marker_hits = sum(1 for m in SUSPICIOUS_MARKERS if m in serialized)
        payload_score = min(1.0, 0.12 + 0.36 * marker_hits)
        if retransmits > 0:
            payload_score = min(1.0, payload_score + 0.15)

        spoof_score = 1.0 if spoof_detected else 0.05
        cadence_score = 1.0 if inter_arrival_ms < 25.0 else (0.55 if inter_arrival_ms < 60.0 else 0.1)
        rtt_anomaly = min(1.0, max(0.0, (rtt_ms - 10.0) / 80.0))

        features = np.array([payload_score, spoof_score, cadence_score, rtt_anomaly], dtype=np.float64)
        w = self.weights[: len(features)]
        raw_score = float(np.clip(np.dot(w, features), 0.0, 1.0))
        if marker_hits >= 2:
            raw_score = max(raw_score, 0.88)
        elif marker_hits == 1 and (spoof_detected or inter_arrival_ms < 25.0):
            raw_score = max(raw_score, 0.82)

        breakdown = {
            "payload": round(payload_score, 4),
            "spoof": round(spoof_score, 4),
            "cadence": round(cadence_score, 4),
            "rtt_anomaly": round(rtt_anomaly, 4),
            "raw_score": round(raw_score, 4),
        }
        return raw_score, breakdown


class LiveSecurityGateway:
    """
    FastAPI reverse-proxy gateway fronting a protected backend with:
    - Kernel socket correlation
    - RDP-accounted DP scoring & boundary probing checks
    - Transparent HTTP 200 shadow-honeypot routing for T_score > 0.75
    - Active Canary Tripwire & cross-IP auto-quarantine
    """

    def __init__(
        self,
        shadow_threshold: float = 0.75,
        epsilon_max: float = 2.0,
        delta: float = 1e-5,
        db_path: str = ":memory:",
    ):
        self.shadow_threshold = shadow_threshold
        self.correlator = KernelSocketCorrelator()
        self.dp_defense = DifferentialPrivacyDefense(epsilon=1.2, sensitivity=0.05)
        self.accountant = RenyiPrivacyAccountant(
            epsilon_max=epsilon_max,
            delta=delta,
            l2_norm_cap=1.0,
            default_sigma=1.5,
            seed=42,
        )
        self.scorer = EnsembleThreatScorer()
        self.honeypot = StatefulShadowHoneypot()

        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self._init_quarantine_db()
        self.backend_requests: List[Dict[str, Any]] = []
        self.tripwire_alerts: List[Dict[str, Any]] = []
        self.request_latencies_ms: List[float] = []

    def _init_quarantine_db(self):
        cur = self.db.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS quarantined_identities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                canary_token TEXT,
                original_stack_fp TEXT,
                offending_ip TEXT,
                user_agent TEXT,
                quarantined_at REAL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS tripwire_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                severity TEXT,
                canary_token TEXT,
                original_stack_fp TEXT,
                offending_ip TEXT,
                endpoint TEXT,
                payload TEXT,
                timestamp REAL
            )
            """
        )
        self.db.commit()

    def _find_canary_in_request(self, authorization: Optional[str], body: Dict[str, Any]) -> Optional[str]:
        candidates: List[str] = []
        if authorization:
            candidates.append(authorization)
        candidates.append(json.dumps(body))

        joined = " ".join(candidates)
        idx = joined.find("sk_live_canary_")
        if idx == -1:
            return None
        token = joined[idx : idx + len("sk_live_canary_") + 16]
        if token.startswith("sk_live_canary_") and len(token) == len("sk_live_canary_") + 16:
            return token
        return None

    def _lookup_canary_origin(self, canary_token: str) -> Optional[str]:
        cur = self.honeypot.db.cursor()
        cur.execute("SELECT attacker_fp FROM canary_tokens WHERE canary_id = ?", (canary_token,))
        row = cur.fetchone()
        return row[0] if row else None

    def trigger_canary_tripwire(
        self,
        canary_token: str,
        offending_ip: str,
        user_agent: str,
        method: str,
        endpoint: str,
        body: Dict[str, Any],
    ) -> Dict[str, Any]:
        origin_fp = self._lookup_canary_origin(canary_token) or "unknown_origin_fp"
        now = time.time()

        cur = self.db.cursor()
        cur.execute(
            "INSERT INTO quarantined_identities (canary_token, original_stack_fp, offending_ip, user_agent, quarantined_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (canary_token, origin_fp, offending_ip, user_agent, now),
        )
        cur.execute(
            "INSERT INTO tripwire_events (severity, canary_token, original_stack_fp, offending_ip, endpoint, payload, timestamp) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("CRITICAL", canary_token, origin_fp, offending_ip, endpoint, json.dumps(body), now),
        )
        self.db.commit()

        # Also append to TTP chain under both origin_fp and offending_ip for full attribution
        hp_cur = self.honeypot.db.cursor()
        hp_cur.execute("SELECT COUNT(*) FROM captured_ttps WHERE attacker_fp = ?", (origin_fp,))
        step_num = hp_cur.fetchone()[0] + 1
        hp_cur.execute(
            "INSERT INTO captured_ttps (attacker_fp, step_num, method, endpoint, payload, canary_issued, timestamp) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (origin_fp, step_num, method, endpoint, json.dumps({"tripwire_ip": offending_ip, **body}), canary_token, now),
        )
        self.honeypot.db.commit()

        alert = {
            "severity": "CRITICAL",
            "tripwire": "CANARY_CREDENTIAL_EXFILTRATION_OR_REUSE",
            "canary_token": canary_token,
            "linked_stack_fingerprint": origin_fp,
            "quarantined_ip": offending_ip,
            "quarantined": True,
        }
        self.tripwire_alerts.append(alert)
        return alert

    def is_quarantined(self, ip: str, stack_fp: str) -> bool:
        cur = self.db.cursor()
        cur.execute(
            "SELECT 1 FROM quarantined_identities WHERE offending_ip = ? OR original_stack_fp = ? LIMIT 1",
            (ip, stack_fp),
        )
        return cur.fetchone() is not None

    def retrain_weights_dp(self, gradient_delta: np.ndarray, sigma: float = 1.5, label: str = "online_update") -> Dict[str, Any]:
        """Applies L2-clipped, RDP-accounted update to gateway scoring weights."""
        try:
            privatized_delta, rec = self.accountant.spend_and_perturb(
                update_vec=gradient_delta,
                sigma=sigma,
                clip_norm=self.accountant.l2_norm_cap,
                label=label,
                fail_closed=True,
            )
            # Project tiny clipped delta onto weights cleanly
            w = self.scorer.weights.copy()
            pad = np.zeros_like(w)
            n = min(len(w), len(privatized_delta))
            pad[:n] = privatized_delta[:n] * 0.05
            w = np.clip(w + pad, 0.05, 0.85)
            w /= np.sum(w)
            self.scorer.weights = w
            return {
                "status": "UPDATED",
                "cumulative_epsilon": rec.cumulative_epsilon,
                "optimal_alpha": rec.optimal_alpha,
            }
        except PrivacyBudgetExhaustedError as exc:
            return {
                "status": "PRIVACY_BUDGET_EXHAUSTED",
                "fail_closed": True,
                "reason": str(exc),
                "cumulative_epsilon": self.accountant.current_epsilon(),
            }

    async def process_request(
        self,
        method: str,
        path: str,
        headers: Dict[str, str],
        body: Dict[str, Any],
        client_ip: str = "127.0.0.1",
        client_port: int = 50000,
        override_metrics: Optional[Tuple[float, float, int, int, int]] = None,
        inter_arrival_ms: float = 50.0,
    ) -> Tuple[int, Dict[str, Any]]:
        t0 = time.perf_counter()
        norm_headers = {k.lower(): v for k, v in headers.items()}
        ua = norm_headers.get("user-agent", "unknown-client")

        telemetry = self.correlator.extract_telemetry(
            peer_ip=client_ip,
            peer_port=client_port,
            headers=norm_headers,
            override_metrics=override_metrics,
        )

        # 1. Active Canary Tripwire check on any incoming request
        canary_token = self._find_canary_in_request(norm_headers.get("authorization"), body)
        if canary_token:
            alert = self.trigger_canary_tripwire(
                canary_token=canary_token,
                offending_ip=client_ip,
                user_agent=ua,
                method=method,
                endpoint=path,
                body=body,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.request_latencies_ms.append(elapsed_ms)
            return 403, {
                "error": "access_denied",
                "reason": "canary_tripwire_triggered",
                "tripwire_alert": alert,
            }

        # 2. Check existing quarantine state
        if self.is_quarantined(client_ip, telemetry.stack_fingerprint):
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.request_latencies_ms.append(elapsed_ms)
            return 403, {
                "error": "access_denied",
                "reason": "identity_quarantined",
                "stack_fingerprint": telemetry.stack_fingerprint,
            }

        # 3. Boundary probing check & threat scoring
        feat_vec = self.correlator.to_feature_vector(telemetry)
        is_probing, entropy = self.dp_defense.record_and_check_probing(telemetry.stack_fingerprint, feat_vec)

        raw_score, breakdown = self.scorer.score_request(
            method=method,
            path=path,
            body=body,
            spoof_detected=telemetry.spoof_detected,
            rtt_ms=telemetry.rtt_ms,
            retransmits=telemetry.retransmits,
            inter_arrival_ms=inter_arrival_ms,
        )
        if is_probing:
            raw_score = min(1.0, raw_score + 0.25)

        t_score = self.dp_defense.perturb_threat_score(raw_score)

        # 4. Route: T_score > 0.75 -> Transparent HTTP 200 Shadow Honeypot; else -> Real Backend
        if t_score > self.shadow_threshold:
            hp_resp = await self.honeypot.engage_shadow_session(
                attacker_fp=telemetry.stack_fingerprint,
                method=method,
                endpoint=path,
                payload=body,
                tarpit_delay_ms=2.0,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.request_latencies_ms.append(elapsed_ms)
            return 200, {
                **hp_resp["body"],
                "_gateway_mode": "shadow_honeypot",
                "_t_score": t_score,
                "_canary_issued": hp_resp["canary_token"],
                "_step_captured": hp_resp["step_captured"],
            }

        # Legitimate traffic reaches protected backend
        backend_record = {
            "method": method,
            "path": path,
            "client_ip": client_ip,
            "stack_fingerprint": telemetry.stack_fingerprint,
            "t_score": t_score,
            "probing_entropy": entropy,
            "breakdown": breakdown,
        }
        self.backend_requests.append(backend_record)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.request_latencies_ms.append(elapsed_ms)
        return 200, {
            "status": "ok",
            "service": "protected-core-api",
            "path": path,
            "t_score": t_score,
            "stack_fingerprint": telemetry.stack_fingerprint,
        }


def create_app(gateway: Optional[LiveSecurityGateway] = None) -> FastAPI:
    gw = gateway or LiveSecurityGateway()
    app = FastAPI(title="Phase 12 Autonomous Deception Gateway")
    app.state.gateway = gw

    @app.get("/health")
    async def health():
        return {
            "status": "healthy",
            "epsilon": gw.accountant.current_epsilon(),
            "exhausted": gw.accountant.exhausted,
        }

    @app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    async def reverse_proxy(
        full_path: str,
        request: Request,
        authorization: Optional[str] = Header(default=None),
    ):
        headers = dict(request.headers)
        if authorization:
            headers["authorization"] = authorization

        body: Dict[str, Any] = {}
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            raw_bytes = await request.body()
            if raw_bytes:
                try:
                    parsed = json.loads(raw_bytes.decode("utf-8"))
                    body = parsed if isinstance(parsed, dict) else {"data": parsed}
                except Exception:
                    body = {"raw": raw_bytes.decode("utf-8", errors="replace")}

        client_ip = request.client.host if request.client else "127.0.0.1"
        client_port = request.client.port if request.client else 50000
        status_code, payload = await gw.process_request(
            method=request.method,
            path=f"/{full_path}",
            headers=headers,
            body=body,
            client_ip=client_ip,
            client_port=client_port,
        )
        return JSONResponse(status_code=status_code, content=payload)

    return app
