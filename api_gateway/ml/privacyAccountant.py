import math
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
import numpy as np


class PrivacyBudgetExhaustedError(RuntimeError):
    """Raised when online retraining or privacy-consuming queries exceed epsilon_max."""


@dataclass
class RDPStepRecord:
    step: int
    label: str
    clip_norm: float
    sigma: float
    clipped_l2_norm: float
    cumulative_epsilon: float
    delta: float
    optimal_alpha: int


@dataclass
class RenyiPrivacyAccountant:
    """
    Formal Rényi Differential Privacy (RDP) accountant across orders alpha in
    {2, 4, 8, 16, 32, 64} with strict L2-norm clipping and fail-closed budget
    enforcement.
    """

    epsilon_max: float = 2.0
    delta: float = 1e-5
    l2_norm_cap: float = 1.0
    default_sigma: float = 1.5
    orders: Tuple[int, ...] = (2, 4, 8, 16, 32, 64)
    seed: int = 42

    _rng: np.random.Generator = field(init=False, repr=False)
    _rdp_totals: Dict[int, float] = field(init=False)
    _history: List[RDPStepRecord] = field(init=False)
    _exhausted: bool = field(init=False, default=False)

    def __post_init__(self):
        self._rng = np.random.default_rng(self.seed)
        self._rdp_totals = {alpha: 0.0 for alpha in self.orders}
        self._history = []

    @property
    def exhausted(self) -> bool:
        return self._exhausted or (self.current_epsilon() >= self.epsilon_max)

    @property
    def history(self) -> List[RDPStepRecord]:
        return list(self._history)

    def clip_l2_norm(self, update_vec: np.ndarray, max_norm: Optional[float] = None) -> Tuple[np.ndarray, float]:
        """Strictly clips a vector or batch of vectors so ||v||_2 <= C."""
        cap = self.l2_norm_cap if max_norm is None else max_norm
        arr = np.asarray(update_vec, dtype=np.float64)
        norm = float(np.linalg.norm(arr))
        if norm > cap and norm > 0.0:
            scale = cap / norm
            clipped = arr * scale
        else:
            clipped = arr.copy()
        clipped_norm = float(np.linalg.norm(clipped))
        return clipped, clipped_norm

    def _rdp_gaussian_increment(self, alpha: int, sensitivity: float, sigma: float) -> float:
        """RDP of order alpha > 1 for Gaussian mechanism N(0, sigma^2 I) with L2 sensitivity S."""
        if sigma <= 0.0:
            return math.inf
        return (alpha * (sensitivity ** 2)) / (2.0 * (sigma ** 2))

    def rdp_to_epsilon(self, rdp_by_order: Dict[int, float], delta: Optional[float] = None) -> Tuple[float, int]:
        """Converts Rényi DP vector across orders alpha into (epsilon, optimal_alpha)."""
        target_delta = self.delta if delta is None else delta
        best_eps = math.inf
        best_alpha = self.orders[0]
        log_inv_delta = math.log(1.0 / max(target_delta, 1e-15))

        for alpha in self.orders:
            rdp_val = rdp_by_order[alpha]
            if math.isinf(rdp_val):
                continue
            eps = rdp_val + (log_inv_delta / (alpha - 1.0))
            if eps < best_eps:
                best_eps = eps
                best_alpha = alpha

        if math.isinf(best_eps):
            return math.inf, best_alpha
        return round(max(0.0, best_eps), 6), best_alpha

    def current_epsilon(self) -> float:
        eps, _ = self.rdp_to_epsilon(self._rdp_totals, self.delta)
        return eps

    def spend_and_perturb(
        self,
        update_vec: np.ndarray,
        sigma: Optional[float] = None,
        clip_norm: Optional[float] = None,
        label: str = "retrain_step",
        fail_closed: bool = True,
    ) -> Tuple[np.ndarray, RDPStepRecord]:
        """
        Clips update vector to L2 bound C, accounts RDP expenditure, checks
        epsilon_max budget (freezing fail-closed if exceeded), and adds Gaussian noise.
        """
        if self.exhausted:
            self._exhausted = True
            if fail_closed:
                raise PrivacyBudgetExhaustedError(
                    f"PRIVACY_BUDGET_EXHAUSTED: cumulative epsilon={self.current_epsilon():.4f} >= "
                    f"epsilon_max={self.epsilon_max:.4f} (delta={self.delta})"
                )

        cap = self.l2_norm_cap if clip_norm is None else clip_norm
        noise_sigma = self.default_sigma if sigma is None else sigma
        clipped_vec, clipped_norm = self.clip_l2_norm(update_vec, max_norm=cap)

        # Evaluate candidate RDP totals before committing if fail_closed is enabled
        candidate_rdp = {}
        for alpha in self.orders:
            inc = self._rdp_gaussian_increment(alpha=alpha, sensitivity=cap, sigma=noise_sigma)
            candidate_rdp[alpha] = self._rdp_totals[alpha] + inc

        projected_eps, opt_alpha = self.rdp_to_epsilon(candidate_rdp, self.delta)
        if fail_closed and projected_eps > self.epsilon_max:
            self._exhausted = True
            raise PrivacyBudgetExhaustedError(
                f"PRIVACY_BUDGET_EXHAUSTED: projected epsilon={projected_eps:.4f} exceeds "
                f"epsilon_max={self.epsilon_max:.4f} at step {len(self._history) + 1}"
            )

        self._rdp_totals = candidate_rdp
        if projected_eps >= self.epsilon_max:
            self._exhausted = True

        noise = self._rng.normal(loc=0.0, scale=noise_sigma, size=clipped_vec.shape)
        privatized_vec = clipped_vec + noise

        record = RDPStepRecord(
            step=len(self._history) + 1,
            label=label,
            clip_norm=cap,
            sigma=noise_sigma,
            clipped_l2_norm=round(clipped_norm, 6),
            cumulative_epsilon=projected_eps,
            delta=self.delta,
            optimal_alpha=opt_alpha,
        )
        self._history.append(record)
        return privatized_vec, record

    def epsilon_curve(self) -> List[float]:
        return [rec.cumulative_epsilon for rec in self._history]
