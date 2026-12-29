"""Cost-Aware Risk-Calibrated Dynamic Model Router & HITL Intervention Gate.

Solves TWO open research challenges explicitly highlighted in Tang & Runkler (2026) §5:
1. "Reducing computational efforts and costs": routes each agent step dynamically to
   fast/balanced/strong OpenAI model tiers based on task complexity, uncertainty, security risk,
   and retry pressure — while enforcing a hard USD budget cap.
2. "Identifying appropriate intervention points in human-agent collaboration": computes a
   composite Risk Score R_t to pause execution for human review ONLY when justified.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional

from backend.config import get_model_for_tier, settings
from backend.schemas import OrchestrationMode


# Base complexity priors per SDLC stage (empirically motivated)
STAGE_COMPLEXITY_PRIORS: Dict[str, float] = {
    "requirements": 0.28,
    "architecture": 0.48,
    "code_generation": 0.45,
    "static_audit": 0.25,
    "test_generation": 0.32,
    "debugging": 0.72,
    "documentation": 0.25,
    "release_review": 0.35,
    "single_agent": 0.70,
}


@dataclass
class RoutingDecision:
    stage: str
    tier: str
    model: str
    complexity_score: float
    rationale: str
    budget_throttled: bool = False
    escalated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stage": self.stage,
            "tier": self.tier,
            "model": self.model,
            "complexity_score": round(self.complexity_score, 3),
            "rationale": self.rationale,
            "budget_throttled": self.budget_throttled,
            "escalated": self.escalated,
        }


def route_model(
    stage: str,
    mode: OrchestrationMode,
    prompt_chars: int = 0,
    num_requirements: int = 0,
    retry_iteration: int = 0,
    security_risk: float = 0.0,
    prev_confidence: float = 0.85,
    spent_usd: float = 0.0,
    budget_usd: float = 1.0,
    escalation_threshold: Optional[float] = None,
    forced_model: Optional[str] = None,
    quality_profile: Optional[str] = None,
) -> RoutingDecision:
    """Select the optimal LLM model tier for the current agent step across providers."""
    if forced_model:
        return RoutingDecision(
            stage=stage,
            tier="override",
            model=forced_model,
            complexity_score=0.5,
            rationale=f"Human override selected {forced_model}.",
            escalated=True,
        )

    # Baselines: single_agent & fixed_pipeline always use strong frontier model
    if mode in {OrchestrationMode.SINGLE_AGENT, OrchestrationMode.FIXED_PIPELINE}:
        model = get_model_for_tier("strong")
        return RoutingDecision(
            stage=stage,
            tier="strong",
            model=model,
            complexity_score=1.0,
            rationale=f"Baseline mode ({mode.value}) pins all calls to frontier model {model}.",
        )

    threshold = escalation_threshold if escalation_threshold is not None else settings.default_escalation_threshold

    # Compute dynamic task complexity & uncertainty U_t in [0, 1]
    prior = STAGE_COMPLEXITY_PRIORS.get(stage, 0.4)
    size_factor = min(0.18, (prompt_chars / 6000.0) * 0.12 + (num_requirements / 15.0) * 0.06)
    retry_factor = min(0.35, retry_iteration * 0.18)
    uncertainty_factor = max(0.0, (0.85 - prev_confidence) * 0.50)
    sec_factor = security_risk * 0.35

    u_t = min(1.0, prior + size_factor + retry_factor + uncertainty_factor + sec_factor)

    # Remaining budget ratio
    remaining = max(0.0, budget_usd - spent_usd)
    budget_ratio = remaining / max(0.01, budget_usd)

    tier = "fast"
    escalated = False
    throttled = False
    reasons = [f"U_t={u_t:.2f} (threshold={threshold:.2f})"]

    eff_profile = "economy" if settings.low_cost_mode else (quality_profile or settings.quality_profile or "balanced")

    if eff_profile == "economy":
        if retry_iteration >= 2 or security_risk >= 0.65:
            tier = "strong"
            escalated = True
            reasons.append("economy mode escalated after persistent failure / high security risk")
        else:
            tier = "fast"
            reasons.append("economy routing (fast tier minimizes token spend)")
    elif eff_profile == "high_quality":
        tier = "strong"
        escalated = True
        reasons.append("high-quality pro profile uses frontier tier across SDLC")
    elif retry_iteration >= 1:
        tier = "strong"
        escalated = True
        reasons.append(f"repair retry #{retry_iteration}")
    elif security_risk >= 0.35:
        tier = "strong"
        escalated = True
        reasons.append(f"elevated security risk={security_risk:.2f}")
    elif stage in {"architecture", "code_generation", "debugging"}:
        # Balanced production default: use strong model on high-impact design/code/repair stages
        # while keeping requirements/tests/review cost-efficient!
        tier = "strong"
        escalated = True
        reasons.append(f"production quality routing: strong tier for {stage}")
    elif u_t >= threshold:
        tier = "strong"
        escalated = True
        reasons.append("complexity exceeded escalation threshold")
    elif u_t >= 0.38:
        tier = "balanced"
        reasons.append("mid-tier balanced routing")
    else:
        tier = "fast"
        reasons.append("low-risk structured step routed to fast tier")

    # Hard budget cap graceful degradation
    if tier == "strong" and budget_ratio < 0.18:
        tier = "fast"
        throttled = True
        escalated = False
        reasons.append(f"budget guard triggered ({budget_ratio*100:.0f}% remaining)")

    model = get_model_for_tier(tier)
    return RoutingDecision(
        stage=stage,
        tier=tier,
        model=model,
        complexity_score=u_t,
        rationale="; ".join(reasons),
        budget_throttled=throttled,
        escalated=escalated,
    )


def compute_hitl_risk(
    confidence: float,
    security_risk: float,
    drift_score: float,
    loop_pressure: float,
    threshold: Optional[float] = None,
) -> Dict[str, Any]:
    """Compute composite Uncertainty/Risk-Gated HITL Intervention Score R_t.

    R_t = 0.30*(1 - C_t) + 0.30*S_t + 0.20*D_t + 0.20*L_t
    """
    w_conf, w_sec, w_drift, w_loop = 0.30, 0.30, 0.20, 0.20
    c_inv = max(0.0, min(1.0, 1.0 - confidence))
    s_t = max(0.0, min(1.0, security_risk))
    d_t = max(0.0, min(1.0, drift_score))
    l_t = max(0.0, min(1.0, loop_pressure))

    r_t = round(w_conf * c_inv + w_sec * s_t + w_drift * d_t + w_loop * l_t, 3)
    thresh = threshold if threshold is not None else settings.default_hitl_threshold

    trigger_reasons = []
    if c_inv >= 0.35:
        trigger_reasons.append(f"low agent confidence ({confidence:.2f})")
    if s_t >= 0.30:
        trigger_reasons.append(f"security/injection risk ({s_t:.2f})")
    if d_t >= 0.35:
        trigger_reasons.append(f"requirement drift ({d_t:.2f})")
    if l_t >= 0.45:
        trigger_reasons.append(f"repair loop pressure ({l_t:.2f})")

    return {
        "risk_score": r_t,
        "threshold": thresh,
        "should_pause": r_t >= thresh,
        "components": {
            "uncertainty_term": round(w_conf * c_inv, 3),
            "security_term": round(w_sec * s_t, 3),
            "drift_term": round(w_drift * d_t, 3),
            "loop_term": round(w_loop * l_t, 3),
        },
        "reasons": trigger_reasons or [f"composite risk {r_t:.2f} >= {thresh:.2f}"] if r_t >= thresh else [],
    }
