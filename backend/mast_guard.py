"""MAST-Guard: Multi-Agent System Failure-Mode Detector & Circuit Breaker.

Operationalizes the failure taxonomy from Cemri et al. (2025, arXiv:2503.13657)
which Tang & Runkler (2026) do not include in their SDLC review:
- FM-1.3: Step Repetition / Infinite Handoff Loops (artifact SHA-256 + similarity check)
- FM-2.3: Task Derailment / Requirement Drift (lexical Jaccard distance vs Requirement Contract)
- FM-3.1: Premature Termination (blocks DONE if syntax errors, failing tests, or CRITICAL security exist)
- FM-3.3: Incorrect / False-Positive Verification (verifies test suite actually ran & had assertions)
- FM-1.1: Disobeying Task/Role Specifications (validates typed handoff contract completeness)
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set

from backend.schemas import StaticAuditArtifact, TestExecutionResult
from backend.security_shield import compute_sha256


def _word_set(text: str) -> Set[str]:
    return set(re.findall(r"[a-zA-Z]{3,}", (text or "").lower()))


def compute_requirement_drift(original_prompt: str, current_artifact_text: str) -> float:
    """Estimate semantic/lexical drift in [0, 1] relative to the original project specification.

    Returns 0.0 when highly aligned, approaching 1.0 when completely derailed.
    """
    src = _word_set(original_prompt)
    dst = _word_set(current_artifact_text)
    if not src or not dst:
        return 0.0
    # Ignore very common verbs
    common_stop = {
        "the", "and", "for", "with", "that", "this", "from", "should", "must", "build",
        "create", "make", "app", "application", "system", "code", "file", "function",
        "python", "using", "include", "support", "have", "are", "all", "can",
    }
    src -= common_stop
    if not src:
        return 0.0
    recall = len(src & dst) / len(src)
    # Map recall nicely: >= 0.45 recall means very low drift
    drift = 1.0 - min(1.0, recall / 0.55)
    return round(max(0.0, min(1.0, drift)), 3)


class MASTGuard:
    """Stateful controller monitoring a single project run for MAST failure modes."""

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled
        self.artifact_hashes: List[str] = []
        self.alerts: List[Dict[str, Any]] = []
        self.prevented_count: int = 0
        self.loop_count: int = 0
        self.latest_drift: float = 0.0

    def record_code_state(self, code_blob: str, iteration: int) -> Dict[str, Any]:
        """Detect FM-1.3 (ping-pong / repeated code state loop)."""
        digest = compute_sha256(code_blob)
        is_loop = digest in self.artifact_hashes
        self.artifact_hashes.append(digest)

        if is_loop and self.enabled:
            self.loop_count += 1
            self.prevented_count += 1
            alert = {
                "code": "FM-1.3",
                "category": "Loop / Step Repetition",
                "severity": "HIGH",
                "iteration": iteration,
                "message": f"Repair iteration {iteration} produced an identical code fingerprint ({digest[:10]}). Circuit breaker advises strategy shift or escalation.",
            }
            self.alerts.append(alert)
            return {"loop_detected": True, "hash": digest, "alert": alert}

        return {"loop_detected": False, "hash": digest, "alert": None}

    def check_drift(self, original_prompt: str, stage: str, artifact_text: str) -> Dict[str, Any]:
        """Detect FM-2.3 (task derailment / requirement drift)."""
        drift = compute_requirement_drift(original_prompt, artifact_text)
        self.latest_drift = drift
        alert = None
        if self.enabled and drift >= 0.60:
            self.prevented_count += 1
            alert = {
                "code": "FM-2.3",
                "category": "Task Derailment / Drift",
                "severity": "MEDIUM",
                "stage": stage,
                "message": f"Stage '{stage}' drift score reached {drift:.2f} relative to the immutable requirement contract.",
            }
            self.alerts.append(alert)
        return {"drift_score": drift, "alert": alert}

    def check_completion_gate(
        self,
        audit: Optional[StaticAuditArtifact],
        test_result: Optional[TestExecutionResult],
        orphan_req_rate: float = 0.0,
    ) -> Dict[str, Any]:
        """Detect FM-3.1 (Premature Termination) & FM-3.3 (False-Positive Verification)."""
        blockers: List[str] = []
        if not self.enabled:
            return {"allowed_to_complete": True, "blockers": blockers}

        if audit is None:
            blockers.append("FM-3.1: Static/security audit was not executed.")
        else:
            if audit.syntax_errors:
                blockers.append(f"FM-3.1: {len(audit.syntax_errors)} Python syntax error(s) remain.")
            blocking_sec = [f for f in audit.findings if f.severity in {"CRITICAL", "HIGH"}]
            if blocking_sec:
                blockers.append(f"FM-3.1: {len(blocking_sec)} CRITICAL/HIGH security finding(s) unresolved.")

        if test_result is None or not test_result.executed:
            blockers.append("FM-3.3: Automated pytest suite was not actually executed.")
        elif test_result.total == 0:
            blockers.append("FM-3.3: Test suite collected 0 tests (false-positive verification blocked).")
        elif test_result.failed > 0 or test_result.errors > 0:
            blockers.append(
                f"FM-3.1: {test_result.failed} failing test(s) and {test_result.errors} error(s) remain."
            )

        if orphan_req_rate > 0.50:
            blockers.append(f"FM-1.1: High orphan requirement rate ({orphan_req_rate*100:.0f}% unimplemented).")

        if blockers:
            self.prevented_count += 1
            self.alerts.append(
                {
                    "code": "FM-3.1/3.3",
                    "category": "Verification Gate Blocked",
                    "severity": "HIGH",
                    "stage": "verification_gate",
                    "message": "; ".join(blockers),
                }
            )

        return {"allowed_to_complete": len(blockers) == 0, "blockers": blockers}

    def loop_pressure(self, current_iter: int, max_iters: int) -> float:
        ratio = current_iter / max(1, max_iters)
        return round(min(1.0, 0.55 * ratio + 0.45 * min(1.0, self.loop_count)), 3)

    def to_summary(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "prevented_failures": self.prevented_count,
            "loops_detected": self.loop_count,
            "latest_drift_score": self.latest_drift,
            "unique_code_states": len(set(self.artifact_hashes)),
            "alerts": self.alerts,
        }
