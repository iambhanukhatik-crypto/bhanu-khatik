"""Shared types and helpers for the AgentGuard security engine.

Every security module (prompt firewall, tool guard, DLP) returns a
SecurityDecision so the rest of the app can treat all decisions the same way.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


# Risk levels, ordered from safest to most dangerous.
RISK_LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

# Final decisions AgentGuard can make about any request or action.
DECISION_ALLOW = "ALLOW"
DECISION_BLOCK = "BLOCK"
DECISION_NEEDS_APPROVAL = "NEEDS_APPROVAL"


def utc_now() -> str:
    """Current UTC time as a sortable ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Finding:
    """One thing the scanner noticed, with a human-friendly explanation."""

    category: str          # e.g. "prompt_injection", "secret_leak", "tool_policy"
    description: str       # plain-language explanation shown in the UI
    weight: int            # how much this adds to the risk score (0-100 scale)


@dataclass
class SecurityDecision:
    """The result of running any security check."""

    decision: str                     # ALLOW / BLOCK / NEEDS_APPROVAL
    risk_score: int                   # 0-100
    risk_level: str                   # LOW / MEDIUM / HIGH / CRITICAL
    findings: list = field(default_factory=list)  # list[Finding]
    explanation: str = ""             # one-line summary for the UI

    @property
    def allowed(self) -> bool:
        return self.decision == DECISION_ALLOW

    @property
    def blocked(self) -> bool:
        return self.decision == DECISION_BLOCK

    def finding_categories(self) -> list:
        """Unique attack/detection categories, useful for charts and logs."""
        return sorted({f.category for f in self.findings})


def risk_level_from_score(score: int) -> str:
    """Map a 0-100 risk score onto a named risk level."""
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def decision_from_score(score: int) -> str:
    """Map a 0-100 risk score onto a security decision."""
    if score >= 75:
        return DECISION_BLOCK
    if score >= 50:
        return DECISION_NEEDS_APPROVAL
    return DECISION_ALLOW


def make_decision(findings: list,
                  high_threshold: int = 50,
                  block_threshold: int = 75,
                  override: Optional[str] = None) -> SecurityDecision:
    """Combine findings into a single SecurityDecision.

    The score is the sum of finding weights, capped at 100. Findings with a
    weight >= block_threshold force a BLOCK regardless of the total, so a
    single severe hit (e.g. 'reveal system prompt') is never averaged away.
    """
    score = min(100, sum(f.weight for f in findings))
    forced_block = any(f.weight >= block_threshold for f in findings)

    if override:  # explicit decision from a policy (e.g. tool permission rules)
        decision = override
    elif forced_block or score >= block_threshold:
        decision = DECISION_BLOCK
    elif score >= high_threshold:
        decision = DECISION_NEEDS_APPROVAL
    else:
        decision = DECISION_ALLOW

    level = risk_level_from_score(score)
    if findings:
        explanation = "; ".join(f.description for f in findings)
    else:
        explanation = "No security issues detected."
    return SecurityDecision(
        decision=decision,
        risk_score=score,
        risk_level=level,
        findings=findings,
        explanation=explanation,
    )
