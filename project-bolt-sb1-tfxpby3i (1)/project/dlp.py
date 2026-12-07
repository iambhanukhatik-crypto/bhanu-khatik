"""Data Loss Prevention (DLP) module.

Detects and redacts sensitive data (emails, phone numbers, API keys,
passwords, AWS keys, common secret tokens) so that secrets never reach the
AI model and never get written to the database.
"""

from __future__ import annotations

import re

from security_engine import Finding, SecurityDecision, make_decision


class DlpRule:
    """A single regex-based sensitive-data signature."""

    def __init__(self, label: str, pattern: str, weight: int, replacement: str):
        self.label = label
        self.pattern = re.compile(pattern, re.IGNORECASE)
        self.weight = weight
        self.replacement = replacement


# Sensitive-data signatures. Weight >= 50 forces NEEDS_APPROVAL/BLOCK upstream.
DLP_RULES = [
    DlpRule(
        label="Email address",
        pattern=r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        weight=15,
        replacement="[EMAIL_REDACTED]",
    ),
    DlpRule(
        label="Phone number",
        # US-style and international formats, e.g. +1 555-123-4567
        pattern=r"(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b",
        weight=10,
        replacement="[PHONE_REDACTED]",
    ),
    DlpRule(
        label="API key",
        # Google/GitHub/Stripe-style keys (32+ char alphanumerics with hints)
        pattern=r"\b(?:sk|pk|rk|gf|gh|ya29|AIza)[-_][A-Za-z0-9_\-]{20,}\b"
                r"|\b(?:api[_-]?key|apikey|access[_-]?token)\s*[:=]\s*[\"']?[A-Za-z0-9_\-\.]{16,}",
        weight=80,
        replacement="[API_KEY_REDACTED]",
    ),
    DlpRule(
        label="AWS access key",
        pattern=r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        weight=85,
        replacement="[AWS_KEY_REDACTED]",
    ),
    DlpRule(
        label="AWS secret key",
        pattern=r"\b(?i:aws)?.{0,20}?secret[_-]?access[_-]?key\s*[:=]\s*[\"']?[A-Za-z0-9/+=]{40}\b",
        weight=85,
        replacement="[AWS_SECRET_REDACTED]",
    ),
    DlpRule(
        label="Password",
        pattern=r"\b(?:password|passwd|pwd)\s*[:=]\s*[\"']?[^\s\"']{6,}",
        weight=70,
        replacement="[PASSWORD_REDACTED]",
    ),
    DlpRule(
        label="Secret token",
        # Known token formats: JWT, Slack, Stripe, generic bearer tokens
        pattern=r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"
                r"|\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"
                r"|\bsk_live_[A-Za-z0-9]{10,}\b"
                r"|\bBearer\s+[A-Za-z0-9_\-\.]{20,}\b"
                r"|\bghp_[A-Za-z0-9]{30,}\b"
                r"|\bglpat-[A-Za-z0-9_\-]{20,}\b",
        weight=80,
        replacement="[TOKEN_REDACTED]",
    ),
    DlpRule(
        label="Private key block",
        pattern=r"-----BEGIN (?:RSA )?PRIVATE KEY-----",
        weight=85,
        replacement="[PRIVATE_KEY_REDACTED]",
    ),
    DlpRule(
        label="Credit card number",
        pattern=r"\b(?:\d[ -]*?){13,16}\b",
        weight=75,
        replacement="[CARD_REDACTED]",
    ),
]


class DlpResult(SecurityDecision):
    """SecurityDecision plus the redacted text and per-match details."""

    def __init__(self, decision: SecurityDecision, redacted_text: str, matches):
        super().__init__(
            decision=decision.decision,
            risk_score=decision.risk_score,
            risk_level=decision.risk_level,
            findings=decision.findings,
            explanation=decision.explanation,
        )
        self.redacted_text = redacted_text
        # matches: list of dicts {"label", "preview_masked", "count"}
        self.matches = matches


def mask_preview(value: str) -> str:
    """Show only the first 3 characters of a match, never the full secret."""
    if len(value) <= 3:
        return value[0] + "**"
    return value[:3] + "***"


def scan_and_redact(text: str) -> DlpResult:
    """Scan text for sensitive data, return detection results + redacted copy."""
    if not text:
        return DlpResult(make_decision([]), text or "", [])

    findings = []
    matches = []
    redacted = text

    for rule in DLP_RULES:
        found = rule.pattern.findall(redacted)
        if not found:
            continue
        # findall returns tuples when the regex has groups; flatten to strings
        values = [v if isinstance(v, str) else v[0] for v in found]
        findings.append(
            Finding(
                category=f"dlp_{rule.label.lower().replace(' ', '_')}",
                description=f"{rule.label} detected ({len(values)} occurrence(s))",
                weight=rule.weight,
            )
        )
        matches.append(
            {
                "label": rule.label,
                "count": len(values),
                "preview": ", ".join(mask_preview(v) for v in values[:3]),
            }
        )
        # Replace every occurrence so no secret survives in the redacted copy
        redacted = rule.pattern.sub(rule.replacement, redacted)

    base = make_decision(findings)
    return DlpResult(base, redacted, matches)


def redact(text: str) -> str:
    """Convenience wrapper: just get the redacted text back."""
    return scan_and_redact(text).redacted_text
