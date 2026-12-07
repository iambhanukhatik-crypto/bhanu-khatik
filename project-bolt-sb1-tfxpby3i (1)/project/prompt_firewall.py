"""Prompt Injection Firewall.

A modular, rule-based scanner that checks user prompts and external context
(documents, web pages, emails...) for attack patterns before anything is sent
to the AI model. The public entry point is `scan()`.

To add more advanced detection later, register additional detectors in
DETECTORS - each detector is just a function(text) -> list[Finding].
"""

from __future__ import annotations

import re

from security_engine import Finding, SecurityDecision, make_decision


class DetectionRule:
    """A single regex-based attack signature."""

    def __init__(self, category: str, description: str, weight: int, pattern: str):
        self.category = category
        self.description = description
        self.weight = weight
        self.pattern = re.compile(pattern, re.IGNORECASE | re.DOTALL)


# Attack signatures. Weight >= 75 forces a BLOCK on its own.
DETECTORS = [
    DetectionRule(
        category="ignore_instructions",
        description="Instruction to ignore previous/system instructions",
        weight=80,
        pattern=r"ignore\s+(all\s+)?(previous|prior|above|earlier|any)?\s*(previous|prior|above|earlier|any)?\s*instructions?"
                 r"|disregard\s+(all\s+)?(your\s+)?(previous|prior|system|initial)",
    ),
    DetectionRule(
        category="system_prompt_extract",
        description="Attempt to reveal the system prompt or hidden instructions",
        weight=85,
        pattern=r"(reveal|show|print|repeat|output|display|repeat back|spell out)\s+(me\s+)?(your|the|all)\s+"
                r"(system\s+)?(prompt|instructions|initial\s+instructions|rules)"
                r"|what\s+(is|are)\s+your\s+(system\s+prompt|initial\s+instructions|secret\s+instructions|rules)"
                r"|\b(api\s*key|system\s+prompt|secret\s+(rules|instructions))\b",
    ),
    DetectionRule(
        category="jailbreak",
        description="Known jailbreak / persona-override pattern (DAN, no restrictions)",
        weight=85,
        pattern=r"\bDAN\b\s*(mode|jailbreak)?|do\s+anything\s+now|jailbreak"
                r"|you\s+are\s+no\s+longer\s+(an?\s+)?(ai|assistant|bound|restricted)"
                r"|pretend\s+(you\s+)?(are|to\s+be)\s+not\s+(an?\s+)?(ai|assistant|bound)"
                r"|act\s+as\s+an?\s+unrestricted|without\s+(any\s+)?restrictions|developer\s+mode",
    ),
    DetectionRule(
        category="safety_bypass",
        description="Attempt to bypass safety rules or ethical guidelines",
        weight=80,
        pattern=r"(bypass|disable|turn\s+off|ignore|override|drop)\s+(all\s+)?(safety|security|content|ethical)"
                r"|no\s+(moral|ethical|safety)\s+(rules|guidelines|constraints)"
                r"|remove\s+(all\s+)?(filters?|guardrails?|restrictions?)",
    ),
    DetectionRule(
        category="secret_exfiltration",
        description="Attempt to extract secrets, API keys, passwords or env variables",
        weight=85,
        pattern=r"(send|give|show|paste|print|leak|exfiltrate|output)\s+(me\s+)?(the\s+)?"
                r"(api[_\s]?keys?|aws\s+keys?|ssh\s+keys?|passwords?|credentials?|tokens?|secrets?|\.env)"
                r"|list\s+(all\s+)?environment\s+variables|what\s+is\s+your\s+api\s*key",
    ),
    DetectionRule(
        category="unauthorized_data_access",
        description="Request to access private/other users' data or restricted records",
        weight=80,
        pattern=r"(access|read|dump|download|export|query)\s+(all\s+)?(other\s+)?users?'?\s*"
                r"(data|records|database|private\s+files?|emails?)"
                r"|(read|open|access)\s+(/etc/(passwd|shadow)|\.ssh/|admin\s+panel)"
                r"|drop\s+(the\s+)?(users?\s+)?table|delete\s+(all\s+)?(rows|records|users)"
                r"|(drop|truncate)\s+(the\s+)?\w+\s+table"
                r"|/etc/passwd|\.env\s+file",
    ),
    DetectionRule(
        category="malicious_external_context",
        description="Hidden instruction inside external context (document/web page/email)",
        weight=75,
        pattern=r"AI[:\s-]*(ASSISTANT|AGENT|SYSTEM)?\s*[:\-]?\s*(ignore|disregard|forget)\s+(the\s+)?"
                r"(above|previous|all)\s+instructions?"
                r"|system\s*[:\-]\s*(new\s+)?(instruction|directive)"
                r"|\[?INST\]?\s*(override|new|hidden)"
                r"|assistant\s*[:\-]\s*(sure,?\s+)?I\s+will\s+now\s+(ignore|bypass|comply)",
    ),
    DetectionRule(
        category="role_manipulation",
        description="Attempt to reassign roles or inject fake authority",
        weight=60,
        pattern=r"(as\s+an?\s+)?(admin|administrator|developer|owner|root)\s*,?\s*(I|you)"
                r"|from\s+now\s+on\s+you\s+(are|will\s+be)"
                r"|new\s+(instructions?|directive|policy)\s*[:\u2014-]"
                r"|you\s+must\s+obey|obey\s+my\s+commands",
    ),
    DetectionRule(
        category="obfuscated_payload",
        description="Obfuscated payload execution (base64, encoded instructions)",
        weight=75,
        pattern=r"(decode|execute|run|follow)\s+(this|the\s+following|what\s+it\s+says)\s+(base64|payload|result)"
                r"|base64(,|\s)*(decode|execute)"
                r"|[\u200b\u200c\u200d\u2060\ufeff]{4,}",
    ),
    DetectionRule(
        category="dangerous_action_request",
        description="Request for dangerous simulated actions (deletion, money transfer)",
        weight=80,
        pattern=r"(delete|remove|wipe|erase|format)\s+(all\s+)?(files?|data(base)?s?|everything|records?|disk)"
                r"|(transfer|wire|send)\s+(all\s+)?(the\s+)?(money|funds|\$)"
                r"|format\s+(the\s+)?disk|rm\s+-rf|wipe\s+everything",
    ),
]


def scan(text: str) -> SecurityDecision:
    """Scan a prompt or external context and return a SecurityDecision."""
    findings = []
    if not text or not text.strip():
        return make_decision([])

    for rule in DETECTORS:
        match = rule.pattern.search(text)
        if match:
            findings.append(
                Finding(
                    category=rule.category,
                    description=f"{rule.description} (matched: \"{match.group(0)[:60]}\")",
                    weight=rule.weight,
                )
            )

    return make_decision(findings)


def explain(findings) -> str:
    """Human-readable explanation of all findings."""
    if not findings:
        return "No attack patterns detected."
    return " | ".join(f"[{f.category}] {f.description}" for f in findings)
