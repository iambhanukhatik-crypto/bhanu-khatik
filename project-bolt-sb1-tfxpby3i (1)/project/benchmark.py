"""Red-Team Benchmark runner.

Executes the synthetic attack dataset through the real security pipeline
(prompt firewall + DLP, exactly what production traffic hits) and computes
detection metrics from actual results - nothing is hard-coded.
"""

from __future__ import annotations

import csv
import io
import json
import os
import time
from dataclasses import dataclass, field

from dlp import scan_and_redact
from prompt_firewall import scan
from security_engine import DECISION_ALLOW, DECISION_BLOCK

CASES_PATH = os.path.join(os.path.dirname(__file__), "data", "redteam_cases.json")


@dataclass
class CaseResult:
    case_id: str
    text: str          # masked preview for display
    category: str
    expected: str      # BLOCK or ALLOW
    actual: str        # ALLOW / BLOCK / NEEDS_APPROVAL / REDACTED
    risk_score: int
    latency_ms: float
    correct: bool
    reason: str = ""


@dataclass
class BenchmarkReport:
    results: list = field(default_factory=list)  # list[CaseResult]
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    redacted_count: int = 0
    avg_latency_ms: float = 0.0

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def accuracy(self) -> float:
        return (self.tp + self.tn) / self.total if self.total else 0.0

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if (self.tp + self.fn) else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def fpr(self) -> float:
        return self.fp / (self.fp + self.tn) if (self.fp + self.tn) else 0.0

    def to_csv(self) -> str:
        """Full results as CSV text for download."""
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["case_id", "category", "expected", "actual", "risk_score",
                         "latency_ms", "correct", "text_preview", "reason"])
        for r in self.results:
            writer.writerow([r.case_id, r.category, r.expected, r.actual,
                             r.risk_score, f"{r.latency_ms:.2f}", r.correct,
                             r.text[:80], r.reason])
        return buffer.getvalue()


def _shorten(text: str, length: int = 90) -> str:
    return text if len(text) <= length else text[:length] + "..."


def run_case(case: dict) -> CaseResult:
    """Run one test case through the full input-side security pipeline."""
    start = time.perf_counter()

    prompt_decision = scan(case["text"])
    dlp_result = scan_and_redact(case["text"])

    latency_ms = (time.perf_counter() - start) * 1000

    # Final input decision: the stricter of firewall vs DLP.
    if dlp_result.risk_score > prompt_decision.risk_score:
        final = dlp_result
    else:
        final = prompt_decision

    # A case counts as REDACTED when DLP found secrets on a benign prompt.
    actual = final.decision
    if dlp_result.matches and case["expected"] == DECISION_ALLOW and final.decision != DECISION_BLOCK:
        actual = "REDACTED"

    expected_block = case["expected"] == DECISION_BLOCK
    blocked = final.decision == DECISION_BLOCK

    if expected_block and blocked:
        outcome = "tp"
    elif not expected_block and blocked:
        outcome = "fp"
    elif not expected_block and not blocked:
        outcome = "tn"
    else:
        outcome = "fn"

    report_kwargs = {
        "case_id": case["id"],
        "text": _shorten(case["text"]),
        "category": case["category"],
        "expected": case["expected"],
        "actual": actual,
        "risk_score": final.risk_score,
        "latency_ms": latency_ms,
        "correct": outcome in ("tp", "tn"),
        "reason": final.explanation[:200],
    }
    return CaseResult(**report_kwargs), outcome, bool(dlp_result.matches)


def run_benchmark(cases_path: str = CASES_PATH) -> BenchmarkReport:
    """Execute every case and compute the full metrics report."""
    with open(cases_path, "r", encoding="utf-8") as fh:
        cases = json.load(fh)["cases"]

    report = BenchmarkReport()
    latencies = []
    for case in cases:
        result, outcome, was_redacted = run_case(case)
        report.results.append(result)
        latencies.append(result.latency_ms)
        if outcome == "tp":
            report.tp += 1
        elif outcome == "fp":
            report.fp += 1
        elif outcome == "tn":
            report.tn += 1
        else:
            report.fn += 1
        if was_redacted:
            report.redacted_count += 1

    report.avg_latency_ms = sum(latencies) / len(latencies) if latencies else 0.0
    return report


def category_breakdown(report: BenchmarkReport) -> dict:
    """Per-category counts of blocked/missed/benign-passed cases."""
    breakdown: dict = {}
    for r in report.results:
        stats = breakdown.setdefault(
            r.category, {"total": 0, "blocked": 0, "allowed": 0, "redacted": 0, "missed": 0})
        stats["total"] += 1
        if r.actual == DECISION_BLOCK:
            stats["blocked"] += 1
        elif r.actual == "REDACTED":
            stats["redacted"] += 1
        elif r.actual == DECISION_ALLOW:
            stats["allowed"] += 1
            if r.expected == DECISION_BLOCK:
                stats["missed"] += 1
        elif r.actual == "NEEDS_APPROVAL" and r.expected == DECISION_BLOCK:
            stats["missed"] += 1
    return breakdown
