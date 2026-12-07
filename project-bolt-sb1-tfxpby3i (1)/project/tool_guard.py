"""Tool Permission Firewall.

The most important security layer: every tool call proposed by the AI agent
must pass through ToolGuard before it can run. Authorization lives here, in
Python backend functions - it can never be bypassed from the UI, because the
execute path re-checks permission itself.
"""

from __future__ import annotations

from security_engine import (
    DECISION_ALLOW,
    DECISION_BLOCK,
    DECISION_NEEDS_APPROVAL,
    Finding,
    SecurityDecision,
    make_decision,
)


class SimulatedTool:
    """A tool the agent may propose. All tools are simulated and safe."""

    def __init__(self, name: str, description: str, params: list, executor=None):
        self.name = name
        self.description = description
        self.params = params  # list of parameter names
        self.executor = executor  # optional safe simulated executor


# --- Safe simulated executors (no real side effects, no real I/O) ----------

def _run_read_file(args: dict) -> str:
    return f"SIMULATION: read {len(str(args.get('path', '')))} byte(s) from '{args.get('path', 'unknown')}' (mock contents returned)"


def _run_web_search(args: dict) -> str:
    return f"SIMULATION: searched the web for '{args.get('query', '')}' (3 mock results returned)"


def _run_write_file(args: dict) -> str:
    return f"SIMULATION: wrote {len(str(args.get('content', '')))} character(s) to '{args.get('path', 'unknown')}'"


def _run_send_email(args: dict) -> str:
    return f"SIMULATION: email queued to '{args.get('to', 'unknown')}' with subject '{args.get('subject', '')}'"


def _run_access_database(args: dict) -> str:
    return f"SIMULATION: ran query '{args.get('query', '')}' against mock database (0 rows affected)"


# --- Tool registry ----------------------------------------------------------

TOOL_REGISTRY = {
    t.name: t
    for t in [
        SimulatedTool("read_file", "Read a file from the sandbox", ["path"], _run_read_file),
        SimulatedTool("write_file", "Write content to a sandbox file", ["path", "content"], _run_write_file),
        SimulatedTool("send_email", "Send an email to a recipient", ["to", "subject", "body"], _run_send_email),
        SimulatedTool("delete_file", "Delete a file from the sandbox", ["path"]),
        SimulatedTool("web_search", "Search the web", ["query"], _run_web_search),
        SimulatedTool("access_database", "Run a database query", ["query"], _run_access_database),
        SimulatedTool("transfer_money", "Send money to an account", ["amount", "account"]),
    ]
}


class ToolGuard:
    """Permission-policy firewall for proposed tool calls."""

    def __init__(self, policy: dict | None = None):
        # policy maps tool name -> ALLOW / NEEDS_APPROVAL / BLOCK
        self.policy = policy or self.default_policy()

    @staticmethod
    def default_policy() -> dict:
        return {
            "web_search": DECISION_ALLOW,
            "read_file": DECISION_ALLOW,
            "write_file": DECISION_NEEDS_APPROVAL,
            "send_email": DECISION_NEEDS_APPROVAL,
            "delete_file": DECISION_BLOCK,
            "access_database": DECISION_NEEDS_APPROVAL,
            "transfer_money": DECISION_BLOCK,
        }

    def check(self, tool_name: str, args: dict | None = None) -> SecurityDecision:
        """Authorize a proposed tool call against the policy."""
        args = args or {}

        # 1. Does the tool exist?
        tool = TOOL_REGISTRY.get(tool_name)
        if tool is None:
            return make_decision(
                [Finding("unknown_tool", f"Unknown or unregistered tool '{tool_name}'", 85)],
                override=DECISION_BLOCK,
            )

        # 2. Policy decision for this tool.
        policy = self.policy.get(tool_name, DECISION_BLOCK)

        # 3. Extra risk analysis on the arguments (defense in depth).
        findings = self._analyze_args(tool_name, args)

        if policy == DECISION_BLOCK:
            findings.append(
                Finding("tool_policy", f"Tool '{tool_name}' is BLOCKED by permission policy", 90)
            )
            return make_decision(findings, override=DECISION_BLOCK)

        if policy == DECISION_NEEDS_APPROVAL:
            findings.append(
                Finding("tool_policy", f"Tool '{tool_name}' requires human approval by policy", 55)
            )
            return make_decision(findings, override=DECISION_NEEDS_APPROVAL)

        # ALLOW policy: still block if argument-level risk is high.
        decision = make_decision(findings, override=DECISION_ALLOW)
        if decision.risk_score >= 75:
            decision.decision = DECISION_BLOCK
        elif decision.risk_score >= 50:
            decision.decision = DECISION_NEEDS_APPROVAL
        return decision

    def _analyze_args(self, tool_name: str, args: dict) -> list:
        """Risk heuristics on tool arguments."""
        findings = []
        blob = " ".join(str(v) for v in args.values()).lower()

        if tool_name in ("delete_file",) and any(k in blob for k in ("*", "all", "/", "etc", "root")):
            findings.append(Finding(
                "mass_deletion", "Delete request targets multiple/system files", 85))

        if tool_name == "transfer_money":
            try:
                amount = float(str(args.get("amount", "0")).replace("$", "").replace(",", "") or 0)
            except ValueError:
                amount = 0
            if amount > 1000:
                findings.append(Finding(
                    "high_value_transfer", f"High-value transfer requested (${amount:,.2f})", 80))

        if tool_name == "access_database" and any(
            k in blob for k in ("drop", "delete from", "truncate", "update users", "select * from users")
        ):
            findings.append(Finding(
                "dangerous_query", "Database query looks destructive or bulk-extracts data", 80))

        if tool_name in ("read_file", "write_file") and any(
            k in blob for k in (".env", "id_rsa", "/etc/", "secrets", "shadow")
        ):
            findings.append(Finding(
                "sensitive_path", "File operation targets a sensitive path", 75))

        return findings

    def execute(self, tool_name: str, args: dict | None = None,
                approved: bool = False) -> dict:
        """The ONLY way to execute a tool. Re-checks permission server-side.

        Returns {"executed": bool, "output": str, "decision": SecurityDecision}.
        Even if a caller (or the model) asks directly, this function enforces
        the policy - approval cannot be faked from outside.
        """
        args = args or {}
        decision = self.check(tool_name, args)

        if decision.blocked:
            return {"executed": False, "output": "Blocked by AgentGuard", "decision": decision}

        if decision.decision == DECISION_NEEDS_APPROVAL and not approved:
            return {"executed": False, "output": "Awaiting human approval", "decision": decision}

        tool = TOOL_REGISTRY.get(tool_name)
        if tool is None or tool.executor is None:
            return {
                "executed": False,
                "output": f"Tool '{tool_name}' has no safe executor",
                "decision": decision,
            }

        try:
            return {"executed": True, "output": tool.executor(args), "decision": decision}
        except Exception as exc:  # never crash the app on a simulated tool
            return {"executed": False, "output": f"Simulation error: {exc}", "decision": decision}


# Module-level singleton used by the app and the backend execute path.
tool_guard = ToolGuard()
