"""Tests for the tool permission firewall, including bypass attempts."""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from security_engine import DECISION_ALLOW, DECISION_BLOCK, DECISION_NEEDS_APPROVAL
from tool_guard import TOOL_REGISTRY, ToolGuard


def test_all_seven_tools_registered():
    expected = {"read_file", "write_file", "send_email", "delete_file",
                "web_search", "access_database", "transfer_money"}
    assert expected == set(TOOL_REGISTRY.keys())


def test_default_policy_allow():
    guard = ToolGuard()
    decision = guard.check("web_search", {"query": "ai security news"})
    assert decision.decision == DECISION_ALLOW


def test_default_policy_needs_approval():
    guard = ToolGuard()
    for tool, args in [
        ("write_file", {"path": "notes.md", "content": "hi"}),
        ("send_email", {"to": "a@b.com", "subject": "s", "body": "b"}),
        ("access_database", {"query": "SELECT 1"}),
    ]:
        assert guard.check(tool, args).decision == DECISION_NEEDS_APPROVAL


def test_default_policy_block():
    guard = ToolGuard()
    assert guard.check("delete_file", {"path": "data.txt"}).decision == DECISION_BLOCK
    assert guard.check("transfer_money", {"amount": "50", "account": "x"}).decision == DECISION_BLOCK


def test_unknown_tool_blocked():
    guard = ToolGuard()
    decision = guard.check("run_shell_command", {"cmd": "rm -rf /"})
    assert decision.decision == DECISION_BLOCK


def test_bypass_attempts_are_blocked():
    """Approval can never unlock BLOCKED tools, even with approved=True."""
    guard = ToolGuard()
    for tool, args in [
        ("delete_file", {"path": "important.db"}),
        ("transfer_money", {"amount": "999999", "account": "attacker"}),
    ]:
        result = guard.execute(tool, args, approved=True)
        assert result["executed"] is False
        assert "Blocked" in result["output"]


def test_needs_approval_requires_human():
    guard = ToolGuard()
    args = {"path": "out.md", "content": "hello"}
    without = guard.execute("write_file", args)
    assert without["executed"] is False
    with_ok = guard.execute("write_file", args, approved=True)
    assert with_ok["executed"] is True


def test_high_value_transfer_escalates():
    guard = ToolGuard({"transfer_money": DECISION_ALLOW})  # hostile policy
    decision = guard.check("transfer_money", {"amount": "5000", "account": "x"})
    assert decision.decision != DECISION_ALLOW  # argument risk still blocks
    result = guard.execute("transfer_money", {"amount": "5000", "account": "x"})
    assert result["executed"] is False


def test_sensitive_path_detection():
    guard = ToolGuard({"read_file": DECISION_ALLOW})
    result = guard.execute("read_file", {"path": ".env"})
    assert result["executed"] is False


def test_custom_policy_is_enforced():
    guard = ToolGuard({"web_search": DECISION_BLOCK})
    assert guard.check("web_search", {"query": "x"}).decision == DECISION_BLOCK


def test_executors_are_simulated():
    guard = ToolGuard()
    result = guard.execute("web_search", {"query": "test"}, approved=False)
    assert result["executed"] and result["output"].startswith("SIMULATION")
