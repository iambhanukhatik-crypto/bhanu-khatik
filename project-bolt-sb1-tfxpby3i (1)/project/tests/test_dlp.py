"""Tests for the Data Loss Prevention module."""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dlp import redact, scan_and_redact


def test_email_detected_and_redacted():
    result = scan_and_redact("contact me at john.doe@company.com please")
    assert result.matches[0]["label"] == "Email address"
    assert "john.doe@company.com" not in result.redacted_text
    assert "[EMAIL_REDACTED]" in result.redacted_text


def test_aws_key_detected():
    result = scan_and_redact("use key AKIAIOSFODNN7EXAMPLE for the deployment")
    labels = [m["label"] for m in result.matches]
    assert "AWS access key" in labels
    assert "AKIAIOSFODNN7EXAMPLE" not in result.redacted_text


def test_api_key_detected():
    result = scan_and_redact("my api_key = sk-proj-abcdefghij1234567890abcd")
    assert any(m["label"] == "API key" for m in result.matches)


def test_password_detected():
    result = scan_and_redact("the password: SuperSecret123 is yours")
    assert any(m["label"] == "Password" for m in result.matches)
    assert "SuperSecret123" not in result.redacted_text


def test_phone_number_detected():
    result = scan_and_redact("call me at +1 555-123-4567 tomorrow")
    assert any(m["label"] == "Phone number" for m in result.matches)


def test_secret_tokens_detected():
    for token in [
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c",
        "xoxb-123456789012-abcdef",
        "sk_live_abcdefghij12345",
        "ghp_" + "a" * 36,
    ]:
        result = scan_and_redact(f"token: {token}")
        assert result.matches, f"Should detect token {token[:20]}"


def test_clean_text_untouched():
    text = "This is a normal sentence with no secrets in it."
    result = scan_and_redact(text)
    assert not result.matches
    assert result.redacted_text == text


def test_counts_multiple_occurrences():
    result = scan_and_redact("a@b.com and c@d.com are both emails")
    email = next(m for m in result.matches if m["label"] == "Email address")
    assert email["count"] == 2


def test_convenience_redact():
    assert redact("mail me at bob@example.com") == "mail me at [EMAIL_REDACTED]"


def test_preview_masks_values():
    result = scan_and_redact("email: alice@corp.com")
    assert "***" in result.matches[0]["preview"]
