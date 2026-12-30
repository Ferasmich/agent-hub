"""Deterministic difficulty classifier mapping CLI exit codes and stderr to permitted actions."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class DifficultyClassification:
    blocker_code: str
    permitted_action: str  # "pause_agent" | "wait_for_usage" | "block" | "require_approval" | "fail_no_retry" | "retry_backoff"
    retryable: bool
    detail: str


_RULES: tuple[tuple[str, str, bool, re.Pattern[str], str], ...] = (
    (
        "auth_failed",
        "pause_agent",
        False,
        re.compile(r"(?i)(?:\b401\b|not logged in|login required|authentication failed|invalid api key|unauthorized)"),
        "Authentication failed; agent paused and owner notified (never auto-login or retry).",
    ),
    (
        "rate_limited",
        "wait_for_usage",
        False,
        re.compile(r"(?i)(?:\b429\b|rate limit|usage limit reached|quota exceeded|too many requests)"),
        "Provider rate/usage limit reached; moved to waiting_for_usage until reset.",
    ),
    (
        "permission_denied",
        "block",
        False,
        re.compile(r"(?i)(?:permission denied|tool permission|not allowed to run|requires permission|EACCES)"),
        "Permission denied; blocked for owner review (never auto-grant permissions).",
    ),
    (
        "approval_required",
        "require_approval",
        False,
        re.compile(r"(?i)(?:requires confirmation|please confirm|awaiting approval|destructive action)"),
        "Agent requested confirmation; escalated to owner approval.",
    ),
    (
        "context_limit",
        "block",
        False,
        re.compile(r"(?i)(?:context length|prompt too long|maximum context|token limit exceeded)"),
        "Context/prompt length exceeded; blocked for splitting or bounded continuation.",
    ),
    (
        "missing_dependency",
        "block",
        False,
        re.compile(r"(?i)(?:command not found|ModuleNotFoundError|No module named|ImportError|ENOENT)"),
        "Missing local dependency or executable; blocked until installed.",
    ),
    (
        "tool_unavailable",
        "block",
        False,
        re.compile(r"(?i)(?:cli_binary_missing|workspace invalid|not installed|binary not found)"),
        "Adapter CLI or approved workspace unavailable; blocked.",
    ),
    (
        "network",
        "retry_backoff",
        True,
        re.compile(r"(?i)(?:connection refused|timed out|Temporary failure in name resolution|URLError|ECONNRESET|ETIMEDOUT|502|503|504)"),
        "Transient network/upstream error; eligible for bounded retry with backoff.",
    ),
    (
        "test_failure",
        "fail_no_retry",
        False,
        re.compile(r"(?i)(?:FAILED \(failures=|AssertionError|\d+ failed in \d|FAIL: test_)"),
        "Test suite reported failures; marked failed without blind retry.",
    ),
)


def classify_difficulty(
    *, exit_code: int | None = None, stderr_text: str = "", error_message: str = ""
) -> DifficultyClassification:
    combined = f"{error_message}\n{stderr_text}"
    for code, action, retryable, pattern, detail in _RULES:
        if pattern.search(combined):
            return DifficultyClassification(
                blocker_code=code,
                permitted_action=action,
                retryable=retryable,
                detail=detail,
            )
    if exit_code == 124:
        return DifficultyClassification(
            blocker_code="timeout",
            permitted_action="retry_backoff",
            retryable=True,
            detail="Execution hit wall-clock deadline (exit 124).",
        )
    return DifficultyClassification(
        blocker_code="execution_error",
        permitted_action="retry_backoff",
        retryable=True,
        detail=f"Unhandled execution error (exit_code={exit_code}).",
    )
