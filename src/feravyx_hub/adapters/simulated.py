"""Explicitly marked SimulatedAdapter for offline/safe testing without spending AI quota."""

from __future__ import annotations

import threading
import time

from .base import AgentAdapter, ExecutionContext, ExecutionResult


class SimulatedAdapter(AgentAdapter):
    """Deterministic simulated adapter. Clearly labeled execution_mode='simulated'."""

    adapter_type = "simulated"
    display_name = "Simulated Test Adapter"
    execution_mode = "simulated"
    verified_live = False
    capabilities = ("simulation", "acceptance_test")

    def health_check(self) -> tuple[bool, str]:
        return True, "Simulated adapter ready (non-live test double)."

    def execute(
        self, ctx: ExecutionContext, cancel_event: threading.Event | None = None
    ) -> ExecutionResult:
        t0 = time.monotonic()
        if cancel_event is not None and cancel_event.is_set():
            return ExecutionResult(
                status="failed",
                summary="[SIMULATED] Cancelled before execution.",
                markdown_body="Simulated execution was cancelled.",
                adapter_type=self.adapter_type,
                execution_mode="simulated",
                error_message="cancelled",
            )
        duration_ms = int((time.monotonic() - t0) * 1000)
        body = (
            f"### [SIMULATED EXECUTION] {ctx.title}\n\n"
            f"- **Agent:** `{ctx.agent_name}` (`{ctx.agent_id}`)\n"
            f"- **Assignment:** `{ctx.assignment_id}`\n"
            f"- **Execution Mode:** `simulated` (no live model API called)\n\n"
            f"#### Prompt Received\n\n{ctx.prompt_markdown}\n"
        )
        return ExecutionResult(
            status="completed",
            summary=f"[SIMULATED] {ctx.agent_name} executed '{ctx.title}'.",
            markdown_body=body,
            adapter_type=self.adapter_type,
            execution_mode="simulated",
            git_ref={"repo_path": ctx.repo_path, "branch": "simulated", "commit_sha": "0000000"} if ctx.repo_path else {},
            structured_result={
                "simulated": True,
                "execution_mode": "simulated",
                "duration_ms": duration_ms,
                "assignment_id": ctx.assignment_id,
                "agent_name": ctx.agent_name,
            },
            usage_units=100.0,
            usage_measured=True,  # deterministic simulated metering
            usage_unit="tokens",
        )
