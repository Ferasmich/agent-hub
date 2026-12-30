"""Standardized AgentAdapter interface for adding models/services without changing core."""

from __future__ import annotations

import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ExecutionContext:
    assignment_id: str
    project_id: str
    agent_id: str
    agent_name: str
    title: str
    prompt_markdown: str
    repo_path: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ExecutionResult:
    status: str  # "completed" | "failed" | "partial"
    summary: str
    markdown_body: str
    adapter_type: str
    execution_mode: str  # "real" | "simulated"
    git_ref: dict[str, Any] = field(default_factory=dict)
    structured_result: dict[str, Any] = field(default_factory=dict)
    usage_units: float = 0.0
    usage_unit: str = "tokens"
    error_message: str = ""
    # C4: True only when usage_units came from a recognised provider usage record.
    usage_measured: bool = False


class AgentAdapter(ABC):
    """Base contract for every local or remote agent adapter."""

    adapter_type: str = "base"
    display_name: str = "Base Adapter"
    execution_mode: str = "simulated"  # Must be explicitly "real" or "simulated"
    verified_live: bool = False
    capabilities: tuple[str, ...] = ()
    requires_workspace: bool = False  # C2: adapters that touch files must run in an approved project dir

    def describe(self) -> dict[str, Any]:
        ok, detail = self.health_check()
        return {
            "adapter_type": self.adapter_type,
            "display_name": self.display_name,
            "execution_mode": self.execution_mode,
            "verified_live": self.verified_live,
            "capabilities": list(self.capabilities),
            "available": ok,
            "health_detail": detail,
        }

    @abstractmethod
    def health_check(self) -> tuple[bool, str]:
        """Check whether the backing CLI/runtime is available locally."""

    @abstractmethod
    def execute(
        self, ctx: ExecutionContext, cancel_event: threading.Event | None = None
    ) -> ExecutionResult:
        """Execute an assignment and return structured results."""
