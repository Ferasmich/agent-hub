"""Extensible agent adapter interfaces and registry."""

from .base import AgentAdapter, ExecutionContext, ExecutionResult
from .registry import AdapterRegistry, build_default_registry

__all__ = ["AgentAdapter", "ExecutionContext", "ExecutionResult", "AdapterRegistry", "build_default_registry"]
