"""Adapter registry with dynamic plugin loading so new models/services need no core edits."""

from __future__ import annotations

import importlib
from typing import Iterable

from .base import AgentAdapter
from .cli_adapters import (
    AntigravityCLIAdapter,
    ClaudeCLIAdapter,
    CodexCLIAdapter,
    GeminiCLIAdapter,
    OllamaLocalAdapter,
)
from .simulated import SimulatedAdapter


class AdapterRegistry:
    def __init__(self) -> None:
        self._adapters: dict[str, AgentAdapter] = {}

    def register(self, adapter: AgentAdapter) -> None:
        self._adapters[adapter.adapter_type] = adapter

    def get(self, adapter_type: str) -> AgentAdapter | None:
        return self._adapters.get(adapter_type)

    def list_descriptions(self) -> list[dict[str, object]]:
        return [a.describe() for a in sorted(self._adapters.values(), key=lambda x: x.adapter_type)]

    def load_plugin_spec(self, spec: str) -> None:
        """Load an external adapter class from 'package.module:ClassName'."""
        if ":" not in spec:
            raise ValueError(f"Invalid adapter plugin spec '{spec}'. Expected 'module.path:ClassName'.")
        mod_name, cls_name = spec.split(":", 1)
        module = importlib.import_module(mod_name)
        cls = getattr(module, cls_name)
        instance = cls()
        if not isinstance(instance, AgentAdapter):
            raise TypeError(f"{spec} is not an AgentAdapter subclass.")
        self.register(instance)


def build_default_registry(extra_specs: Iterable[str] = ()) -> AdapterRegistry:
    reg = AdapterRegistry()
    reg.register(AntigravityCLIAdapter())
    reg.register(CodexCLIAdapter())
    reg.register(ClaudeCLIAdapter())
    reg.register(GeminiCLIAdapter())
    reg.register(OllamaLocalAdapter())
    reg.register(SimulatedAdapter())
    for spec in extra_specs:
        if spec.strip():
            reg.load_plugin_spec(spec.strip())
    return reg
