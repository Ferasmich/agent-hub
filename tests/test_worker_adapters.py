"""Tests for extensible AdapterRegistry, real vs simulated metadata, and custom plugin loading."""

from __future__ import annotations

import threading
import unittest

from feravyx_hub.adapters import AdapterRegistry, AgentAdapter, ExecutionContext, ExecutionResult, build_default_registry


class CustomPluginAdapter(AgentAdapter):
    adapter_type = "custom_plugin"
    display_name = "Custom Plugin Adapter"
    execution_mode = "simulated"
    verified_live = False
    capabilities = ("custom",)

    def health_check(self) -> tuple[bool, str]:
        return True, "Custom plugin healthy"

    def execute(
        self, ctx: ExecutionContext, cancel_event: threading.Event | None = None
    ) -> ExecutionResult:
        return ExecutionResult(
            status="completed",
            summary="Custom plugin ok",
            markdown_body=f"Handled {ctx.title}",
            adapter_type=self.adapter_type,
            execution_mode=self.execution_mode,
            structured_result={"custom": True, "execution_mode": "simulated"},
        )


class AdapterRegistryTests(unittest.TestCase):
    def test_default_registry_distinguishes_real_and_simulated(self) -> None:
        reg = build_default_registry()
        descs = {d["adapter_type"]: d for d in reg.list_descriptions()}
        self.assertIn("antigravity_cli", descs)
        self.assertIn("codex_cli", descs)
        self.assertIn("claude_cli", descs)
        self.assertIn("gemini_cli", descs)
        self.assertIn("ollama_local", descs)
        self.assertIn("simulated", descs)

        self.assertEqual(descs["antigravity_cli"]["execution_mode"], "real")
        self.assertEqual(descs["ollama_local"]["execution_mode"], "real")
        self.assertEqual(descs["simulated"]["execution_mode"], "simulated")
        self.assertFalse(descs["simulated"]["verified_live"])

    def test_register_custom_adapter_without_core_modification(self) -> None:
        reg = AdapterRegistry()
        reg.register(CustomPluginAdapter())
        adp = reg.get("custom_plugin")
        self.assertIsNotNone(adp)
        assert adp is not None
        res = adp.execute(
            ExecutionContext(
                assignment_id="asg_1",
                project_id="prj_1",
                agent_id="agt_1",
                agent_name="custom",
                title="Test",
                prompt_markdown="Hello",
            )
        )
        self.assertEqual(res.status, "completed")
        self.assertEqual(res.structured_result["custom"], True)


if __name__ == "__main__":
    unittest.main()
