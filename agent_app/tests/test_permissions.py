import unittest

from agent_app.guardrails.permissions import PermissionManager
from agent_app.runtime.loop import run_agent_loop
from agent_app.runtime.state import AgentResponse, ChallengeInput, RunConfig, ToolCall
from agent_app.tools.registry import register_default_tools
from agent_app.tools.router import ToolRouter


class PermissionTests(unittest.TestCase):
    def test_loop_surfaces_denied_tool_results(self) -> None:
        def fake_model(messages: list[dict[str, object]], state) -> AgentResponse:
            if state.runtime.turn_count == 0:
                return AgentResponse(
                    content="Attempt echo",
                    tool_calls=[ToolCall(id="tool-1", name="echo", input={"text": "secret"})],
                    stop_reason="tool_use",
                )

            last_result = messages[-1]["content"][0]["content"]
            return AgentResponse(content=f"Observed: {last_result}", stop_reason="end_turn")

        router = ToolRouter()
        register_default_tools(router)
        permissions = PermissionManager(allowed_tools={"different-tool"})

        _, output = run_agent_loop(
            challenge=ChallengeInput(target_url="http://example.com/", description="run"),
            model=fake_model,
            router=router,
            permissions=permissions,
            config=RunConfig(),
        )

        self.assertIn("Permission denied", output)


if __name__ == "__main__":
    unittest.main()
