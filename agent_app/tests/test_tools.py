import unittest

from agent_app.runtime.state import ChallengeInput, create_initial_state
from agent_app.tools.registry import register_default_tools
from agent_app.tools.router import ToolRouter


class ToolRouterTests(unittest.TestCase):
    def test_default_echo_tool_returns_envelope_with_execution_time(self) -> None:
        router = ToolRouter()
        register_default_tools(router)
        state = create_initial_state(ChallengeInput(target_url="http://example.com/", description="run"))

        result = router.dispatch("echo", {"text": "hello"}, state)

        self.assertTrue(result["ok"])
        self.assertEqual(result["tool"], "echo")
        self.assertEqual(result["summary"], "hello")
        self.assertIn("execution_time_ms", result)
        self.assertIsInstance(result["execution_time_ms"], int)

    def test_string_results_are_normalized(self) -> None:
        router = ToolRouter()
        router.register("plain", lambda tool_input, _state: str(tool_input["value"]))
        state = create_initial_state(ChallengeInput(target_url="http://example.com/", description="run"))

        result = router.dispatch("plain", {"value": 7}, state)

        self.assertEqual(result["data"]["value"], "7")
        self.assertTrue(result["progress_signal"])


if __name__ == "__main__":
    unittest.main()
