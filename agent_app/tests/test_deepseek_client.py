from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agent_app.model.deepseek_client import DeepSeekClient, _serialize_messages_for_api
from agent_app.runtime.state import ChallengeInput, create_initial_state


class _FakeHTTPResponse:
    def __init__(self, payload: dict[str, object]) -> None:
        self._payload = payload

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def read(self) -> bytes:
        return json.dumps(self._payload).encode("utf-8")


class DeepSeekClientTests(unittest.TestCase):
    def test_serialize_messages_for_api_expands_tool_results(self) -> None:
        messages = [
            {"role": "system", "content": "system prompt"},
            {
                "role": "assistant",
                "content": "Calling fetch_url",
                "tool_calls": [
                    {
                        "id": "call-1",
                        "name": "fetch_url",
                        "input": {"url": "https://example.com"},
                    }
                ],
            },
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "call-1",
                        "name": "fetch_url",
                        "content": "GET ok",
                        "is_error": False,
                        "data": {"status_code": 200},
                        "execution_time_ms": 12,
                    }
                ],
            },
        ]

        serialized = _serialize_messages_for_api(messages)

        self.assertEqual(serialized[1]["role"], "assistant")
        self.assertEqual(serialized[1]["tool_calls"][0]["type"], "function")
        self.assertEqual(serialized[2]["role"], "tool")
        self.assertEqual(serialized[2]["tool_call_id"], "call-1")
        self.assertIn("status_code", serialized[2]["content"])

    def test_generate_uses_serialized_messages_and_writes_protocol_debug(self) -> None:
        state = create_initial_state(ChallengeInput(target_url="https://example.com", description="debug"))
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        state.runtime.run_dir = tmpdir.name

        outbound_bodies: list[dict[str, object]] = []

        def _fake_urlopen(http_request, timeout):
            outbound_bodies.append(json.loads(http_request.data.decode("utf-8")))
            return _FakeHTTPResponse(
                {
                    "choices": [
                        {
                            "message": {"content": "done"},
                            "finish_reason": "stop",
                        }
                    ]
                }
            )

        messages = [
            {"role": "user", "content": "target"},
            {
                "role": "assistant",
                "content": "call tool",
                "tool_calls": [{"id": "call-1", "name": "echo", "input": {"text": "hi"}}],
            },
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "call-1",
                        "content": "hi",
                        "is_error": False,
                        "data": {"value": "hi"},
                        "execution_time_ms": 1,
                    }
                ],
            },
        ]

        client = DeepSeekClient(api_key="k", model_id="m", base_url="https://api.example.com")
        with mock.patch("agent_app.model.deepseek_client.request.urlopen", side_effect=_fake_urlopen):
            response = client.generate(messages, state, tools=[{"type": "function", "function": {"name": "echo"}}])

        self.assertEqual(response.content, "done")
        self.assertEqual(outbound_bodies[0]["messages"][1]["tool_calls"][0]["type"], "function")
        self.assertEqual(outbound_bodies[0]["messages"][2]["role"], "tool")
        protocol_debug_dir = Path(tmpdir.name) / "protocol_debug"
        filenames = [path.name for path in protocol_debug_dir.iterdir()]
        self.assertTrue(any(name.endswith("-request.json") for name in filenames))
        self.assertTrue(any(name.endswith("-response.json") for name in filenames))


if __name__ == "__main__":
    unittest.main()
