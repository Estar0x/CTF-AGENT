import unittest

from agent_app.live_state import build_live_state, timeline_from_messages
from agent_app.runtime.state import ChallengeInput, create_initial_state


class LiveStateTests(unittest.TestCase):
    def test_timeline_from_messages_builds_structured_events(self) -> None:
        messages = [
            {
                "role": "user",
                "content": "Target information:\n- URL: http://example.com/\n- Description: demo run",
            },
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "call-1",
                        "name": "fetch_url",
                        "input": {"url": "http://example.com/"},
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
                        "content": "GET http://example.com/ -> 200",
                        "is_error": False,
                        "data": {"url": "http://example.com/", "status_code": 200},
                        "execution_time_ms": 123,
                    }
                ],
            },
            {
                "role": "assistant",
                "content": "阶段完成，准备汇总结论。",
                "tool_calls": [],
            },
        ]

        timeline = timeline_from_messages(messages)

        self.assertEqual(timeline[0]["kind"], "input")
        self.assertEqual(timeline[1]["kind"], "assistant_action")
        self.assertEqual(timeline[2]["kind"], "tool_result")
        self.assertEqual(timeline[2]["title"], "页面获取")
        self.assertIn("HTTP 200", timeline[2]["meta"])
        self.assertIn("123 ms", timeline[2]["meta"])
        self.assertEqual(timeline[3]["kind"], "assistant_summary")

    def test_build_live_state_prefers_final_output_fields_for_candidate_flag(self) -> None:
        state = create_initial_state(
            ChallengeInput(target_url="http://example.com/", description="demo")
        )
        payload = build_live_state(
            state,
            status="completed",
            started_at="2026-01-01T00:00:00+00:00",
            updated_at="2026-01-01T00:00:01+00:00",
            final_output={
                "flag": "flag{candidate}",
                "flag_candidates": ["flag{candidate}"],
                "flag_status": "candidate",
                "verification_note": "来源于自动化枚举结果。",
                "display_summary": "已提取候选 Flag。",
                "exploit_path_steps": ["step-1", "step-2"],
                "final_status": "success",
                "summary": "Recovered flag candidate: flag{candidate}",
            },
        )

        self.assertEqual(payload["result"]["flag"], "flag{candidate}")
        self.assertEqual(payload["result"]["flag_status"], "candidate")
        self.assertEqual(payload["result"]["display_summary"], "已提取候选 Flag。")
        self.assertEqual(payload["result"]["exploit_path_steps"], ["step-1", "step-2"])


if __name__ == "__main__":
    unittest.main()
