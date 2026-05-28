import unittest

from agent_app.recovery.compact import compact_messages


class CompactionTests(unittest.TestCase):
    def test_compaction_keeps_recent_tail_and_summarizes_older_messages(self) -> None:
        messages = [{"role": "user", "content": f"message-{index}"} for index in range(10)]
        compacted, tail = compact_messages(messages, tail_turns=2)

        self.assertEqual(len(tail), 4)
        self.assertEqual(tail[0]["content"], "message-6")
        self.assertEqual(compacted[0]["role"], "system")
        self.assertIn("Earlier conversation summary", compacted[0]["content"])


if __name__ == "__main__":
    unittest.main()
