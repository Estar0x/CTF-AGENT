import sys
import unittest

from agent_app.tools.command_runner import run_command


class CommandRunnerTests(unittest.TestCase):
    def test_timeout_is_reported_without_crashing(self) -> None:
        result = run_command(
            [sys.executable, "-c", "import time; time.sleep(2)"],
            timeout_s=0.1,
        )

        self.assertTrue(result.timed_out)
        self.assertIsNone(result.returncode)

    def test_stdout_is_truncated_and_proxy_is_injected(self) -> None:
        result = run_command(
            [sys.executable, "-c", "print('x' * 10000)"],
            proxy="http://127.0.0.1:8080",
            max_output_bytes=128,
        )

        self.assertTrue(result.truncated)
        self.assertIn("HTTP_PROXY", result.env_overrides)
        self.assertIn("...[truncated]", result.stdout)


if __name__ == "__main__":
    unittest.main()
