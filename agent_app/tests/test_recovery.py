import unittest

from agent_app.recovery.retry import retry_sync


class RetryTests(unittest.TestCase):
    def test_retry_sync_retries_and_succeeds(self) -> None:
        attempts = {"count": 0}

        def flaky_operation() -> str:
            attempts["count"] += 1
            if attempts["count"] < 3:
                raise TimeoutError("try again")
            return "ok"

        result = retry_sync(flaky_operation, attempts=3)
        self.assertEqual(result, "ok")
        self.assertEqual(attempts["count"], 3)

    def test_retry_sync_rejects_zero_attempts(self) -> None:
        with self.assertRaises(ValueError):
            retry_sync(lambda: "ok", attempts=0)


if __name__ == "__main__":
    unittest.main()
