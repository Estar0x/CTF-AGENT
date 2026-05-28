import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient

from agent_app.web import RunCreateRequest, create_app


class WebUiTests(unittest.TestCase):
    def test_run_create_request_uses_higher_demo_defaults(self) -> None:
        request = RunCreateRequest(target_url="http://example.com/")

        self.assertEqual(request.max_turns, 20)
        self.assertEqual(request.max_tool_calls, 40)

    def test_demo_run_is_visible_via_api(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            storage_root = Path(tmp_dir) / "runs"
            app = create_app(
                storage_root=storage_root,
                launch_root=storage_root / "ui_demo",
            )
            client = TestClient(app)

            index_response = client.get("/")
            self.assertEqual(index_response.status_code, 200)
            self.assertIn("CTF Web Agent 展示台", index_response.text)

            create_response = client.post(
                "/api/runs",
                json={
                    "target_url": "http://example.com/",
                    "description": "demo ui run",
                    "demo": True,
                },
            )
            self.assertEqual(create_response.status_code, 200)
            run_id = create_response.json()["run_id"]

            snapshot = {}
            for _ in range(30):
                snapshot = client.get(f"/api/runs/{run_id}").json()
                if snapshot.get("status") == "completed":
                    break
                time.sleep(0.1)

            self.assertEqual(snapshot.get("status"), "completed")
            self.assertTrue(snapshot.get("timeline"))

            list_response = client.get("/api/runs")
            self.assertEqual(list_response.status_code, 200)
            listed_run_ids = [item["run_id"] for item in list_response.json()["runs"]]
            self.assertIn(run_id, listed_run_ids)

            report_response = client.get(f"/api/runs/{run_id}/report")
            self.assertEqual(report_response.status_code, 200)
            self.assertIn("运行报告", report_response.json()["report_md"])

    def test_live_run_returns_clear_error_when_llm_env_is_missing(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            storage_root = Path(tmp_dir) / "runs"
            app = create_app(
                storage_root=storage_root,
                launch_root=storage_root / "ui_demo",
            )
            client = TestClient(app)

            with patch("agent_app.web.missing_llm_env_keys", return_value=["LLM_API_KEY"]):
                response = client.post(
                    "/api/runs",
                    json={
                        "target_url": "http://example.com/",
                        "description": "live run should fail fast",
                        "demo": False,
                    },
                )

            self.assertEqual(response.status_code, 400)
            self.assertIn("LLM_API_KEY", response.json()["detail"])
            self.assertIn(".env", response.json()["detail"])


if __name__ == "__main__":
    unittest.main()
