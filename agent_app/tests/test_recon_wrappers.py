from __future__ import annotations

import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from agent_app.runtime.state import ChallengeInput, create_initial_state
from agent_app.tools.handlers.recon_tools import run_dirsearch


class _DirsearchHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"home")
            return

        if self.path in {"/admin", "/admin/"}:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"admin panel")
            return

        self.send_response(404)
        self.end_headers()
        self.wfile.write(b"not found")

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


class DirsearchWrapperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = HTTPServer(("127.0.0.1", 0), _DirsearchHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def test_run_dirsearch_uses_vendored_copy_and_saves_output(self) -> None:
        state = create_initial_state(ChallengeInput(target_url=self.base_url, description="dirsearch test"))
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        state.runtime.artifacts_dir = tmpdir.name

        result = run_dirsearch(
            {
                "url": self.base_url,
                "threads": 1,
                "timeout_s": 20,
            },
            state,
        )

        self.assertIn(result["tool"], {"run_dirsearch"})
        self.assertGreaterEqual(len(result["artifacts"]), 1)
        self.assertIn("stdout_preview", result["data"])
        self.assertGreaterEqual(result["data"]["hit_count"], 1)
        self.assertIn("/admin", result["data"]["interesting_paths"])
        self.assertTrue(any(hit["status_code"] == 200 for hit in result["data"]["hits"]))


if __name__ == "__main__":
    unittest.main()
