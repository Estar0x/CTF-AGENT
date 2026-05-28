from __future__ import annotations

import http.client
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from agent_app.runtime.state import ChallengeInput, Hypothesis, create_initial_state
from agent_app.tools.handlers.http_tools import (
    extract_indicators,
    fetch_url,
    parse_html,
    update_plan_state,
)


class _TestHandler(BaseHTTPRequestHandler):
    flaky_counter = 0

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/flaky"):
            type(self).flaky_counter += 1
            if type(self).flaky_counter < 3:
                self.send_response(429)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"too many requests")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"eventual success")
            return

        if self.path.startswith("/binary"):
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.end_headers()
            self.wfile.write(b"PK\x03\x04demo-binary")
            return

        if self.path.startswith("/script.js") or self.path.startswith("/js/script.js"):
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(
                b"""
                const tableConfig = {
                  url: "api/",
                };
                fetch('/detail?id=5');
                """
            )
            return

        if self.path.startswith("/missing"):
            self.send_response(404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(
                b"""
                <html>
                  <head><title>Missing</title></head>
                  <body>Not found</body>
                </html>
                """
            )
            return

        if self.path.startswith("/php-error"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(
                b"""
                <br />
                <b>Fatal error</b>: Uncaught Error: Call to a member function fetch_object() on bool
                in <b>/var/www/html/api/v2.php</b> on line <b>43</b><br />
                """
            )
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Set-Cookie", "sid=abc123; Path=/")
        self.end_headers()
        self.wfile.write(
            b"""
            <html>
              <head><title>Demo</title></head>
              <body>
                <a href="/item?id=1">Item</a>
                <form method="post" action="/login">
                  <input type="text" name="username" />
                  <input type="password" name="password" />
                </form>
                flag{test-flag}
              </body>
            </html>
            """
        )

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


class HTTPToolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = HTTPServer(("127.0.0.1", 0), _TestHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def _state(self):
        state = create_initial_state(ChallengeInput(target_url=self.base_url, description="http test"))
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        state.runtime.artifacts_dir = tmpdir.name
        return state

    def test_fetch_url_updates_cookies_and_extracts_excerpt(self) -> None:
        state = self._state()

        result = fetch_url({"url": f"{self.base_url}/"}, state)

        self.assertTrue(result["ok"])
        self.assertEqual(result["data"]["status_code"], 200)
        self.assertEqual(result["session_updates"]["cookie_jar"]["sid"], "abc123")
        self.assertIn("flag{test-flag}", result["data"]["body_excerpt"])
        self.assertGreaterEqual(result["data"]["response_time_ms"], 0)

    def test_fetch_url_includes_html_page_summary(self) -> None:
        state = self._state()

        result = fetch_url({"url": f"{self.base_url}/"}, state)

        page_summary = result["data"]["page_summary"]
        assert isinstance(page_summary, dict)
        self.assertEqual(page_summary["title"], "Demo")
        self.assertIn(f"{self.base_url}/item?id=1", page_summary["links"])
        self.assertIn("id", page_summary["parameters"])
        self.assertEqual(page_summary["forms"][0]["action_url"], f"{self.base_url}/login")
        self.assertIn(f"{self.base_url}/login", page_summary["request_candidates"])
        self.assertEqual(len(result["data"]["body_sha256_prefix"]), 16)

    def test_fetch_url_saves_binary_artifact(self) -> None:
        state = self._state()

        result = fetch_url({"url": f"{self.base_url}/binary"}, state)

        self.assertTrue(result["ok"])
        self.assertEqual(result["data"]["content_type"], "application/octet-stream")
        self.assertEqual(len(result["artifacts"]), 1)
        self.assertTrue(result["artifacts"][0]["path"].endswith(".bin"))

    def test_fetch_url_generic_404_without_signals_is_not_progress(self) -> None:
        state = self._state()

        result = fetch_url({"url": f"{self.base_url}/missing"}, state)

        self.assertFalse(result["ok"])
        self.assertEqual(result["data"]["status_code"], 404)
        self.assertFalse(result["progress_signal"])

    def test_parse_html_returns_structured_summary(self) -> None:
        html = """
        <html>
          <head><title>Sample</title></head>
          <body>
            <a href="/view?id=5">View</a>
            <form method="post" action="/submit">
              <input name="user" />
            </form>
          </body>
        </html>
        """

        result = parse_html({"html": html}, self._state())

        self.assertTrue(result["ok"])
        self.assertEqual(result["data"]["title"], "Sample")
        self.assertIn("id", result["data"]["parameters"])
        self.assertEqual(result["data"]["forms"][0]["method"], "POST")

    def test_parse_html_handles_escaped_html_and_resolves_relative_targets(self) -> None:
        escaped_html = """
        &lt;html&gt;
          &lt;head&gt;&lt;title&gt;Escaped&lt;/title&gt;&lt;/head&gt;
          &lt;body&gt;
            &lt;a href="javascript:alert('x')"&gt;Ignore&lt;/a&gt;
            &lt;a href="/view?id=5"&gt;View&lt;/a&gt;
            &lt;form method="post" action="/submit"&gt;
              &lt;input name="user" /&gt;
            &lt;/form&gt;
          &lt;/body&gt;
        &lt;/html&gt;
        """

        result = parse_html({"html": escaped_html, "base_url": self.base_url}, self._state())

        self.assertTrue(result["ok"])
        self.assertEqual(result["data"]["title"], "Escaped")
        self.assertIn(f"{self.base_url}/view?id=5", result["data"]["links"])
        self.assertNotIn("javascript:alert('x')", result["data"]["links"])
        self.assertIn(f"{self.base_url}/submit", result["data"]["request_candidates"])
        self.assertIn(f"{self.base_url}/view?id=5", result["data"]["parameterized_targets"])

    def test_fetch_url_extracts_request_candidates_from_javascript(self) -> None:
        state = self._state()

        result = fetch_url({"url": f"{self.base_url}/script.js"}, state)

        self.assertTrue(result["ok"])
        page_summary = result["data"]["page_summary"]
        assert isinstance(page_summary, dict)
        self.assertIn(f"{self.base_url}/api/", page_summary["request_candidates"])
        self.assertIn(f"{self.base_url}/detail?id=5", page_summary["parameterized_targets"])
        self.assertIn("id", page_summary["parameters"])
        evidence = result["data"]["evidence"]
        self.assertTrue(
            any(
                isinstance(item, dict)
                and "Structured text endpoint signals discovered" in str(item.get("summary") or "")
                for item in evidence
            )
        )

    def test_fetch_url_resolves_javascript_candidates_against_referring_page(self) -> None:
        state = self._state()
        state.runtime.http_observations.append(
            {
                "url": f"{self.base_url}/select-no-waf.php?id=1",
                "path": "/select-no-waf.php",
                "status_code": 200,
                "body_sha256_prefix": "abc123deadbeef00",
                "body_length": 256,
                "has_page_signal": True,
                "observed_parameters": ["id"],
                "request_candidates": [f"{self.base_url}/js/script.js"],
                "parameterized_targets": [f"{self.base_url}/select-no-waf.php?id=1"],
            }
        )

        result = fetch_url({"url": f"{self.base_url}/js/script.js"}, state)

        page_summary = result["data"]["page_summary"]
        assert isinstance(page_summary, dict)
        self.assertIn(f"{self.base_url}/api/", page_summary["request_candidates"])
        self.assertNotIn(f"{self.base_url}/js/api/", page_summary["request_candidates"])

    def test_fetch_url_retries_on_429_and_eventually_succeeds(self) -> None:
        state = self._state()
        self.__class__.server.RequestHandlerClass.flaky_counter = 0

        result = fetch_url({"url": f"{self.base_url}/flaky"}, state)

        self.assertTrue(result["ok"])
        self.assertEqual(result["data"]["status_code"], 200)
        self.assertIn("eventual success", result["data"]["body_excerpt"])
        self.assertEqual(self.__class__.server.RequestHandlerClass.flaky_counter, 3)

    def test_fetch_url_passes_insecure_tls_runtime_flag(self) -> None:
        state = self._state()
        state.runtime.insecure_tls = True

        fake_response = mock.Mock()
        fake_response.status = 200
        fake_response.getcode.return_value = 200
        fake_response.headers.items.return_value = [("Content-Type", "text/plain; charset=utf-8")]
        fake_response.headers.get_all.return_value = []

        with mock.patch(
            "agent_app.tools.handlers.http_tools._perform_request",
            return_value=(fake_response, b"ok"),
        ) as perform_request_mock:
            result = fetch_url({"url": f"{self.base_url}/"}, state)

        self.assertTrue(result["ok"])
        self.assertTrue(perform_request_mock.call_args.kwargs["insecure_tls"])

    def test_fetch_url_normalizes_raw_query_payload_with_spaces(self) -> None:
        state = self._state()

        fake_response = mock.Mock()
        fake_response.status = 200
        fake_response.getcode.return_value = 200
        fake_response.headers.items.return_value = [("Content-Type", "text/plain; charset=utf-8")]
        fake_response.headers.get_all.return_value = []

        raw_url = f"{self.base_url}/api/v5.php?id=1' or '1'='1"
        with mock.patch(
            "agent_app.tools.handlers.http_tools._perform_request",
            return_value=(fake_response, b"ok"),
        ) as perform_request_mock:
            result = fetch_url({"url": raw_url}, state)

        self.assertTrue(result["ok"])
        self.assertEqual(result["data"]["requested_url"], raw_url)
        self.assertEqual(result["data"]["url_normalized_from"], raw_url)
        self.assertIn("%20or%20", perform_request_mock.call_args.args[0])
        self.assertEqual(result["data"]["url"], perform_request_mock.call_args.args[0])

    def test_fetch_url_returns_recoverable_error_for_invalid_url(self) -> None:
        state = self._state()
        raw_url = f"{self.base_url}/api/v5.php?id=1"

        with mock.patch(
            "agent_app.tools.handlers.http_tools._perform_request",
            side_effect=http.client.InvalidURL("bad url"),
        ):
            result = fetch_url({"url": raw_url}, state)

        self.assertFalse(result["ok"])
        assert result["error"] is not None
        self.assertEqual(result["error"]["code"], "invalid_url")
        self.assertTrue(result["error"]["recoverable"])
        self.assertEqual(result["data"]["requested_url"], raw_url)
        self.assertIn("Percent-encode unsafe URL characters", result["summary"])

    def test_fetch_url_propagates_db_error_markers_from_response_body(self) -> None:
        state = self._state()

        result = fetch_url({"url": f"{self.base_url}/php-error?id=1"}, state)

        self.assertTrue(result["ok"])
        self.assertIn("query result bool dereference", result["data"]["db_errors"])
        self.assertTrue(
            any(
                isinstance(item, dict)
                and "Detected database error markers" in str(item.get("summary") or "")
                for item in result["data"]["evidence"]
            )
        )

    def test_extract_indicators_ignores_html_tag_false_paths(self) -> None:
        html = """
        <html>
          <head><title>Demo</title><script src="js/app.js"></script></head>
          <body><a href="/view?id=5">View</a></body>
        </html>
        """

        result = extract_indicators({"text": html}, self._state())

        self.assertIn("/view?id=5", result["data"]["file_paths"])
        self.assertIn("js/app.js", result["data"]["file_paths"])
        self.assertNotIn("/title", result["data"]["file_paths"])
        self.assertNotIn("/script", result["data"]["file_paths"])

    def test_extract_indicators_recognizes_php_query_failure_markers(self) -> None:
        result = extract_indicators(
            {
                "text": (
                    "Fatal error: Uncaught Error: Call to a member function fetch_object() on bool "
                    "in /var/www/html/api/v2.php:43"
                )
            },
            self._state(),
        )

        self.assertIn("query result bool dereference", result["data"]["db_errors"])

    def test_update_plan_state_noop_is_not_progress(self) -> None:
        result = update_plan_state({}, self._state())

        self.assertTrue(result["ok"])
        self.assertFalse(result["progress_signal"])
        self.assertIn("unchanged", result["summary"])

    def test_update_plan_state_preserves_sqlmap_recovery_hint_against_manual_union_drift(self) -> None:
        state = self._state()
        state.planning.next_action_hint = "继续沿着 sqlmap 利用链推进，优先尝试 --hex，不要切回手工 UNION。"
        state.planning.hypotheses.append(
            Hypothesis(
                id="sqlmap-enumeration-retry-needed",
                statement="sqlmap could not retrieve column names for table users and suggested retry switches: --hex.",
                status="supported",
            )
        )

        result = update_plan_state(
            {
                "next_action_hint": "需要手动UNION探测来绕过限制，先获取基础响应。",
            },
            state,
        )

        self.assertTrue(result["ok"])
        self.assertIn("kept on sqlmap lane", result["summary"])
        self.assertFalse(result["progress_signal"])
        self.assertEqual(
            state.planning.next_action_hint,
            "继续沿着 sqlmap 利用链推进，优先尝试 --hex，不要切回手工 UNION。",
        )

    def test_update_plan_state_keeps_more_specific_sqlmap_hint(self) -> None:
        state = self._state()
        state.planning.next_action_hint = (
            "sqlmap 已确认当前数据库为 ctfshow_web，而页面可见 SQL 已经泄露目标表 ctfshow_user5 及列 username、password。"
            "继续留在 sqlmap 利用链中，优先直接运行 -D ctfshow_web -T ctfshow_user5 --dump -C username,password。"
        )
        state.planning.hypotheses.append(
            Hypothesis(
                id="sqlmap-current-db-known",
                statement="sqlmap identified the current database as ctfshow_web.",
                status="supported",
            )
        )

        result = update_plan_state(
            {
                "next_action_hint": "继续进行表格和列的枚举，优先尝试获取 ctfshow_user5 表的 username、password 列数据。",
            },
            state,
        )

        self.assertTrue(result["ok"])
        self.assertIn("kept on sqlmap lane", result["summary"])
        self.assertFalse(result["progress_signal"])
        self.assertIn("--dump -C username,password", state.planning.next_action_hint or "")


if __name__ == "__main__":
    unittest.main()
