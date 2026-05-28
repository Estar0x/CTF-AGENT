import unittest

from agent_app.runtime.session import apply_session_updates, merge_headers
from agent_app.runtime.state import SessionState


class SessionTests(unittest.TestCase):
    def test_apply_session_updates_merges_cookie_headers_and_tokens(self) -> None:
        session = SessionState(cookie_jar={"sid": "old"}, default_headers={"User-Agent": "UA"})

        apply_session_updates(
            session,
            {
                "cookie_jar": {"sid": "new", "auth": "1"},
                "default_headers": {"X-Test": "ok"},
                "csrf_tokens": {"csrf": "token"},
                "auth_state": "logged_in",
            },
        )

        self.assertEqual(session.cookie_jar["sid"], "new")
        self.assertEqual(session.cookie_jar["auth"], "1")
        self.assertEqual(session.default_headers["X-Test"], "ok")
        self.assertEqual(session.csrf_tokens["csrf"], "token")
        self.assertEqual(session.auth_state, "logged_in")

    def test_merge_headers_keeps_defaults_when_not_overridden(self) -> None:
        merged = merge_headers({"User-Agent": "UA", "Cookie": "sid=1"}, {"X-Test": "ok"})
        self.assertEqual(merged["User-Agent"], "UA")
        self.assertEqual(merged["Cookie"], "sid=1")
        self.assertEqual(merged["X-Test"], "ok")


if __name__ == "__main__":
    unittest.main()
