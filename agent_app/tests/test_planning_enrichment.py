from __future__ import annotations

import unittest

from agent_app.planning.enrichment import apply_result_enrichment
from agent_app.reporting.formatter import build_final_output, render_markdown_report
from agent_app.runtime.prompt_pipeline import build_state_summary
from agent_app.runtime.state import ChallengeInput, EvidenceItem, Hypothesis, RunConfig, create_initial_state


class PlanningEnrichmentTests(unittest.TestCase):
    def _state(self):
        return create_initial_state(
            ChallengeInput(target_url="http://example.com/?id=1", description="planning test")
        )

    def test_sqlmap_confirmation_updates_planning_hypotheses(self) -> None:
        state = self._state()
        result = {
            "ok": True,
            "tool": "run_sqlmap",
            "summary": "sqlmap found injection",
            "execution_time_ms": 1000,
            "data": {
                "dbms": "SQLite",
                "injection_points": [
                    {
                        "parameter": "id",
                        "place": "GET",
                        "techniques": [{"type": "boolean-based blind"}],
                    }
                ],
                "evidence": [{"id": "sqlmap-injection-1"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, result)

        self.assertEqual(state.planning.challenge_type_guess, "sql_injection")
        self.assertEqual(state.planning.phase, "exploitation")
        self.assertIn("SQL injection is confirmed", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "sqli-confirmed" for item in state.planning.hypotheses))

    def test_sqlmap_current_db_hint_prefers_targeted_tables_enumeration(self) -> None:
        state = self._state()
        result = {
            "ok": True,
            "tool": "run_sqlmap",
            "summary": "sqlmap found injection and current database",
            "execution_time_ms": 1000,
            "data": {
                "effective_url": "http://example.com/api.php?id=1",
                "current_database": "ctfshow_web",
                "injection_points": [
                    {
                        "parameter": "id",
                        "place": "GET",
                        "techniques": [{"type": "UNION query"}],
                    }
                ],
                "evidence": [{"id": "sqlmap-current-db"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, result)

        self.assertIn("ctfshow_web", state.planning.next_action_hint or "")
        self.assertIn("-D ctfshow_web --tables", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "sqlmap-current-db-known" for item in state.planning.hypotheses))
        self.assertTrue(any(item.id == "sqlmap-confirmed-endpoint" for item in state.planning.hypotheses))

    def test_sqlmap_current_db_hint_prefers_visible_schema_direct_dump(self) -> None:
        state = self._state()
        state.planning.hypotheses.append(
            Hypothesis(
                id="visible-sql-schema",
                statement="Visible SQL query selects username, password from ctfshow_user5.",
                status="supported",
            )
        )
        result = {
            "ok": True,
            "tool": "run_sqlmap",
            "summary": "sqlmap found injection and current database",
            "execution_time_ms": 1000,
            "data": {
                "effective_url": "http://example.com/api.php?id=1",
                "current_database": "ctfshow_web",
                "injection_points": [
                    {
                        "parameter": "id",
                        "place": "GET",
                        "techniques": [{"type": "boolean-based blind"}],
                    }
                ],
                "evidence": [{"id": "sqlmap-current-db"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, result)

        self.assertIn("-D ctfshow_web -T ctfshow_user5 --dump -C username,password", state.planning.next_action_hint or "")
        self.assertIn("优先直接运行", state.planning.next_action_hint or "")

    def test_sqlmap_table_hint_prefers_columns_or_dump(self) -> None:
        state = self._state()
        result = {
            "ok": True,
            "tool": "run_sqlmap",
            "summary": "sqlmap found injection and tables",
            "execution_time_ms": 1200,
            "data": {
                "effective_url": "http://example.com/api.php?id=1",
                "current_database": "ctfshow_web",
                "tables_by_database": {"ctfshow_web": ["ctfshow_user4"]},
                "injection_points": [
                    {
                        "parameter": "id",
                        "place": "GET",
                        "techniques": [{"type": "UNION query"}],
                    }
                ],
                "evidence": [{"id": "sqlmap-tables-1"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, result)

        self.assertIn("ctfshow_user4", state.planning.next_action_hint or "")
        self.assertIn("--columns", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "sqlmap-table-candidates" for item in state.planning.hypotheses))

    def test_sqlmap_column_hint_prefers_dump(self) -> None:
        state = self._state()
        result = {
            "ok": True,
            "tool": "run_sqlmap",
            "summary": "sqlmap found injection and columns",
            "execution_time_ms": 1300,
            "data": {
                "effective_url": "http://example.com/api.php?id=1",
                "current_database": "ctfshow_web",
                "tables_by_database": {"ctfshow_web": ["ctfshow_user4"]},
                "columns_by_table": {"ctfshow_user4": ["id", "username", "password"]},
                "injection_points": [
                    {
                        "parameter": "id",
                        "place": "GET",
                        "techniques": [{"type": "UNION query"}],
                    }
                ],
                "evidence": [{"id": "sqlmap-columns-1"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, result)

        self.assertIn("ctfshow_user4", state.planning.next_action_hint or "")
        self.assertIn("转储", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "sqlmap-column-candidates" for item in state.planning.hypotheses))

    def test_sqlmap_enumeration_failure_keeps_plan_in_sqlmap_recovery_lane(self) -> None:
        state = self._state()
        result = {
            "ok": True,
            "tool": "run_sqlmap",
            "summary": "sqlmap found injection but columns retrieval failed",
            "execution_time_ms": 1300,
            "data": {
                "effective_url": "http://example.com/api.php?id=1",
                "current_database": "ctfshow_web",
                "tables_by_database": {"ctfshow_web": ["ctfshow_user4"]},
                "columns_by_table": {},
                "suggested_switches": ["--hex", "--no-cast", "--common-columns"],
                "enumeration_failures": [
                    {
                        "kind": "column_names_unavailable",
                        "table": "ctfshow_user4",
                        "database": "ctfshow_web",
                    }
                ],
                "injection_points": [
                    {
                        "parameter": "id",
                        "place": "GET",
                        "techniques": [{"type": "UNION query"}],
                    }
                ],
                "evidence": [{"id": "sqlmap-columns-retry"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, result)

        self.assertIn("sqlmap 利用链", state.planning.next_action_hint or "")
        self.assertIn("--hex", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "sqlmap-enumeration-retry-needed" for item in state.planning.hypotheses))

    def test_sqlmap_without_confirmation_promotes_artifact_review(self) -> None:
        state = self._state()
        result = {
            "ok": True,
            "tool": "run_sqlmap",
            "summary": "sqlmap completed without confirmation",
            "execution_time_ms": 1000,
            "data": {
                "dbms": None,
                "injection_points": [],
                "artifact_ids": ["sqlmap-artifact-1"],
                "artifact_summaries": [{"id": "sqlmap-artifact-1", "summary": "sqlmap stdout.txt"}],
                "evidence": [],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": False,
            "error": None,
        }

        apply_result_enrichment(state, result)

        self.assertIn("Read the saved sqlmap stdout artifact", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "sqlmap-artifact-review" for item in state.planning.hypotheses))

    def test_sqlmap_timeout_on_db_error_surface_keeps_focus_on_same_endpoint(self) -> None:
        state = self._state()
        state.planning.hypotheses.append(
            Hypothesis(
                id="db-error-parameterized-endpoint",
                statement="A concrete parameterized request to http://example.com/api/v2.php?id=1 returned database error markers (query result bool dereference).",
                status="supported",
            )
        )
        result = {
            "ok": False,
            "tool": "run_sqlmap",
            "summary": "sqlmap timed out for http://example.com/api/v2.php?id=1",
            "execution_time_ms": 120000,
            "data": {
                "effective_url": "http://example.com/api/v2.php?id=1",
                "timed_out": True,
                "artifact_ids": ["sqlmap-artifact-1"],
                "artifact_summaries": [{"id": "sqlmap-artifact-1", "summary": "sqlmap stdout.txt"}],
                "evidence": [],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": False,
            "error": {"code": "sqlmap_timed_out", "summary": "timeout", "recoverable": True},
        }

        apply_result_enrichment(state, result)

        self.assertIn("Stay on this exact request", state.planning.next_action_hint or "")
        self.assertIn("longer timeout", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "sqlmap-timeout" for item in state.planning.hypotheses))

    def test_sqlmap_timeout_with_known_table_keeps_targeted_enumeration_hint(self) -> None:
        state = self._state()
        state.planning.hypotheses.extend(
            [
                Hypothesis(
                    id="sqlmap-current-db-known",
                    statement="sqlmap identified the current database as ctfshow_web.",
                    status="supported",
                ),
                Hypothesis(
                    id="sqlmap-table-candidates",
                    statement="sqlmap enumerated tables in ctfshow_web: ctfshow_user5.",
                    status="supported",
                ),
            ]
        )
        result = {
            "ok": False,
            "tool": "run_sqlmap",
            "summary": "sqlmap timed out for http://example.com/api/v5.php?id=1",
            "execution_time_ms": 240000,
            "data": {
                "effective_url": "http://example.com/api/v5.php?id=1",
                "timed_out": True,
                "current_database": "",
                "tables_by_database": {},
                "columns_by_table": {},
                "suggested_switches": [],
                "artifact_ids": ["sqlmap-artifact-1"],
                "artifact_summaries": [{"id": "sqlmap-artifact-1", "summary": "sqlmap stdout.txt"}],
                "evidence": [],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": False,
            "error": {"code": "sqlmap_timed_out", "summary": "timeout", "recoverable": True},
        }

        apply_result_enrichment(state, result)

        self.assertIn("ctfshow_web", state.planning.next_action_hint or "")
        self.assertIn("ctfshow_user5", state.planning.next_action_hint or "")
        self.assertIn("--columns", state.planning.next_action_hint or "")
        self.assertIn("--hex", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "sqlmap-enumeration-timeout" for item in state.planning.hypotheses))

    def test_sqlmap_http_instability_with_visible_schema_prefers_same_surface_direct_dump(self) -> None:
        state = self._state()
        state.planning.hypotheses.extend(
            [
                Hypothesis(
                    id="sqlmap-current-db-known",
                    statement="sqlmap identified the current database as ctfshow_web.",
                    status="supported",
                ),
                Hypothesis(
                    id="visible-sql-schema",
                    statement="Visible SQL query selects username, password from ctfshow_user5.",
                    status="supported",
                ),
            ]
        )
        result = {
            "ok": False,
            "tool": "run_sqlmap",
            "summary": "sqlmap encountered unstable HTTP error responses",
            "execution_time_ms": 6000,
            "data": {
                "effective_url": "http://example.com/api.php?id=1",
                "http_error_codes": [{"code": 502, "label": "Bad Gateway", "count": 1}],
                "artifact_ids": ["sqlmap-artifact-2"],
                "artifact_summaries": [{"id": "sqlmap-artifact-2", "summary": "sqlmap stdout.txt"}],
                "evidence": [],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": False,
            "error": {"code": "sqlmap_http_errors", "summary": "HTTP 502", "recoverable": True},
        }

        apply_result_enrichment(state, result)

        self.assertIn("-D ctfshow_web -T ctfshow_user5 --dump -C username,password", state.planning.next_action_hint or "")
        self.assertNotIn("sibling endpoint", state.planning.next_action_hint or "")

    def test_dirsearch_backup_hit_updates_recon_hypothesis(self) -> None:
        state = self._state()
        result = {
            "ok": True,
            "tool": "run_dirsearch",
            "summary": "dirsearch found paths",
            "execution_time_ms": 500,
            "data": {
                "hits": [
                    {"path": "/backup.zip", "url": "http://example.com/backup.zip", "status_code": 200},
                    {"path": "/admin", "url": "http://example.com/admin", "status_code": 200},
                ],
                "evidence": [{"id": "dirsearch-hit-1"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, result)

        self.assertEqual(state.planning.challenge_type_guess, "directory_or_backup_leak")
        self.assertIn("/backup.zip", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "backup-leak" for item in state.planning.hypotheses))

    def test_page_summary_promotes_parameterized_endpoint_hint(self) -> None:
        state = self._state()
        result = {
            "ok": True,
            "tool": "fetch_url",
            "summary": "Fetched select page",
            "execution_time_ms": 50,
            "data": {
                "url": "http://example.com/select.php",
                "page_summary": {
                    "links": ["http://example.com/select.php?id=1"],
                    "forms": [],
                    "parameters": ["id"],
                    "request_candidates": [
                        "http://example.com/select.php?id=1",
                        "http://example.com/login.php",
                    ],
                    "parameterized_targets": ["http://example.com/select.php?id=1"],
                },
                "evidence": [{"id": "html-1"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, result)

        self.assertEqual(state.planning.phase, "validation")
        self.assertEqual(state.planning.challenge_type_guess, "sql_injection")
        self.assertIn("sqlmap", state.planning.next_action_hint or "")
        self.assertIn("parameterized request URL", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "parameterized-interface" for item in state.planning.hypotheses))

    def test_page_summary_prioritizes_app_script_when_page_shell_has_no_parameters(self) -> None:
        state = self._state()
        result = {
            "ok": True,
            "tool": "fetch_url",
            "summary": "Fetched client-rendered page",
            "execution_time_ms": 50,
            "data": {
                "url": "http://example.com/select.php",
                "page_summary": {
                    "links": ["http://example.com/select.php"],
                    "forms": [],
                    "scripts": [
                        "http://example.com/js/jquery-3.2.1.min.js",
                        "http://example.com/js/data.js",
                    ],
                    "parameters": [],
                    "request_candidates": [
                        "http://example.com/select.php",
                        "http://example.com/js/jquery-3.2.1.min.js",
                        "http://example.com/js/data.js",
                    ],
                    "parameterized_targets": [],
                },
                "evidence": [{"id": "html-2"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, result)

        self.assertEqual(state.planning.phase, "validation")
        self.assertIn("http://example.com/js/data.js", state.planning.next_action_hint or "")
        self.assertIn("real data request", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "client-script-flow" for item in state.planning.hypotheses))

    def test_landing_page_with_multiple_sibling_routes_promotes_sampling(self) -> None:
        state = self._state()
        result = {
            "ok": True,
            "tool": "fetch_url",
            "summary": "Fetched landing page",
            "execution_time_ms": 50,
            "data": {
                "url": "http://example.com/",
                "page_summary": {
                    "links": [
                        "http://example.com/select-no-waf-1.php",
                        "http://example.com/select-no-waf-2.php",
                        "http://example.com/select-no-waf-3.php",
                    ],
                    "forms": [],
                    "parameters": [],
                    "request_candidates": [
                        "http://example.com/select-no-waf-1.php",
                        "http://example.com/select-no-waf-2.php",
                        "http://example.com/select-no-waf-3.php",
                    ],
                    "parameterized_targets": [],
                },
                "evidence": [{"id": "html-siblings"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, result)

        self.assertEqual(state.planning.phase, "validation")
        self.assertIn("sibling application routes", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "multiple-sibling-routes" for item in state.planning.hypotheses))

    def test_unexplored_sibling_routes_outweigh_first_noisy_branch(self) -> None:
        state = self._state()
        landing_result = {
            "ok": True,
            "tool": "fetch_url",
            "summary": "Fetched landing page",
            "execution_time_ms": 50,
            "data": {
                "url": "http://example.com/",
                "status_code": 200,
                "body_sha256_prefix": "landing0000000001",
                "body_length": 512,
                "page_summary": {
                    "links": [
                        "http://example.com/select-no-waf-1.php",
                        "http://example.com/select-no-waf-2.php",
                        "http://example.com/select-no-waf-3.php",
                        "http://example.com/select-no-waf-4.php",
                    ],
                    "forms": [],
                    "parameters": [],
                    "request_candidates": [
                        "http://example.com/select-no-waf-1.php",
                        "http://example.com/select-no-waf-2.php",
                        "http://example.com/select-no-waf-3.php",
                        "http://example.com/select-no-waf-4.php",
                    ],
                    "parameterized_targets": [],
                },
                "evidence": [{"id": "html-siblings-2"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }
        apply_result_enrichment(state, landing_result)

        noisy_branch_result = {
            "ok": True,
            "tool": "fetch_url",
            "summary": "Fetched first noisy sibling",
            "execution_time_ms": 50,
            "data": {
                "url": "http://example.com/select-no-waf-2.php",
                "status_code": 200,
                "body_sha256_prefix": "noisybranch000001",
                "body_length": 2048,
                "page_summary": {
                    "links": [
                        "http://example.com/select-no-waf-1.php",
                        "http://example.com/select-no-waf-2.php",
                        "http://example.com/select-no-waf-3.php",
                        "http://example.com/select-no-waf-4.php",
                    ],
                    "forms": [],
                    "scripts": ["http://example.com/js/v2.js"],
                    "parameters": [],
                    "request_candidates": [
                        "http://example.com/select-no-waf-1.php",
                        "http://example.com/select-no-waf-2.php",
                        "http://example.com/select-no-waf-3.php",
                        "http://example.com/select-no-waf-4.php",
                        "http://example.com/js/v2.js",
                    ],
                    "parameterized_targets": [],
                },
                "evidence": [{"id": "html-noisy-branch"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, noisy_branch_result)

        self.assertIn("some remain unexplored", state.planning.next_action_hint or "")
        self.assertIn("select-no-waf-4.php", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "unexplored-sibling-routes" for item in state.planning.hypotheses))

    def test_current_request_url_with_query_updates_validation_hint(self) -> None:
        state = self._state()
        result = {
            "ok": True,
            "tool": "manual_request",
            "summary": "Fetched current request",
            "execution_time_ms": 40,
            "data": {
                "url": "http://example.com/view.php?id=1",
                "page_summary": {},
                "evidence": [{"id": "req-1"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, result)

        self.assertEqual(state.planning.phase, "validation")
        self.assertIn("baseline request", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "parameterized-interface" for item in state.planning.hypotheses))

    def test_js_discovered_data_endpoint_is_prioritized_for_sqli(self) -> None:
        state = self._state()
        state.planning.challenge_type_guess = "sql_injection"

        baseline_result = {
            "ok": True,
            "tool": "manual_request",
            "summary": "Fetched page with observed parameter",
            "execution_time_ms": 40,
            "data": {
                "url": "http://example.com/select.php?id=1",
                "status_code": 200,
                "body_sha256_prefix": "baseline000000001",
                "body_length": 512,
                "page_summary": {},
                "evidence": [{"id": "req-1"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }
        apply_result_enrichment(state, baseline_result)

        js_result = {
            "ok": True,
            "tool": "fetch_url",
            "summary": "Fetched javascript asset",
            "execution_time_ms": 30,
            "data": {
                "url": "http://example.com/js/data.js",
                "status_code": 200,
                "body_sha256_prefix": "script00000000001",
                "body_length": 256,
                "page_summary": {
                    "links": [],
                    "forms": [],
                    "parameters": [],
                    "request_candidates": ["http://example.com/api/"],
                    "parameterized_targets": [],
                },
                "evidence": [{"id": "js-1"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, js_result)

        self.assertEqual(state.planning.phase, "exploitation")
        self.assertIn("http://example.com/api/", state.planning.next_action_hint or "")
        self.assertIn("id", state.planning.next_action_hint or "")
        self.assertIn("sqlmap", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "client-data-endpoint" for item in state.planning.hypotheses))

    def test_http_observation_preserves_insecure_tls_flag(self) -> None:
        state = self._state()
        result = {
            "ok": True,
            "tool": "fetch_url",
            "summary": "Fetched HTTPS page with insecure TLS",
            "execution_time_ms": 40,
            "data": {
                "url": "https://example.com/api/?id=1",
                "status_code": 200,
                "body_sha256_prefix": "deadbeef12345678",
                "body_length": 12,
                "insecure_tls_used": True,
                "page_summary": {},
                "evidence": [{"id": "tls-1"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, result)

        self.assertTrue(state.runtime.http_observations[-1]["insecure_tls_used"])

    def test_repeated_identical_parameterized_responses_push_higher_signal_action(self) -> None:
        state = self._state()
        state.planning.challenge_type_guess = "sql_injection"

        for index, url in enumerate(
            (
                "http://example.com/view.php?id=1",
                "http://example.com/view.php?id=2",
                "http://example.com/view.php?id=3",
            ),
            start=1,
        ):
            result = {
                "ok": True,
                "tool": "manual_request",
                "summary": f"Fetched variant {index}",
                "execution_time_ms": 40,
                "data": {
                    "url": url,
                    "status_code": 200,
                    "body_sha256_prefix": "abc123deadbeef00",
                    "body_length": 1024,
                    "page_summary": {},
                    "evidence": [{"id": f"req-{index}"}],
                },
                "artifacts": [],
                "session_updates": {},
                "progress_signal": True,
                "error": None,
            }
            apply_result_enrichment(state, result)

        self.assertEqual(state.planning.phase, "exploitation")
        self.assertIn("Stop spending turns on near-duplicate manual payloads", state.planning.next_action_hint or "")
        self.assertIn("sqlmap", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "low-signal-parameter-testing" for item in state.planning.hypotheses))

    def test_repeated_identical_data_endpoint_responses_explicitly_push_sqlmap(self) -> None:
        state = self._state()
        state.planning.challenge_type_guess = "sql_injection"

        for index, url in enumerate(
            (
                "http://example.com/api/?id=1",
                "http://example.com/api/?id=2",
                "http://example.com/api/?id=3",
            ),
            start=1,
        ):
            result = {
                "ok": True,
                "tool": "fetch_url",
                "summary": f"Fetched API variant {index}",
                "execution_time_ms": 40,
                "data": {
                    "url": url,
                    "status_code": 200,
                    "body_sha256_prefix": "sameapiresponse01",
                    "body_length": 111,
                    "page_summary": {},
                    "evidence": [{"id": f"api-repeat-{index}"}],
                },
                "artifacts": [],
                "session_updates": {},
                "progress_signal": True,
                "error": None,
            }
            apply_result_enrichment(state, result)

        self.assertIn("run sqlmap against the real data endpoint now", state.planning.next_action_hint or "")
        self.assertIn("http://example.com/api/?id=3", state.planning.next_action_hint or "")
        self.assertIn("hand-crafted UNION", state.planning.next_action_hint or "")

    def test_quote_mutated_parameter_divergence_promotes_sqli_suspicion(self) -> None:
        state = self._state()

        baseline_result = {
            "ok": True,
            "tool": "fetch_url",
            "summary": "Fetched baseline parameterized endpoint",
            "execution_time_ms": 30,
            "data": {
                "url": "http://example.com/api/v5.php?id=1",
                "status_code": 200,
                "body_sha256_prefix": "baselinehash00001",
                "body_length": 63,
                "page_summary": {},
                "evidence": [{"id": "baseline-1"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }
        apply_result_enrichment(state, baseline_result)

        mutated_result = {
            "ok": True,
            "tool": "fetch_url",
            "summary": "Fetched quote-mutated parameterized endpoint",
            "execution_time_ms": 30,
            "data": {
                "url": "http://example.com/api/v5.php?id=1%27",
                "status_code": 200,
                "body_sha256_prefix": "mutatedhash000002",
                "body_length": 0,
                "page_summary": {},
                "evidence": [{"id": "mutated-1"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }
        apply_result_enrichment(state, mutated_result)

        self.assertEqual(state.planning.challenge_type_guess, "sql_injection")
        self.assertEqual(state.planning.phase, "exploitation")
        self.assertIn("quote-mutated payload changed the response fingerprint", state.planning.next_action_hint or "")
        self.assertIn("Run sqlmap against this exact request now", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "sqli-suspected" for item in state.planning.hypotheses))
        self.assertTrue(
            any(
                "parameterized_response_divergence" in surface.signal_types
                for surface in state.runtime.sqli_surfaces
            )
        )

    def test_empty_data_endpoint_reuses_observed_parameters(self) -> None:
        state = self._state()
        state.planning.challenge_type_guess = "sql_injection"

        baseline_result = {
            "ok": True,
            "tool": "manual_request",
            "summary": "Fetched page with observed parameter",
            "execution_time_ms": 40,
            "data": {
                "url": "http://example.com/select.php?id=1",
                "status_code": 200,
                "body_sha256_prefix": "baseline000000002",
                "body_length": 512,
                "page_summary": {},
                "evidence": [{"id": "req-2"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }
        apply_result_enrichment(state, baseline_result)

        api_result = {
            "ok": True,
            "tool": "fetch_url",
            "summary": "Fetched empty API baseline",
            "execution_time_ms": 30,
            "data": {
                "url": "http://example.com/api/",
                "status_code": 200,
                "body_sha256_prefix": "emptyapi000000001",
                "body_length": 0,
                "page_summary": {
                    "links": [],
                    "forms": [],
                    "parameters": [],
                    "request_candidates": [],
                    "parameterized_targets": [],
                },
                "evidence": [{"id": "api-1"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, api_result)

        self.assertEqual(state.planning.phase, "exploitation")
        self.assertIn("empty baseline response", state.planning.next_action_hint or "")
        self.assertIn("id", state.planning.next_action_hint or "")
        self.assertIn("http://example.com/api/?id=1", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "empty-data-endpoint-needs-parameters" for item in state.planning.hypotheses))

    def test_visible_sql_query_in_artifact_updates_hint(self) -> None:
        state = self._state()
        result = {
            "ok": True,
            "tool": "read_artifact",
            "summary": "Read saved HTML artifact",
            "execution_time_ms": 10,
            "data": {
                "artifact_id": "demo-artifact",
                "text": """
                <pre>
                $sql = "select username,password from user where username !='flag' and id = '".$_GET['id']."' limit 1;";
                </pre>
                """,
                "evidence": [{"id": "artifact-1"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, result)

        self.assertEqual(state.planning.challenge_type_guess, "sql_injection")
        self.assertEqual(state.planning.phase, "exploitation")
        self.assertIn("effectively confirmed", state.planning.next_action_hint or "")
        self.assertIn("table user", state.planning.next_action_hint or "")
        self.assertIn("username, password", state.planning.next_action_hint or "")
        self.assertIn("sqlmap", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "visible-sql-query" for item in state.planning.hypotheses))
        self.assertTrue(any(item.id == "visible-sql-schema" for item in state.planning.hypotheses))

    def test_visible_sql_query_in_fetch_response_updates_hint(self) -> None:
        state = self._state()
        result = {
            "ok": True,
            "tool": "fetch_url",
            "summary": "Fetched HTML page with inline SQL snippet",
            "execution_time_ms": 20,
            "data": {
                "url": "http://example.com/select-no-waf-4.php",
                "status_code": 200,
                "body_sha256_prefix": "visiblesql0000001",
                "body_length": 4096,
                "body_text_preview": """
                <pre>
                $sql = "select username,password from user where username !='flag' and id = '".$_GET['id']."' limit 1;";
                </pre>
                """,
                "page_summary": {
                    "links": [],
                    "forms": [],
                    "parameters": ["id"],
                    "request_candidates": ["http://example.com/api/v4.php?id="],
                    "parameterized_targets": ["http://example.com/api/v4.php?id="],
                },
                "evidence": [{"id": "visible-fetch-1"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, result)

        self.assertEqual(state.planning.challenge_type_guess, "sql_injection")
        self.assertEqual(state.planning.phase, "exploitation")
        self.assertIn("sqlmap", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "visible-sql-query" for item in state.planning.hypotheses))

    def test_visible_sql_query_preserves_observed_data_endpoint_hint(self) -> None:
        state = self._state()
        state.planning.challenge_type_guess = "sql_injection"

        baseline_result = {
            "ok": True,
            "tool": "manual_request",
            "summary": "Observed parameterized page request",
            "execution_time_ms": 40,
            "data": {
                "url": "http://example.com/select.php?id=1",
                "status_code": 200,
                "body_sha256_prefix": "baseline000000003",
                "body_length": 512,
                "page_summary": {},
                "evidence": [{"id": "req-3"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }
        apply_result_enrichment(state, baseline_result)

        api_result = {
            "ok": True,
            "tool": "fetch_url",
            "summary": "Fetched API endpoint",
            "execution_time_ms": 30,
            "data": {
                "url": "http://example.com/api/",
                "status_code": 200,
                "body_sha256_prefix": "emptyapi000000002",
                "body_length": 0,
                "page_summary": {
                    "links": [],
                    "forms": [],
                    "parameters": [],
                    "request_candidates": [],
                    "parameterized_targets": [],
                },
                "evidence": [{"id": "api-2"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }
        apply_result_enrichment(state, api_result)

        visible_sql_result = {
            "ok": True,
            "tool": "read_artifact",
            "summary": "Read saved HTML artifact",
            "execution_time_ms": 10,
            "data": {
                "artifact_id": "demo-artifact",
                "text": """
                <pre>
                $sql = "select username,password from user where username !='flag' and id = '".$_GET['id']."' limit 1;";
                </pre>
                """,
                "evidence": [{"id": "artifact-2"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, visible_sql_result)

        self.assertIn("http://example.com/api/", state.planning.next_action_hint or "")
        self.assertIn("id", state.planning.next_action_hint or "")
        self.assertIn("sqlmap", state.planning.next_action_hint or "")
        self.assertIn("rather than revisiting wrapper pages", state.planning.next_action_hint or "")

    def test_parameterized_db_error_surface_pushes_direct_sqlmap_hint(self) -> None:
        state = self._state()
        result = {
            "ok": True,
            "tool": "manual_request",
            "summary": "Fetched concrete error surface",
            "execution_time_ms": 30,
            "data": {
                "url": "http://example.com/api/v2.php?id=1",
                "status_code": 200,
                "body_sha256_prefix": "queryerror0000001",
                "body_length": 367,
                "db_errors": ["query result bool dereference"],
                "page_summary": {},
                "evidence": [{"id": "db-error-surface"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, result)

        self.assertEqual(state.planning.challenge_type_guess, "sql_injection")
        self.assertEqual(state.planning.phase, "exploitation")
        self.assertIn("primary SQLi surface", state.planning.next_action_hint or "")
        self.assertIn("run sqlmap against this exact request now", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "db-error-parameterized-endpoint" for item in state.planning.hypotheses))
        self.assertTrue(
            any(
                item.id == "sqli-suspected" and item.status == "supported"
                for item in state.planning.hypotheses
            )
        )
        self.assertEqual(len(state.runtime.sqli_surfaces), 1)
        self.assertEqual(state.runtime.sqli_surfaces[0].url, "http://example.com/api/v2.php?id=1")
        self.assertEqual(state.runtime.sqli_surfaces[0].parameter_names, ["id"])
        self.assertEqual(state.runtime.sqli_surfaces[0].db_error_markers, ["query result bool dereference"])

    def test_repeated_fallback_404_pages_set_generic_error_hint(self) -> None:
        state = self._state()
        state.planning.challenge_type_guess = "directory_or_backup_leak"

        for index, path in enumerate(("/", "/robots.txt", "/flag"), start=1):
            result = {
                "ok": False,
                "tool": "fetch_url",
                "summary": f"Fetched {path}",
                "execution_time_ms": 40,
                "data": {
                    "url": f"http://example.com{path}",
                    "status_code": 404,
                    "body_sha256_prefix": "deadbeef12345678",
                    "body_length": 512,
                    "page_summary": {
                        "forms": [],
                        "links": [],
                        "parameters": [],
                        "request_candidates": [],
                        "parameterized_targets": [],
                    },
                    "evidence": [{"id": f"404-{index}"}],
                },
                "artifacts": [],
                "session_updates": {},
                "progress_signal": False,
                "error": {"code": "http_404", "summary": "not found", "recoverable": False},
            }
            apply_result_enrichment(state, result)

        self.assertIsNone(state.planning.challenge_type_guess)
        self.assertIn("same fallback 404 page", state.planning.next_action_hint or "")
        self.assertTrue(any(item.id == "generic-fallback-page" for item in state.planning.hypotheses))

    def test_flag_candidates_flow_into_state_summary_and_report(self) -> None:
        state = self._state()
        result = {
            "ok": True,
            "tool": "extract_indicators",
            "summary": "Indicators: flags=1",
            "execution_time_ms": 10,
            "data": {
                "flags": ["flag{demo-candidate}"],
                "evidence": [{"id": "flag-candidate"}],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, result)
        summary = build_state_summary(state, RunConfig())
        final_output = build_final_output(state, "No final answer yet")
        report = render_markdown_report(state, final_output)

        self.assertIn("flag{demo-candidate}", summary)
        self.assertEqual(state.planning.phase, "verification")
        self.assertEqual(final_output["final_status"], "success")
        self.assertEqual(final_output["flag_status"], "candidate")
        self.assertIn("flag{demo-candidate}", final_output["flag_candidates"])
        self.assertIn("# 运行报告", report)
        self.assertIn("## 任务结论", report)
        self.assertIn("## 利用路径", report)
        self.assertIn("候选 Flag `flag{demo-candidate}`", report)
        self.assertIn("按课堂展示口径将其作为成功结果展示", report)
        self.assertNotIn("## 已支持假设", report)
        self.assertNotIn("## 进行中假设", report)

    def test_confirmed_attack_path_is_not_reported_as_failed(self) -> None:
        state = self._state()
        result = {
            "ok": True,
            "tool": "run_sqlmap",
            "summary": "sqlmap found injection",
            "execution_time_ms": 1000,
            "data": {
                "dbms": "SQLite",
                "injection_points": [
                    {
                        "parameter": "id",
                        "place": "GET",
                        "techniques": [{"type": "boolean-based blind"}],
                    }
                ],
                "evidence": [
                    {
                        "id": "sqlmap-injection-1",
                        "source_tool": "run_sqlmap",
                        "summary": "Parameter id (GET) is injectable via boolean-based blind",
                        "tags": ["sqli", "injection"],
                        "url": None,
                        "artifact_ids": [],
                        "confidence": 0.95,
                    }
                ],
            },
            "artifacts": [],
            "session_updates": {},
            "progress_signal": True,
            "error": None,
        }

        apply_result_enrichment(state, result)
        final_output = build_final_output(state, "")
        report = render_markdown_report(state, final_output)

        self.assertEqual(final_output["final_status"], "path_confirmed")
        self.assertIn("本次运行尚未直接拿到 Flag", report)
        self.assertIn("## 补充信息", report)

    def test_budget_exhausted_path_confirmed_summary_is_explicit(self) -> None:
        state = self._state()
        state.planning.challenge_type_guess = "sql_injection"
        state.planning.phase = "verification"
        state.runtime.stop_reason = "budget_exhausted"
        state.evidence.append(
            EvidenceItem(
                id="sqlmap-ev-1",
                source_tool="run_sqlmap",
                summary="Parameter id (GET) is injectable via time-based blind",
                tags=["sqli", "injection"],
            )
        )

        final_output = build_final_output(state, "")
        report = render_markdown_report(state, final_output)

        self.assertEqual(final_output["final_status"], "path_confirmed")
        self.assertIn("预算上限前尚未拿到 Flag", final_output["display_summary"])
        self.assertIn("预算上限前尚未拿到 Flag", report)

    def test_report_localizes_common_english_hints(self) -> None:
        state = self._state()
        state.planning.phase = "exploitation"
        state.planning.challenge_type_guess = "sql_injection"
        state.planning.next_action_hint = (
            "Client-side code exposed a data endpoint at http://example.com/api/. "
            "Pivot to that endpoint instead of the surrounding HTML page shell. "
            "Retry it with observed parameters such as id (for example http://example.com/api/?id=1), "
            "compare baseline vs quote-mutated responses, and confirm promising behavior with sqlmap "
            "against the data endpoint itself."
        )

        final_output = build_final_output(state, "")
        report = render_markdown_report(state, final_output)

        self.assertIn("客户端代码暴露了一个数据接口", report)
        self.assertIn("不要继续围绕外层 HTML 壳页面打转", report)
        self.assertNotIn("Client-side code exposed a data endpoint", report)

    def test_report_localizes_sqlmap_evidence_lines(self) -> None:
        state = self._state()
        state.evidence.extend(
            [
                EvidenceItem(
                    id="sqlmap-ev-1",
                    source_tool="run_sqlmap",
                    summary="Parameter id (GET) is injectable via time-based blind",
                    tags=["sqli", "injection"],
                ),
                EvidenceItem(
                    id="sqlmap-ev-2",
                    source_tool="run_sqlmap",
                    summary="Detected back-end DBMS: MySQL >= 5.0.12 (MariaDB fork)",
                    tags=["sqli", "dbms"],
                ),
                EvidenceItem(
                    id="sqlmap-ev-3",
                    source_tool="run_sqlmap",
                    summary="Current database: ctfshow_web",
                    tags=["sqli", "database"],
                ),
                EvidenceItem(
                    id="sqlmap-ev-4",
                    source_tool="run_sqlmap",
                    summary="Enumerated tables in database ctfshow_web: ctfshow_user5",
                    tags=["sqli", "tables"],
                ),
            ]
        )

        final_output = build_final_output(state, "")
        report = render_markdown_report(state, final_output)

        self.assertIn("参数 `id`（GET）已确认可通过时间盲注利用。", report)
        self.assertIn("后端数据库：MySQL >= 5.0.12 (MariaDB fork)", report)
        self.assertIn("自动化枚举确认当前数据库为 `ctfshow_web`。", report)
        self.assertIn("枚举到数据库 ctfshow_web 中的表：ctfshow_user5。", report)
        self.assertNotIn("Enumerated tables in database", report)

    def test_report_localizes_structured_text_and_transport_instability(self) -> None:
        state = self._state()
        state.planning.hypotheses.append(
            Hypothesis(
                id="sqlmap-transport-instability",
                statement="sqlmap encountered transport instability while testing http://example.com/api/?id=1.",
                status="supported",
            )
        )
        state.evidence.append(
            EvidenceItem(
                id="text-ev",
                source_tool="fetch_url",
                summary="Structured text endpoint signals discovered: 2 request candidate(s)",
                tags=["text"],
            )
        )

        final_output = build_final_output(state, "")
        report = render_markdown_report(state, final_output)

        self.assertIn("发现结构化文本端点线索", report)
        self.assertIn("传输层不稳定问题", report)

    def test_report_localizes_sibling_route_hint(self) -> None:
        state = self._state()
        state.planning.phase = "validation"
        state.planning.next_action_hint = (
            "The current landing page exposes several sibling application routes "
            "(http://example.com/select-no-waf-1.php, http://example.com/select-no-waf-2.php, http://example.com/select-no-waf-3.php). "
            "Fetch a few of them and compare visible SQL snippets, return logic, or parameter flows "
            "before committing to the first link."
        )

        final_output = build_final_output(state, "")
        report = render_markdown_report(state, final_output)

        self.assertIn("当前落地页暴露了多个同级应用路由", report)
        self.assertNotIn("The current landing page exposes several sibling application routes", report)

    def test_report_localizes_recovered_flag_summary_and_empty_endpoint_hypothesis(self) -> None:
        state = self._state()
        state.planning.phase = "done"
        state.planning.challenge_type_guess = "sql_injection"
        state.planning.hypotheses.append(
            Hypothesis(
                id="empty-data-endpoint-needs-parameters",
                statement=(
                    "The data endpoint http://example.com/api/ likely expects query parameters "
                    "because the empty baseline response had no body."
                ),
                status="supported",
            )
        )

        final_output = build_final_output(state, "Recovered flag: flag{demo}")
        report = render_markdown_report(state, final_output)

        self.assertEqual(final_output["flag_status"], "candidate")
        self.assertIn("候选 Flag `flag{demo}`", report)
        self.assertIn("数据接口 http://example.com/api/ 很可能需要查询参数", report)

    def test_report_deduplicates_key_evidence_and_builds_classroom_sections(self) -> None:
        state = self._state()
        state.planning.challenge_type_guess = "sql_injection"
        state.planning.phase = "verification"
        state.planning.hypotheses.extend(
            [
                Hypothesis(
                    id="visible-sql-schema",
                    statement="Visible SQL query selects username, password from ctfshow_user5.",
                    status="supported",
                ),
                Hypothesis(
                    id="sqlmap-confirmed-endpoint",
                    statement="sqlmap confirmed injection on http://example.com/api/v5.php?id=1.",
                    status="supported",
                ),
                Hypothesis(
                    id="sqlmap-current-db-known",
                    statement="sqlmap identified the current database as ctfshow_web.",
                    status="supported",
                ),
            ]
        )
        state.evidence.extend(
            [
                EvidenceItem(
                    id="sqlmap-ev-1",
                    source_tool="run_sqlmap",
                    summary="Parameter id (GET) is injectable via boolean-based blind, time-based blind",
                    tags=["sqli", "injection"],
                ),
                EvidenceItem(
                    id="sqlmap-ev-2",
                    source_tool="run_sqlmap",
                    summary="Parameter id (GET) is injectable via boolean-based blind, time-based blind",
                    tags=["sqli", "injection"],
                ),
                EvidenceItem(
                    id="sqlmap-ev-3",
                    source_tool="run_sqlmap",
                    summary="Detected back-end DBMS: MySQL >= 5.0.12 (MariaDB fork)",
                    tags=["sqli", "dbms"],
                ),
            ]
        )

        final_output = build_final_output(state, "Recovered flag candidate: flag{demo}")
        report = render_markdown_report(state, final_output)

        self.assertIn("## 漏洞与利用要点", report)
        self.assertIn("## 利用路径", report)
        self.assertIn("## 关键证据", report)
        self.assertIn("目标表：`ctfshow_user5`（列：username, password）", report)
        self.assertEqual(report.count("参数 `id`（GET）已确认可通过布尔盲注、时间盲注利用。"), 1)


if __name__ == "__main__":
    unittest.main()
