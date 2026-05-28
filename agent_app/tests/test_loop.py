import unittest

from agent_app.guardrails.permissions import PermissionManager
from agent_app.runtime.loop import run_agent_loop
from agent_app.runtime.state import AgentResponse, ArtifactRecord, ChallengeInput, Hypothesis, RunConfig, ToolCall
from agent_app.tools.registry import register_default_tools
from agent_app.tools.router import ToolRouter


def _challenge() -> ChallengeInput:
    return ChallengeInput(
        target_url="http://example.com/",
        description="run",
    )


class AgentLoopTests(unittest.TestCase):
    def test_loop_writes_tool_results_back_and_finishes(self) -> None:
        def fake_model(messages: list[dict[str, object]], state) -> AgentResponse:
            if state.runtime.turn_count == 0:
                return AgentResponse(
                    content="Call echo",
                    tool_calls=[ToolCall(id="tool-1", name="echo", input={"text": "ok"})],
                    stop_reason="tool_use",
                )

            last_result = messages[-1]["content"][0]["content"]
            return AgentResponse(content=f"Final: {last_result}", stop_reason="end_turn")

        router = ToolRouter()
        register_default_tools(router)
        permissions = PermissionManager(allowed_tools={"echo"})

        state, output = run_agent_loop(
            challenge=_challenge(),
            model=fake_model,
            router=router,
            permissions=permissions,
            config=RunConfig(),
        )

        self.assertEqual(output, "Final: ok")
        self.assertEqual(state.runtime.turn_count, 2)
        self.assertEqual(state.conversation.messages[-3]["role"], "assistant")
        self.assertEqual(state.conversation.messages[-2]["content"][0]["content"], "ok")

    def test_loop_continues_after_max_tokens_and_concatenates_output(self) -> None:
        def fake_model(_messages: list[dict[str, object]], state) -> AgentResponse:
            if state.runtime.turn_count == 0:
                return AgentResponse(content="Hello ", stop_reason="max_tokens")
            return AgentResponse(content="world", stop_reason="end_turn")

        router = ToolRouter()
        register_default_tools(router)
        permissions = PermissionManager(allowed_tools={"echo"})

        state, output = run_agent_loop(
            challenge=_challenge(),
            model=fake_model,
            router=router,
            permissions=permissions,
            config=RunConfig(),
        )

        self.assertEqual(output, "Hello world")
        self.assertEqual(state.runtime.turn_count, 2)
        self.assertEqual(state.conversation.messages[-2]["role"], "user")
        self.assertIn("Continue exactly", state.conversation.messages[-2]["content"])

    def test_loop_stops_after_done_phase_with_flag_candidate(self) -> None:
        def fake_model(_messages: list[dict[str, object]], state) -> AgentResponse:
            if state.runtime.turn_count == 0:
                return AgentResponse(
                    content="Extract possible flag",
                    tool_calls=[ToolCall(id="tool-1", name="extract_indicators", input={"text": "flag{demo-stop}"})],
                    stop_reason="tool_use",
                )
            return AgentResponse(
                content="Mark challenge as complete",
                tool_calls=[
                    ToolCall(
                        id="tool-2",
                        name="update_plan_state",
                        input={
                            "phase": "done",
                            "challenge_type_guess": "sql_injection",
                            "next_action_hint": "Flag captured via SQL injection in the id parameter.",
                        },
                    )
                ],
                stop_reason="tool_use",
            )

        router = ToolRouter()
        register_default_tools(router)
        permissions = PermissionManager(allowed_tools={"extract_indicators", "update_plan_state"})

        state, output = run_agent_loop(
            challenge=_challenge(),
            model=fake_model,
            router=router,
            permissions=permissions,
            config=RunConfig(max_turns=4),
        )

        self.assertEqual(state.runtime.turn_count, 2)
        self.assertEqual(state.runtime.stop_reason, "flag_captured")
        self.assertEqual(state.runtime.verified_flag, "flag{demo-stop}")
        self.assertEqual(output, "Recovered flag: flag{demo-stop}")

    def test_loop_synthesizes_handoff_when_turn_budget_is_exhausted(self) -> None:
        def fake_model(_messages: list[dict[str, object]], _state) -> AgentResponse:
            return AgentResponse(
                content="Update plan with the strongest next action.",
                tool_calls=[
                    ToolCall(
                        id="tool-1",
                        name="update_plan_state",
                        input={
                            "phase": "exploitation",
                            "challenge_type_guess": "sql_injection",
                            "next_action_hint": (
                                "A parameterized endpoint is exposed at http://example.com/view.php?id=1. "
                                "Probe parameters such as id with a baseline request and a quote-mutated variant, "
                                "then confirm promising inputs with sqlmap using the observed parameterized request "
                                "URL or body, not just the bare path."
                            ),
                        },
                    )
                ],
                stop_reason="tool_use",
            )

        router = ToolRouter()
        register_default_tools(router)
        permissions = PermissionManager(allowed_tools={"update_plan_state"})

        state, output = run_agent_loop(
            challenge=_challenge(),
            model=fake_model,
            router=router,
            permissions=permissions,
            config=RunConfig(max_turns=1),
        )

        self.assertEqual(state.runtime.stop_reason, "budget_exhausted")
        self.assertIn("A parameterized endpoint is exposed", output)

    def test_loop_blocks_near_duplicate_low_signal_http_probes(self) -> None:
        def fake_model(_messages: list[dict[str, object]], state) -> AgentResponse:
            if state.runtime.turn_count == 0:
                state.planning.hypotheses.append(
                    Hypothesis(
                        id="low-signal-parameter-testing",
                        statement="Multiple parameter variations return the same response fingerprint.",
                        status="supported",
                    )
                )
                state.runtime.http_observations.extend(
                    [
                        {
                            "url": "http://example.com/api/?id=1",
                            "path": "/api/",
                            "status_code": 200,
                            "body_sha256_prefix": "deadbeef12345678",
                        },
                        {
                            "url": "http://example.com/api/?id=2",
                            "path": "/api/",
                            "status_code": 200,
                            "body_sha256_prefix": "deadbeef12345678",
                        },
                        {
                            "url": "http://example.com/api/?id=3",
                            "path": "/api/",
                            "status_code": 200,
                            "body_sha256_prefix": "deadbeef12345678",
                        },
                    ]
                )
                return AgentResponse(
                    content="Repeat probe",
                    tool_calls=[ToolCall(id="tool-1", name="manual_request", input={"url": "http://example.com/api/?id=4"})],
                    stop_reason="tool_use",
                )

            last_result = _messages[-1]["content"][0]["content"]
            return AgentResponse(content=f"Final: {last_result}", stop_reason="end_turn")

        router = ToolRouter()
        register_default_tools(router)
        permissions = PermissionManager(allowed_tools={"manual_request"})

        state, output = run_agent_loop(
            challenge=_challenge(),
            model=fake_model,
            router=router,
            permissions=permissions,
            config=RunConfig(max_turns=2),
        )

        self.assertIn("Blocked near-duplicate probing of /api/", output)
        self.assertEqual(state.conversation.messages[-2]["content"][0]["data"]["url"], "http://example.com/api/?id=4")

    def test_loop_blocks_repeated_parameterized_probes_on_suspected_sqli_surface(self) -> None:
        def fake_model(_messages: list[dict[str, object]], state) -> AgentResponse:
            if state.runtime.turn_count == 0:
                state.planning.hypotheses.append(
                    Hypothesis(
                        id="db-error-parameterized-endpoint",
                        statement=(
                            "A concrete parameterized request to http://example.com/api/v2.php?id=1 "
                            "returned database error markers (query result bool dereference)."
                        ),
                        status="supported",
                    )
                )
                state.runtime.http_observations.extend(
                    [
                        {
                            "url": "http://example.com/api/v2.php?id=1",
                            "path": "/api/v2.php",
                            "status_code": 200,
                            "body_sha256_prefix": "deadbeef12345678",
                        },
                    ]
                )
                return AgentResponse(
                    content="Repeat parameterized probe",
                    tool_calls=[
                        ToolCall(
                            id="tool-1",
                            name="manual_request",
                            input={"url": "http://example.com/api/v2.php?id=2"},
                        )
                    ],
                    stop_reason="tool_use",
                )

            last_result = _messages[-1]["content"][0]["content"]
            return AgentResponse(content=f"Final: {last_result}", stop_reason="end_turn")

        router = ToolRouter()
        register_default_tools(router)
        permissions = PermissionManager(allowed_tools={"manual_request"})

        state, output = run_agent_loop(
            challenge=_challenge(),
            model=fake_model,
            router=router,
            permissions=permissions,
            config=RunConfig(max_turns=2),
        )

        self.assertIn("Blocked repeated parameterized probing of /api/v2.php", output)
        self.assertEqual(
            state.conversation.messages[-2]["content"][0]["data"]["url"],
            "http://example.com/api/v2.php?id=2",
        )

    def test_loop_blocks_manual_followup_after_sqlmap_enumeration_lead(self) -> None:
        def fake_model(_messages: list[dict[str, object]], state) -> AgentResponse:
            if state.runtime.turn_count == 0:
                state.planning.hypotheses.extend(
                    [
                        Hypothesis(
                            id="sqlmap-confirmed-endpoint",
                            statement="sqlmap confirmed injection on http://example.com/api/v4.php?id=1.",
                            status="supported",
                        ),
                        Hypothesis(
                            id="sqlmap-current-db-known",
                            statement="sqlmap identified the current database as ctfshow_web.",
                            status="supported",
                        ),
                    ]
                )
                return AgentResponse(
                    content="Try manual union anyway",
                    tool_calls=[
                        ToolCall(
                            id="tool-1",
                            name="fetch_url",
                            input={"url": "http://example.com/api/v4.php?id=1' union select 1,2-- -"},
                        )
                    ],
                    stop_reason="tool_use",
                )

            last_result = _messages[-1]["content"][0]["content"]
            return AgentResponse(content=f"Final: {last_result}", stop_reason="end_turn")

        router = ToolRouter()
        register_default_tools(router)
        permissions = PermissionManager(allowed_tools={"fetch_url"})

        state, output = run_agent_loop(
            challenge=_challenge(),
            model=fake_model,
            router=router,
            permissions=permissions,
            config=RunConfig(max_turns=2),
        )

        self.assertIn("Blocked manual follow-up on /api/v4.php", output)
        self.assertEqual(
            state.conversation.messages[-2]["content"][0]["data"]["url"],
            "http://example.com/api/v4.php?id=1%27+union+select+1%2C2--+-",
        )

    def test_loop_blocks_rereading_same_db_error_artifact(self) -> None:
        def fake_model(_messages: list[dict[str, object]], state) -> AgentResponse:
            if state.runtime.turn_count == 0:
                state.planning.hypotheses.append(
                    Hypothesis(
                        id="db-error-parameterized-endpoint",
                        statement=(
                            "A concrete parameterized request to http://example.com/api/v2.php?id=1 "
                            "returned database error markers (query result bool dereference)."
                        ),
                        status="supported",
                    )
                )
                state.artifacts.append(
                    ArtifactRecord(
                        id="artifact-1",
                        kind="http_body",
                        path="/tmp/artifact-1.txt",
                        source_tool="fetch_url",
                        summary="Saved HTTP body from http://example.com/api/v2.php?id=1",
                    )
                )
                return AgentResponse(
                    content="Read the same body again",
                    tool_calls=[ToolCall(id="tool-1", name="read_artifact", input={"artifact_id": "artifact-1"})],
                    stop_reason="tool_use",
                )

            last_result = _messages[-1]["content"][0]["content"]
            return AgentResponse(content=f"Final: {last_result}", stop_reason="end_turn")

        router = ToolRouter()
        register_default_tools(router)
        permissions = PermissionManager(allowed_tools={"read_artifact"})

        state, output = run_agent_loop(
            challenge=_challenge(),
            model=fake_model,
            router=router,
            permissions=permissions,
            config=RunConfig(max_turns=2),
        )

        self.assertIn("Blocked rereading the same DB-error response body", output)
        self.assertEqual(state.conversation.messages[-2]["content"][0]["data"]["artifact_id"], "artifact-1")

    def test_loop_blocks_rereading_sqlmap_stdout_when_structured_state_is_enough(self) -> None:
        def fake_model(_messages: list[dict[str, object]], state) -> AgentResponse:
            if state.runtime.turn_count == 0:
                state.planning.hypotheses.extend(
                    [
                        Hypothesis(
                            id="sqlmap-confirmed-endpoint",
                            statement="sqlmap confirmed injection on http://example.com/api/v5.php?id=0.",
                            status="supported",
                        ),
                        Hypothesis(
                            id="sqlmap-current-db-known",
                            statement="sqlmap identified the current database as ctfshow_web.",
                            status="supported",
                        ),
                    ]
                )
                state.artifacts.append(
                    ArtifactRecord(
                        id="artifact-sqlmap",
                        kind="stdout",
                        path="/tmp/sqlmap-stdout.txt",
                        source_tool="run_sqlmap",
                        summary="sqlmap stdout.txt",
                    )
                )
                return AgentResponse(
                    content="Read sqlmap stdout again",
                    tool_calls=[ToolCall(id="tool-1", name="read_artifact", input={"artifact_id": "artifact-sqlmap"})],
                    stop_reason="tool_use",
                )

            last_result = _messages[-1]["content"][0]["content"]
            return AgentResponse(content=f"Final: {last_result}", stop_reason="end_turn")

        router = ToolRouter()
        register_default_tools(router)
        permissions = PermissionManager(allowed_tools={"read_artifact"})

        state, output = run_agent_loop(
            challenge=_challenge(),
            model=fake_model,
            router=router,
            permissions=permissions,
            config=RunConfig(max_turns=2),
        )

        self.assertIn("Blocked rereading sqlmap stdout artifact", output)
        self.assertEqual(
            state.conversation.messages[-2]["content"][0]["data"]["artifact_id"],
            "artifact-sqlmap",
        )

    def test_loop_blocks_broad_sqlmap_followup_when_visible_schema_already_leaked(self) -> None:
        def fake_model(_messages: list[dict[str, object]], state) -> AgentResponse:
            if state.runtime.turn_count == 0:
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
                return AgentResponse(
                    content="Enumerate tables first",
                    tool_calls=[
                        ToolCall(
                            id="tool-1",
                            name="run_sqlmap",
                            input={
                                "url": "http://example.com/api/v5.php?id=0",
                                "sqlmap_args": ["--tables"],
                            },
                        )
                    ],
                    stop_reason="tool_use",
                )

            last_result = _messages[-1]["content"][0]["content"]
            return AgentResponse(content=f"Final: {last_result}", stop_reason="end_turn")

        router = ToolRouter()
        register_default_tools(router)
        permissions = PermissionManager(allowed_tools={"run_sqlmap"})

        state, output = run_agent_loop(
            challenge=_challenge(),
            model=fake_model,
            router=router,
            permissions=permissions,
            config=RunConfig(max_turns=2),
        )

        self.assertIn("Blocked broad sqlmap follow-up", output)
        self.assertIn("-D ctfshow_web -T ctfshow_user5 --dump -C username,password", output)

    def test_loop_blocks_redundant_plan_update_on_more_specific_sqlmap_lane(self) -> None:
        def fake_model(_messages: list[dict[str, object]], state) -> AgentResponse:
            if state.runtime.turn_count == 0:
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
                return AgentResponse(
                    content="Rewrite plan more generally",
                    tool_calls=[
                        ToolCall(
                            id="tool-1",
                            name="update_plan_state",
                            input={
                                "next_action_hint": "继续进行表格和列的枚举，优先尝试获取 ctfshow_user5 表的 username、password 列数据。",
                            },
                        )
                    ],
                    stop_reason="tool_use",
                )

            last_result = _messages[-1]["content"][0]["content"]
            return AgentResponse(content=f"Final: {last_result}", stop_reason="end_turn")

        router = ToolRouter()
        register_default_tools(router)
        permissions = PermissionManager(allowed_tools={"update_plan_state"})

        state, output = run_agent_loop(
            challenge=_challenge(),
            model=fake_model,
            router=router,
            permissions=permissions,
            config=RunConfig(max_turns=2),
        )

        self.assertIn("Blocked redundant plan rewrite", output)
        self.assertIn("--dump -C username,password", state.planning.next_action_hint or "")

    def test_loop_blocks_branching_after_sqlmap_timeout_on_high_signal_surface(self) -> None:
        def fake_model(_messages: list[dict[str, object]], state) -> AgentResponse:
            if state.runtime.turn_count == 0:
                state.planning.hypotheses.extend(
                    [
                        Hypothesis(
                            id="db-error-parameterized-endpoint",
                            statement=(
                                "A concrete parameterized request to http://example.com/api/v2.php?id=1 "
                                "returned database error markers (query result bool dereference)."
                            ),
                            status="supported",
                        ),
                        Hypothesis(
                            id="sqlmap-timeout",
                            statement="sqlmap timed out while testing http://example.com/api/v2.php?id=1.",
                            status="supported",
                        ),
                    ]
                )
                return AgentResponse(
                    content="Branch to sibling page",
                    tool_calls=[
                        ToolCall(
                            id="tool-1",
                            name="fetch_url",
                            input={"url": "http://example.com/select-no-waf-3.php"},
                        )
                    ],
                    stop_reason="tool_use",
                )

            last_result = _messages[-1]["content"][0]["content"]
            return AgentResponse(content=f"Final: {last_result}", stop_reason="end_turn")

        router = ToolRouter()
        register_default_tools(router)
        permissions = PermissionManager(allowed_tools={"fetch_url"})

        state, output = run_agent_loop(
            challenge=_challenge(),
            model=fake_model,
            router=router,
            permissions=permissions,
            config=RunConfig(max_turns=2),
        )

        self.assertIn("Blocked branching from the timed-out high-signal SQLi surface", output)
        self.assertEqual(
            state.conversation.messages[-2]["content"][0]["data"]["url"],
            "http://example.com/select-no-waf-3.php",
        )

    def test_loop_blocks_manual_followup_after_timed_out_sqlmap_enumeration(self) -> None:
        def fake_model(_messages: list[dict[str, object]], state) -> AgentResponse:
            if state.runtime.turn_count == 0:
                state.planning.hypotheses.extend(
                    [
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
                        Hypothesis(
                            id="sqlmap-enumeration-timeout",
                            statement="sqlmap 在枚举 ctfshow_web.ctfshow_user5 的列名阶段发生超时，需要继续沿同一条 sqlmap 利用链重试。",
                            status="supported",
                        ),
                    ]
                )
                return AgentResponse(
                    content="Try order by manually",
                    tool_calls=[
                        ToolCall(
                            id="tool-1",
                            name="fetch_url",
                            input={"url": "http://example.com/api/v5.php?id=1' order by 1 -- -"},
                        )
                    ],
                    stop_reason="tool_use",
                )

            last_result = _messages[-1]["content"][0]["content"]
            return AgentResponse(content=f"Final: {last_result}", stop_reason="end_turn")

        router = ToolRouter()
        register_default_tools(router)
        permissions = PermissionManager(allowed_tools={"fetch_url"})

        state, output = run_agent_loop(
            challenge=_challenge(),
            model=fake_model,
            router=router,
            permissions=permissions,
            config=RunConfig(max_turns=2),
        )

        self.assertIn("last targeted enumeration step timed out", output)
        self.assertIn("retry targeted sqlmap enumeration", output)
        self.assertEqual(
            state.conversation.messages[-2]["content"][0]["data"]["url"],
            "http://example.com/api/v5.php?id=1%27+order+by+1+--+-",
        )


if __name__ == "__main__":
    unittest.main()
