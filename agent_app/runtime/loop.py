from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib import parse

from agent_app.guardrails.permissions import PermissionManager
from agent_app.planning.enrichment import apply_result_enrichment
from agent_app.recovery.retry import retry_sync
from agent_app.runtime.prompt_pipeline import build_context
from agent_app.runtime.session import apply_session_updates
from agent_app.runtime.state import (
    AgentResponse,
    AgentState,
    ChallengeInput,
    RunConfig,
    ToolCall,
    ToolResult,
    artifact_from_mapping,
    assistant_message,
    continuation_message,
    create_initial_state,
    evidence_from_mapping,
    tool_result_entry,
    tool_result_message,
)
from agent_app.runtime.transitions import (
    mark_completed,
    mark_transition,
    note_error,
    note_progress,
    should_stop_after_tool_batch,
)
from agent_app.tools.router import ToolDispatchError, ToolRouter

ModelFn = Callable[[list[dict[str, Any]], AgentState], AgentResponse]
EventCallback = Callable[[str, AgentState, dict[str, Any]], None]


def run_agent_loop(
    *,
    challenge: ChallengeInput,
    model: ModelFn,
    router: ToolRouter,
    permissions: PermissionManager,
    config: RunConfig | None = None,
    run_directory: str | Path | None = None,
    tool_spec_text: str | None = None,
    event_callback: EventCallback | None = None,
) -> tuple[AgentState, str]:
    active_config = config or RunConfig()
    state = create_initial_state(challenge)
    state.runtime.http_proxy = active_config.http_proxy
    state.runtime.insecure_tls = active_config.insecure_tls
    if run_directory is not None:
        run_path = Path(run_directory)
        state.runtime.run_id = run_path.name
        state.runtime.run_dir = str(run_path)
        state.runtime.artifacts_dir = str(run_path / "artifacts")
    _emit_event(
        event_callback,
        "run_started",
        state,
        {
            "target_url": state.challenge.target_url,
            "description": state.challenge.description,
        },
    )

    while True:
        if state.runtime.turn_count >= active_config.max_turns:
            state.runtime.stop_reason = "budget_exhausted"
            mark_transition(state, "budget_exhausted")
            output = _synthesized_completion_output(state)
            _emit_event(
                event_callback,
                "run_finished",
                state,
                {
                    "stop_reason": state.runtime.stop_reason,
                    "output": output,
                },
            )
            return state, output

        response = retry_sync(
            lambda: model(build_context(state, active_config, tool_spec_text=tool_spec_text), state),
            attempts=active_config.model_attempts,
        )

        state.runtime.turn_count += 1
        state.conversation.messages.append(assistant_message(response))
        _emit_event(
            event_callback,
            "assistant_response",
            state,
            {
                "content": response.content,
                "stop_reason": response.stop_reason,
                "tool_calls": [
                    {
                        "id": call.id,
                        "name": call.name,
                        "input": call.input,
                    }
                    for call in response.tool_calls
                ],
            },
        )

        if response.stop_reason == "max_tokens":
            state.conversation.pending_output_fragments.append(response.content)
            state.conversation.messages.append(continuation_message())
            mark_transition(state, "max_tokens_continue")
            _emit_event(
                event_callback,
                "continuation_requested",
                state,
                {"reason": "max_tokens"},
            )
            continue

        if response.stop_reason != "tool_use":
            output = "".join([*state.conversation.pending_output_fragments, response.content])
            state.conversation.pending_output_fragments.clear()
            mark_completed(state, output)
            _emit_event(
                event_callback,
                "run_finished",
                state,
                {
                    "stop_reason": state.runtime.stop_reason,
                    "output": output,
                },
            )
            return state, output

        results: list[dict[str, Any]] = []
        batch_progress = False
        for tool_call in response.tool_calls:
            if state.runtime.tool_call_count >= active_config.max_tool_calls:
                state.runtime.stop_reason = "budget_exhausted"
                mark_transition(state, "budget_exhausted")
                break

            state.runtime.tool_call_count += 1
            _emit_event(
                event_callback,
                "tool_started",
                state,
                {
                    "tool_name": tool_call.name,
                    "tool_call_id": tool_call.id,
                    "tool_input": tool_call.input,
                },
            )
            result = _dispatch_tool_call(state, permissions, router, tool_call)
            batch_progress = _ingest_tool_result(state, result) or batch_progress
            _emit_event(
                event_callback,
                "tool_finished",
                state,
                {
                    "tool_name": tool_call.name,
                    "tool_call_id": tool_call.id,
                    "ok": result["ok"],
                    "summary": result["summary"],
                    "execution_time_ms": result["execution_time_ms"],
                },
            )
            results.append(tool_result_entry(tool_call, result))

        if results:
            note_progress(state, batch_progress)
            state.conversation.messages.append(tool_result_message(results))
            mark_transition(state, "tool_result")
            _emit_event(
                event_callback,
                "tool_batch_recorded",
                state,
                {
                    "result_count": len(results),
                    "progress_signal": batch_progress,
                },
            )

        if should_stop_after_tool_batch(state, active_config):
            output = _tool_batch_completion_output(state)
            _emit_event(
                event_callback,
                "run_finished",
                state,
                {
                    "stop_reason": state.runtime.stop_reason,
                    "output": output,
                },
            )
            return state, output


def _emit_event(
    callback: EventCallback | None,
    event_type: str,
    state: AgentState,
    payload: dict[str, Any] | None = None,
) -> None:
    if callback is None:
        return
    try:
        callback(event_type, state, payload or {})
    except Exception:
        # UI-side observers must not break the core control loop.
        return


def _dispatch_tool_call(
    state: AgentState,
    permissions: PermissionManager,
    router: ToolRouter,
    tool_call: ToolCall,
) -> ToolResult:
    blocked_result = _block_repeated_probe(state, tool_call)
    if blocked_result is not None:
        return blocked_result

    decision = permissions.check_tool(tool_call.name, tool_call.input)
    if not decision.allowed:
        return ToolResult(
            ok=False,
            tool=tool_call.name,
            summary=f"Permission denied: {decision.reason}",
            execution_time_ms=0,
            data={},
            artifacts=[],
            session_updates={},
            progress_signal=False,
            error={"code": "permission_denied", "summary": decision.reason, "recoverable": False},
        )

    try:
        return router.dispatch(tool_call.name, tool_call.input, state)
    except ToolDispatchError as error:
        return ToolResult(
            ok=False,
            tool=tool_call.name,
            summary=f"Tool execution failed: {error}",
            execution_time_ms=0,
            data={},
            artifacts=[],
            session_updates={},
            progress_signal=False,
            error={"code": "tool_error", "summary": str(error), "recoverable": False},
        )


def _block_repeated_probe(state: AgentState, tool_call: ToolCall) -> ToolResult | None:
    blocked_result = _block_branching_after_sqlmap_timeout(state, tool_call)
    if blocked_result is not None:
        return blocked_result
    blocked_result = _block_manual_follow_up_after_sqlmap_enumeration(state, tool_call)
    if blocked_result is not None:
        return blocked_result
    blocked_result = _block_suboptimal_sqlmap_follow_up(state, tool_call)
    if blocked_result is not None:
        return blocked_result
    blocked_result = _block_redundant_plan_update(state, tool_call)
    if blocked_result is not None:
        return blocked_result
    blocked_result = _block_repeated_low_signal_probe(state, tool_call)
    if blocked_result is not None:
        return blocked_result
    blocked_result = _block_repeated_sqli_probe(state, tool_call)
    if blocked_result is not None:
        return blocked_result
    blocked_result = _block_redundant_db_error_artifact_review(state, tool_call)
    if blocked_result is not None:
        return blocked_result
    return _block_redundant_sqlmap_artifact_review(state, tool_call)


def _block_repeated_low_signal_probe(state: AgentState, tool_call: ToolCall) -> ToolResult | None:
    if tool_call.name not in {"fetch_url", "manual_request"}:
        return None
    if not any(
        item.id == "low-signal-parameter-testing" and item.status == "supported"
        for item in state.planning.hypotheses
    ):
        return None

    blocked_paths = _low_signal_blocked_paths(state)
    if not blocked_paths:
        return None

    target_url = _tool_input_url(tool_call.input, state)
    target_path = parse.urlsplit(target_url).path or "/"
    blocked_fingerprint = blocked_paths.get(target_path)
    if not blocked_fingerprint:
        return None

    summary = (
        f"Blocked near-duplicate probing of {target_path}: multiple recent requests already returned the same "
        f"low-information fingerprint {blocked_fingerprint}. Use run_sqlmap on the same parameterized request or "
        "switch to a different sibling route instead."
    )
    return ToolResult(
        ok=False,
        tool=tool_call.name,
        summary=summary,
        execution_time_ms=0,
        data={"url": target_url},
        artifacts=[],
        session_updates={},
        progress_signal=False,
        error={
            "code": "low_signal_repeat_blocked",
            "summary": summary,
            "recoverable": True,
        },
    )


def _block_repeated_sqli_probe(state: AgentState, tool_call: ToolCall) -> ToolResult | None:
    if tool_call.name not in {"fetch_url", "manual_request"}:
        return None
    if not any(
        item.id in {"sqli-suspected", "db-error-parameterized-endpoint"} and item.status in {"active", "supported"}
        for item in state.planning.hypotheses
    ):
        return None

    target_url = _tool_input_url(tool_call.input, state)
    target_parts = parse.urlsplit(target_url)
    if not target_parts.query:
        return None

    repeated_counts = _suspected_sqli_blocked_paths(state)
    target_path = target_parts.path or "/"
    repeated_count = repeated_counts.get(target_path)
    if repeated_count is None:
        return None

    summary = (
        f"Blocked repeated parameterized probing of {target_path}: this suspected SQL injection surface already has "
        f"{repeated_count} recent parameterized observations. Run sqlmap against the exact observed request instead of "
        "collecting more near-duplicate manual probes."
    )
    return ToolResult(
        ok=False,
        tool=tool_call.name,
        summary=summary,
        execution_time_ms=0,
        data={"url": target_url},
        artifacts=[],
        session_updates={},
        progress_signal=False,
        error={
            "code": "suspected_sqli_repeat_blocked",
            "summary": summary,
            "recoverable": True,
        },
    )


def _low_signal_blocked_paths(state: AgentState) -> dict[str, str]:
    grouped: dict[tuple[str, int, str], int] = {}
    has_parameterized_probe: set[str] = set()
    for item in state.runtime.http_observations:
        path = str(item.get("path") or "").strip() or "/"
        status_code = item.get("status_code")
        body_hash = str(item.get("body_sha256_prefix") or "").strip()
        if not isinstance(status_code, int) or not body_hash:
            continue
        grouped[(path, status_code, body_hash)] = grouped.get((path, status_code, body_hash), 0) + 1
        if parse.urlsplit(str(item.get("url") or "")).query:
            has_parameterized_probe.add(path)

    blocked: dict[str, str] = {}
    for (path, _status_code, body_hash), count in grouped.items():
        if count >= 3 and path in has_parameterized_probe:
            blocked[path] = body_hash
    return blocked


def _suspected_sqli_blocked_paths(state: AgentState) -> dict[str, int]:
    high_signal_paths = {
        parse.urlsplit(url).path or "/"
        for url in _supported_db_error_urls(state)
    }
    parameterized_counts: dict[str, set[str]] = {}
    for item in state.runtime.http_observations:
        candidate_url = str(item.get("url") or "").strip()
        if not candidate_url:
            continue
        parsed = parse.urlsplit(candidate_url)
        if not parsed.query:
            continue
        path = parsed.path or "/"
        parameterized_counts.setdefault(path, set()).add(candidate_url)

    return {
        path: len(urls)
        for path, urls in parameterized_counts.items()
        if len(urls) >= (1 if path in high_signal_paths else 2)
    }


def _block_redundant_db_error_artifact_review(state: AgentState, tool_call: ToolCall) -> ToolResult | None:
    if tool_call.name != "read_artifact":
        return None

    high_signal_urls = _supported_db_error_urls(state)
    if not high_signal_urls:
        return None

    artifact = _resolve_artifact_request(state, tool_call.input)
    if artifact is None or artifact.source_tool not in {"fetch_url", "manual_request"}:
        return None
    if artifact.kind != "http_body":
        return None

    artifact_url = _artifact_summary_url(artifact.summary)
    if not artifact_url:
        return None

    artifact_parts = parse.urlsplit(artifact_url)
    if not any(
        parse.urlsplit(url).path == artifact_parts.path and parse.urlsplit(url).query == artifact_parts.query
        for url in high_signal_urls
    ):
        return None

    summary = (
        f"Blocked rereading the same DB-error response body for {artifact_url}: this endpoint is already a supported "
        "high-signal SQL injection surface. Run sqlmap against the exact request instead of spending another turn on the same artifact."
    )
    return ToolResult(
        ok=False,
        tool=tool_call.name,
        summary=summary,
        execution_time_ms=0,
        data={"artifact_id": artifact.id, "path": artifact.path},
        artifacts=[],
        session_updates={},
        progress_signal=False,
        error={
            "code": "db_error_artifact_reread_blocked",
            "summary": summary,
            "recoverable": True,
        },
    )


def _block_redundant_sqlmap_artifact_review(state: AgentState, tool_call: ToolCall) -> ToolResult | None:
    if tool_call.name != "read_artifact":
        return None
    if _sqlmap_artifact_review_needed(state):
        return None

    artifact = _resolve_artifact_request(state, tool_call.input)
    if artifact is None or artifact.source_tool != "run_sqlmap":
        return None
    if artifact.kind != "stdout":
        return None
    if not _has_structured_sqlmap_followup_lane(state):
        return None

    summary = (
        f"Blocked rereading sqlmap stdout artifact {artifact.id}: structured sqlmap findings are already in state. "
        "Continue with the next targeted sqlmap follow-up instead of spending another turn on the same stdout log."
    )
    return ToolResult(
        ok=False,
        tool=tool_call.name,
        summary=summary,
        execution_time_ms=0,
        data={"artifact_id": artifact.id, "path": artifact.path},
        artifacts=[],
        session_updates={},
        progress_signal=False,
        error={
            "code": "sqlmap_stdout_reread_blocked",
            "summary": summary,
            "recoverable": True,
        },
    )


def _block_redundant_plan_update(state: AgentState, tool_call: ToolCall) -> ToolResult | None:
    if tool_call.name != "update_plan_state":
        return None

    candidate_phase = str(tool_call.input.get("phase") or "").strip()
    candidate_type = str(tool_call.input.get("challenge_type_guess") or "").strip()
    candidate_hint = str(tool_call.input.get("next_action_hint") or "").strip()

    phase_changes = bool(candidate_phase and candidate_phase != state.planning.phase)
    type_changes = bool(candidate_type and candidate_type != (state.planning.challenge_type_guess or ""))
    if phase_changes or type_changes:
        return None

    current_hint = (state.planning.next_action_hint or "").strip()
    if candidate_hint and candidate_hint == current_hint:
        summary = "Blocked redundant plan update: the proposed next_action_hint is already the current plan."
    elif (
        candidate_hint
        and _has_structured_sqlmap_followup_lane(state)
        and current_hint
        and _sqlmap_hint_specificity(current_hint) > _sqlmap_hint_specificity(candidate_hint)
    ):
        summary = (
            "Blocked redundant plan rewrite: the current plan already points to a more specific sqlmap follow-up. "
            "Execute that action instead of restating a broader plan."
        )
    elif not candidate_hint and (candidate_phase or candidate_type):
        summary = "Blocked redundant plan update: the proposed phase/type already match the current state."
    else:
        return None

    return ToolResult(
        ok=False,
        tool=tool_call.name,
        summary=summary,
        execution_time_ms=0,
        data={
            "planning": {
                "phase": state.planning.phase,
                "challenge_type_guess": state.planning.challenge_type_guess,
                "next_action_hint": state.planning.next_action_hint,
            }
        },
        artifacts=[],
        session_updates={},
        progress_signal=False,
        error={
            "code": "redundant_plan_update_blocked",
            "summary": summary,
            "recoverable": True,
        },
    )


def _block_suboptimal_sqlmap_follow_up(state: AgentState, tool_call: ToolCall) -> ToolResult | None:
    if tool_call.name != "run_sqlmap":
        return None

    sqlmap_args = tool_call.input.get("sqlmap_args")
    if not isinstance(sqlmap_args, list):
        return None
    args = [str(item) for item in sqlmap_args if str(item).strip()]
    if not args:
        return None

    current_database = _known_sqlmap_current_database(state)
    visible_table, visible_columns = _visible_sql_schema_from_state(state)
    if not current_database:
        return None

    if (
        current_database
        and visible_table
        and visible_columns
        and any(item in {"--current-db", "--tables", "--columns"} for item in args)
        and not any(item in {"--dump", "--dump-all"} for item in args)
    ):
        column_scope = ",".join(visible_columns[:4])
        summary = (
            f"Blocked broad sqlmap follow-up: the current database `{current_database}` is already known and the visible SQL query "
            f"already leaked table `{visible_table}` with columns {column_scope}. "
            f"Skip `--current-db/--tables/--columns` and go straight to `-D {current_database} -T {visible_table} --dump -C {column_scope}`."
        )
        return ToolResult(
            ok=False,
            tool=tool_call.name,
            summary=summary,
            execution_time_ms=0,
            data={"url": _tool_input_url(tool_call.input, state)},
            artifacts=[],
            session_updates={},
            progress_signal=False,
            error={
                "code": "suboptimal_sqlmap_followup_blocked",
                "summary": summary,
                "recoverable": True,
            },
        )

    if "--current-db" in args and current_database:
        summary = (
            f"Blocked redundant sqlmap follow-up: the current database is already known as `{current_database}`. "
            "Move on to targeted table, column, or dump enumeration instead of repeating `--current-db`."
        )
        return ToolResult(
            ok=False,
            tool=tool_call.name,
            summary=summary,
            execution_time_ms=0,
            data={"url": _tool_input_url(tool_call.input, state)},
            artifacts=[],
            session_updates={},
            progress_signal=False,
            error={
                "code": "redundant_sqlmap_current_db_blocked",
                "summary": summary,
                "recoverable": True,
            },
        )
    return None


def _block_branching_after_sqlmap_timeout(state: AgentState, tool_call: ToolCall) -> ToolResult | None:
    if tool_call.name not in {"fetch_url", "manual_request"}:
        return None
    if not any(
        item.id == "sqlmap-timeout" and item.status == "supported"
        for item in state.planning.hypotheses
    ):
        return None

    focus_urls = _sqlmap_confirmed_urls(state) | _supported_db_error_urls(state)
    if not focus_urls:
        return None

    target_url = _tool_input_url(tool_call.input, state)
    target_path = parse.urlsplit(target_url).path or "/"
    focus_paths = {parse.urlsplit(url).path or "/" for url in focus_urls}
    if target_path in focus_paths:
        return None

    focus_url = sorted(focus_urls)[0]
    summary = (
        f"Blocked branching from the timed-out high-signal SQLi surface {focus_url} to {target_path}. "
        "Retry the same concrete endpoint with longer or narrower sqlmap settings before reopening sibling wrapper-page exploration."
    )
    return ToolResult(
        ok=False,
        tool=tool_call.name,
        summary=summary,
        execution_time_ms=0,
        data={"url": target_url},
        artifacts=[],
        session_updates={},
        progress_signal=False,
        error={
            "code": "sqlmap_timeout_branch_blocked",
            "summary": summary,
            "recoverable": True,
        },
    )


def _block_manual_follow_up_after_sqlmap_enumeration(state: AgentState, tool_call: ToolCall) -> ToolResult | None:
    if tool_call.name not in {"fetch_url", "manual_request"}:
        return None
    enumeration_leads_known = any(
        item.id in {"sqlmap-current-db-known", "sqlmap-table-candidates", "sqlmap-column-candidates"}
        and item.status == "supported"
        for item in state.planning.hypotheses
    )
    timeout_recovery_required = any(
        item.id == "sqlmap-enumeration-timeout" and item.status == "supported"
        for item in state.planning.hypotheses
    )
    if not enumeration_leads_known and not timeout_recovery_required:
        return None

    focus_urls = _sqlmap_confirmed_urls(state)
    if not focus_urls:
        return None

    target_url = _tool_input_url(tool_call.input, state)
    target_parts = parse.urlsplit(target_url)
    if not target_parts.query:
        return None

    focus_paths = {parse.urlsplit(url).path or "/" for url in focus_urls}
    target_path = target_parts.path or "/"
    if target_path not in focus_paths:
        return None

    focus_url = sorted(focus_urls)[0]
    if timeout_recovery_required:
        summary = (
            f"Blocked manual follow-up on {target_path}: sqlmap already confirmed injection on {focus_url} "
            "and the last targeted enumeration step timed out. Stay on the same confirmed surface and retry "
            "targeted sqlmap enumeration (current database, tables, columns, dump, plus recovery switches) "
            "instead of returning to manual payloads."
        )
    else:
        summary = (
            f"Blocked manual follow-up on {target_path}: sqlmap already confirmed injection on {focus_url} "
            "and has produced enumeration leads. Stay in the targeted sqlmap workflow (current database, tables, columns, dump) "
            "unless sqlmap becomes inconclusive."
        )
    return ToolResult(
        ok=False,
        tool=tool_call.name,
        summary=summary,
        execution_time_ms=0,
        data={"url": target_url},
        artifacts=[],
        session_updates={},
        progress_signal=False,
        error={
            "code": "sqlmap_enumeration_branch_blocked",
            "summary": summary,
            "recoverable": True,
        },
    )


def _supported_db_error_urls(state: AgentState) -> set[str]:
    urls: set[str] = set()
    prefix = "A concrete parameterized request to "
    marker = " returned database error markers"
    for item in state.planning.hypotheses:
        if item.id != "db-error-parameterized-endpoint" or item.status != "supported":
            continue
        statement = item.statement.strip()
        if not statement.startswith(prefix):
            continue
        remainder = statement[len(prefix):]
        if marker not in remainder:
            continue
        candidate_url = remainder.split(marker, 1)[0].strip()
        if candidate_url:
            urls.add(candidate_url)
    return urls


def _sqlmap_confirmed_urls(state: AgentState) -> set[str]:
    urls: set[str] = set()
    prefix = "sqlmap confirmed injection on "
    suffix = "."
    for item in state.planning.hypotheses:
        if item.id != "sqlmap-confirmed-endpoint" or item.status != "supported":
            continue
        statement = item.statement.strip()
        if not statement.startswith(prefix):
            continue
        candidate_url = statement[len(prefix):]
        if candidate_url.endswith(suffix):
            candidate_url = candidate_url[:-1]
        candidate_url = candidate_url.strip()
        if candidate_url:
            urls.add(candidate_url)
    return urls


def _has_structured_sqlmap_followup_lane(state: AgentState) -> bool:
    supported_ids = {
        "sqli-confirmed",
        "sqlmap-confirmed-endpoint",
        "sqlmap-current-db-known",
        "sqlmap-table-candidates",
        "sqlmap-column-candidates",
    }
    return any(
        item.id in supported_ids and item.status == "supported"
        for item in state.planning.hypotheses
    )


def _sqlmap_artifact_review_needed(state: AgentState) -> bool:
    review_ids = {
        "sqlmap-timeout",
        "sqlmap-enumeration-timeout",
        "sqlmap-transport-instability",
        "sqlmap-http-instability",
        "sqlmap-false-positive",
        "sqlmap-artifact-review",
        "sqlmap-enumeration-retry-needed",
    }
    return any(
        item.id in review_ids and item.status == "supported"
        for item in state.planning.hypotheses
    )


def _known_sqlmap_current_database(state: AgentState) -> str:
    prefix = "sqlmap identified the current database as "
    suffix = "."
    for item in reversed(state.planning.hypotheses):
        if item.id != "sqlmap-current-db-known" or item.status != "supported":
            continue
        statement = item.statement.strip()
        if not statement.startswith(prefix):
            continue
        candidate = statement[len(prefix):]
        if candidate.endswith(suffix):
            candidate = candidate[:-1]
        candidate = candidate.strip()
        if candidate:
            return candidate
    return ""


def _visible_sql_schema_from_state(state: AgentState) -> tuple[str, list[str]]:
    pattern = re.compile(
        r"^Visible SQL query selects (?P<columns>.+) from (?P<table>[A-Za-z0-9_`.]+)\.$"
    )
    for item in reversed(state.planning.hypotheses):
        if item.id != "visible-sql-schema" or item.status != "supported":
            continue
        match = pattern.match(item.statement.strip())
        if not match:
            continue
        raw_columns = [part.strip().strip("`") for part in match.group("columns").split(",") if part.strip()]
        visible_table = match.group("table").strip().strip("`.")
        if visible_table:
            return visible_table, raw_columns
    return "", []


def _sqlmap_hint_specificity(text: str) -> int:
    normalized = text.strip().lower()
    if not normalized:
        return 0

    weights = {
        "--dump": 6,
        "--columns": 4,
        "--tables": 2,
        "--current-db": 2,
        "--hex": 2,
        "--no-cast": 2,
        "--common-columns": 2,
        "-d ": 2,
        "-t ": 2,
        "-c ": 2,
        "优先直接运行": 3,
        "优先重试": 2,
        "定向 sqlmap": 2,
    }
    score = 0
    for marker, weight in weights.items():
        score += normalized.count(marker) * weight
    return score


def _resolve_artifact_request(state: AgentState, tool_input: dict[str, Any]):
    artifact_id = str(tool_input.get("artifact_id") or "").strip()
    artifact_path = str(tool_input.get("path") or "").strip()
    for artifact in reversed(state.artifacts):
        if artifact_id and artifact.id == artifact_id:
            return artifact
        if artifact_path and artifact.path == artifact_path:
            return artifact
    return None


def _artifact_summary_url(summary: str) -> str:
    prefix = "Saved HTTP body from "
    if not summary.startswith(prefix):
        return ""
    return summary[len(prefix):].strip()


def _tool_input_url(tool_input: dict[str, Any], state: AgentState) -> str:
    raw_url = str(tool_input.get("url") or state.challenge.target_url)
    parsed = parse.urlsplit(raw_url)
    query = dict(parse.parse_qsl(parsed.query, keep_blank_values=True))
    params = tool_input.get("params")
    if isinstance(params, dict):
        for key, value in params.items():
            normalized_key = str(key).strip()
            if normalized_key:
                query[normalized_key] = "" if value is None else str(value)
    return parse.urlunsplit(parsed._replace(query=parse.urlencode(query)))


def _ingest_tool_result(state: AgentState, result: ToolResult) -> bool:
    apply_session_updates(state.session, result.get("session_updates"))

    for artifact_payload in result.get("artifacts", []):
        state.artifacts.append(artifact_from_mapping(artifact_payload))

    evidence_payloads = result.get("data", {}).get("evidence", [])
    if isinstance(evidence_payloads, list):
        for evidence_payload in evidence_payloads:
            if isinstance(evidence_payload, dict):
                state.evidence.append(evidence_from_mapping(evidence_payload))

    apply_result_enrichment(state, result)

    if result["ok"]:
        note_error(state, None, None)
    else:
        error = result.get("error") or {}
        note_error(state, error.get("code"), error.get("summary"))

    return bool(result.get("progress_signal", False))


def _tool_batch_completion_output(state: AgentState) -> str:
    if state.runtime.verified_flag:
        return f"Recovered flag: {state.runtime.verified_flag}"

    if state.runtime.flag_candidates:
        return f"Recovered flag candidate: {state.runtime.flag_candidates[0]}"

    finding_summaries = [
        item.summary for item in state.evidence
        if item.source_tool == "record_finding" and item.summary
    ]
    if finding_summaries:
        return finding_summaries[-1]

    if state.planning.next_action_hint:
        return state.planning.next_action_hint

    return "".join(state.conversation.pending_output_fragments)


def _synthesized_completion_output(state: AgentState) -> str:
    pending_output = "".join(state.conversation.pending_output_fragments).strip()
    if pending_output:
        return pending_output

    tool_batch_output = _tool_batch_completion_output(state).strip()
    if tool_batch_output:
        return tool_batch_output

    return "No final summary produced."
