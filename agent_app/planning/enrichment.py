from __future__ import annotations

import re
from urllib import parse

from agent_app.planning.state_ops import upsert_hypothesis
from agent_app.runtime.state import AgentState, SqliSurface, ToolResult

_BACKUP_SUFFIXES = (".zip", ".tar", ".tar.gz", ".tgz", ".bak", ".old", ".sql", ".sqlite")
_PRIORITY_WEB_TOKENS = ("select", "query", "search", "view", "item", "detail", "user", "ajax", "api", "login")
_DATA_ENDPOINT_TOKENS = ("api", "ajax", "data", "json")
_STATIC_ASSET_SUFFIXES = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2")
_COMMON_SCRIPT_TOKENS = ("jquery", "bootstrap", "layui", "react", "vue", "angular", "alpine", "htmx")
_REQUEST_PARAM_RE = re.compile(r"""\$_(?:GET|POST|REQUEST)\[['"]([^'"]+)['"]\]""")
_SYSTEM_DATABASES = {"information_schema", "mysql", "performance_schema", "sys"}
_HIGH_VALUE_TABLE_TOKENS = ("flag", "user", "admin", "account", "member", "login", "secret", "ctf")
_HIGH_VALUE_COLUMN_TOKENS = ("flag", "user", "pass", "secret", "token", "key", "name")
_SQLMAP_HYPOTHESIS_CURRENT_DB_RE = re.compile(r"^sqlmap identified the current database as (.+)\.$")
_SQLMAP_HYPOTHESIS_TABLES_RE = re.compile(r"^sqlmap enumerated tables in ([^:]+):\s*(.+)\.$")
_SQLMAP_HYPOTHESIS_COLUMNS_RE = re.compile(r"^sqlmap enumerated columns in ([^:]+):\s*(.+)\.$")
_VISIBLE_SQL_SCHEMA_HYPOTHESIS_RE = re.compile(
    r"^Visible SQL query selects (?P<columns>.+) from (?P<table>[A-Za-z0-9_`.]+)\.$"
)
_VISIBLE_SQL_SELECT_RE = re.compile(
    r"select\s+(?P<columns>.+?)\s+from\s+(?P<table>[`\"']?[A-Za-z0-9_.]+[`\"']?)\b",
    re.IGNORECASE | re.DOTALL,
)
_SQLMAP_EVIDENCE_CURRENT_DB_RE = re.compile(r"^Current database:\s*(.+)$")
_SQLMAP_EVIDENCE_TABLES_RE = re.compile(r"^Enumerated tables in database ([^:]+):\s*(.+)$")
_SQLMAP_EVIDENCE_COLUMNS_RE = re.compile(r"^Enumerated columns in table ([^:]+):\s*(.+)$")


def apply_result_enrichment(state: AgentState, result: ToolResult) -> None:
    data = result.get("data", {})
    evidence_ids = _evidence_ids(data)

    _merge_flag_candidates(state, data)
    _record_http_observation(state, result, data)

    if _has_flag_candidates(data):
        state.planning.phase = "verification"
        state.planning.next_action_hint = (
            "A flag candidate was discovered. Verify it against the challenge context and report the full exploit path."
        )
        upsert_hypothesis(
            state.planning,
            hypothesis_id="flag-candidate-present",
            statement="A likely flag value has been observed and should be verified before broadening recon.",
            status="supported",
            evidence_ids=evidence_ids,
        )

    if _has_sqlmap_confirmation(result):
        points = data.get("injection_points", [])
        parameter_names = ", ".join(
            point.get("parameter", "?")
            for point in points[:3]
            if isinstance(point, dict)
        ) or "unknown parameter"
        effective_url = str(data.get("effective_url") or data.get("requested_url") or "").strip()
        current_database = str(data.get("current_database") or "").strip()
        tables_by_database = _string_list_mapping(data.get("tables_by_database"))
        columns_by_table = _string_list_mapping(data.get("columns_by_table"))
        preferred_database = _preferred_sqlmap_database(current_database, tables_by_database)
        preferred_table = _preferred_sqlmap_table(preferred_database, tables_by_database, columns_by_table)
        preferred_columns = columns_by_table.get(preferred_table, []) if preferred_table else []
        visible_table, visible_columns = _visible_sql_schema_from_state(state)
        retry_switches = _string_list(data.get("suggested_switches"))
        enumeration_failures = _sqlmap_enumeration_failures(data.get("enumeration_failures"))
        state.planning.challenge_type_guess = "sql_injection"
        if state.planning.phase != "verification":
            state.planning.phase = "exploitation"
            retry_hint = _sqlmap_retry_hint(
                preferred_database=preferred_database,
                preferred_table=preferred_table,
                preferred_columns=preferred_columns,
                retry_switches=retry_switches,
                enumeration_failures=enumeration_failures,
            )
            if preferred_table and preferred_columns:
                column_text = ", ".join(preferred_columns[:5])
                state.planning.next_action_hint = (
                    f"sqlmap 已经在 {preferred_table} 中枚举出列 {column_text}。"
                    "继续沿着 sqlmap 的定向枚举链路推进，优先转储这张表的记录，"
                    "不要再回到手工 UNION 探测。"
                )
            elif retry_hint:
                state.planning.next_action_hint = retry_hint
            elif preferred_table and preferred_database:
                state.planning.next_action_hint = (
                    f"sqlmap 已经在数据库 {preferred_database} 中发现表 {preferred_table}。"
                    f"继续使用定向 sqlmap 枚举，优先运行 -D {preferred_database} -T {preferred_table} --columns "
                    "或直接 --dump，不要再回到手工 UNION 探测。"
                )
            elif current_database and visible_table:
                column_scope = ""
                if visible_columns:
                    column_scope = f" -C {','.join(visible_columns)}"
                    visible_text = "、".join(visible_columns[:4])
                    state.planning.next_action_hint = (
                        f"sqlmap 已确认当前数据库为 {current_database}，而页面可见 SQL 已经泄露目标表 {visible_table} "
                        f"及列 {visible_text}。继续留在 sqlmap 利用链中，优先直接运行 "
                        f"-D {current_database} -T {visible_table} --dump{column_scope}，"
                        "不要再先做宽泛的 --tables 或回到手工 payload。"
                    )
                else:
                    state.planning.next_action_hint = (
                        f"sqlmap 已确认当前数据库为 {current_database}，而页面可见 SQL 已经泄露目标表 {visible_table}。"
                        f"继续留在 sqlmap 利用链中，优先直接运行 -D {current_database} -T {visible_table} --dump，"
                        "不要再先做宽泛的 --tables 或回到手工 payload。"
                    )
            elif current_database:
                state.planning.next_action_hint = (
                    f"sqlmap 已确认当前数据库为 {current_database}。"
                    f"继续留在 sqlmap 枚举链路中，优先运行 -D {current_database} --tables，"
                    "不要重新退回低收益的手工 payload 试探。"
                )
            else:
                state.planning.next_action_hint = (
                    "SQL injection is confirmed. Use the identified parameter(s) to enumerate data or retrieve the flag-bearing row."
                )
        upsert_hypothesis(
            state.planning,
            hypothesis_id="sqli-confirmed",
            statement=f"SQL injection is confirmed on {parameter_names}.",
            status="supported",
            evidence_ids=evidence_ids,
        )
        if effective_url:
            upsert_hypothesis(
                state.planning,
                hypothesis_id="sqlmap-confirmed-endpoint",
                statement=f"sqlmap confirmed injection on {effective_url}.",
                status="supported",
                evidence_ids=evidence_ids,
            )
        if current_database:
            upsert_hypothesis(
                state.planning,
                hypothesis_id="sqlmap-current-db-known",
                statement=f"sqlmap identified the current database as {current_database}.",
                status="supported",
                evidence_ids=evidence_ids,
            )
        if preferred_database and tables_by_database.get(preferred_database):
            table_text = ", ".join(tables_by_database[preferred_database][:5])
            upsert_hypothesis(
                state.planning,
                hypothesis_id="sqlmap-table-candidates",
                statement=f"sqlmap enumerated tables in {preferred_database}: {table_text}.",
                status="supported",
                evidence_ids=evidence_ids,
            )
        if preferred_table and preferred_columns:
            column_text = ", ".join(preferred_columns[:6])
            upsert_hypothesis(
                state.planning,
                hypothesis_id="sqlmap-column-candidates",
                statement=f"sqlmap enumerated columns in {preferred_table}: {column_text}.",
                status="supported",
                evidence_ids=evidence_ids,
            )
        if enumeration_failures and preferred_table and not preferred_columns:
            switch_text = ", ".join(retry_switches) if retry_switches else "--hex, --no-cast"
            upsert_hypothesis(
                state.planning,
                hypothesis_id="sqlmap-enumeration-retry-needed",
                statement=(
                    f"sqlmap could not retrieve column names for table {preferred_table} "
                    f"and suggested retry switches: {switch_text}."
                ),
                status="supported",
                evidence_ids=evidence_ids,
            )
        return

    _apply_sqlmap_artifact_follow_up_enrichment(state, result, data, evidence_ids)
    _apply_fallback_page_enrichment(state, result, data, evidence_ids)
    _apply_page_discovery_enrichment(state, result, data, evidence_ids)
    _apply_repeated_parameterized_response_enrichment(state, result, data, evidence_ids)
    _apply_parameterized_response_divergence_enrichment(state, result, data, evidence_ids)
    _apply_empty_data_endpoint_enrichment(state, result, data, evidence_ids)
    _apply_visible_sql_query_enrichment(state, result, data, evidence_ids)
    _apply_parameterized_sql_error_surface_enrichment(state, result, data, evidence_ids)

    if _has_sql_error_signals(data):
        concrete_sql_error_surface = _is_concrete_parameterized_sql_error_surface(result, data)
        if state.planning.challenge_type_guess in (None, "unknown", "directory_or_backup_leak"):
            state.planning.challenge_type_guess = "sql_injection"
        if state.planning.phase == "recon":
            state.planning.phase = "validation"
        if state.planning.phase != "verification" and not concrete_sql_error_surface:
            state.planning.next_action_hint = (
                "Database error markers were observed. Reproduce the behavior on a specific parameter and confirm with sqlmap."
            )
        upsert_hypothesis(
            state.planning,
            hypothesis_id="sqli-suspected",
            statement="The target likely exposes a SQL injection vector because database error markers were observed.",
            status="supported" if concrete_sql_error_surface else "active",
            evidence_ids=evidence_ids,
        )

    _apply_unexplored_sibling_route_enrichment(state, result, data, evidence_ids)

    if result["tool"] == "run_dirsearch":
        hits = data.get("hits", [])
        if not isinstance(hits, list) or not hits:
            return

        if state.planning.challenge_type_guess in (None, "unknown"):
            state.planning.challenge_type_guess = "directory_or_backup_leak"
        if state.planning.phase == "recon":
            state.planning.phase = "recon"

        interesting = _best_dirsearch_target(hits)
        if interesting is not None and state.planning.phase != "verification":
            state.planning.next_action_hint = (
                f"Fetch and inspect the high-value path {interesting} before continuing broad directory enumeration."
            )

        backup_hits = [
            hit for hit in hits
            if isinstance(hit, dict) and str(hit.get("path", "")).lower().endswith(_BACKUP_SUFFIXES)
        ]
        if backup_hits:
            target = str(backup_hits[0].get("path", "unknown"))
            upsert_hypothesis(
                state.planning,
                hypothesis_id="backup-leak",
                statement=f"A backup or archive artifact is exposed at {target}.",
                status="supported",
                evidence_ids=evidence_ids,
            )
        else:
            target = _best_dirsearch_target(hits) or "an enumerated path"
            upsert_hypothesis(
                state.planning,
                hypothesis_id="path-exposure",
                statement=f"Interesting web paths are exposed, beginning with {target}.",
                status="active",
                evidence_ids=evidence_ids,
            )


def _evidence_ids(data: dict[str, object]) -> list[str]:
    raw_items = data.get("evidence")
    if not isinstance(raw_items, list):
        return []
    evidence_ids: list[str] = []
    for item in raw_items:
        if isinstance(item, dict) and item.get("id"):
            evidence_ids.append(str(item["id"]))
    return evidence_ids


def _merge_flag_candidates(state: AgentState, data: dict[str, object]) -> None:
    raw_candidates = []
    for key in ("flags", "flag_candidates"):
        value = data.get(key)
        if isinstance(value, list):
            raw_candidates.extend(str(item) for item in value if str(item).strip())

    state.runtime.flag_candidates = list(
        dict.fromkeys([*state.runtime.flag_candidates, *raw_candidates])
    )


def _has_flag_candidates(data: dict[str, object]) -> bool:
    return bool(data.get("flags") or data.get("flag_candidates"))


def _has_sqlmap_confirmation(result: ToolResult) -> bool:
    if result["tool"] != "run_sqlmap":
        return False
    points = result.get("data", {}).get("injection_points", [])
    return isinstance(points, list) and bool(points)


def _has_sql_error_signals(data: dict[str, object]) -> bool:
    db_errors = data.get("db_errors")
    return isinstance(db_errors, list) and bool(db_errors)


def _apply_sqlmap_artifact_follow_up_enrichment(
    state: AgentState,
    result: ToolResult,
    data: dict[str, object],
    evidence_ids: list[str],
) -> None:
    if result["tool"] != "run_sqlmap":
        return

    effective_url = str(data.get("effective_url") or data.get("requested_url") or "").strip()
    transport_errors = _string_list(data.get("transport_errors"))
    false_positive_detected = bool(data.get("false_positive_detected"))
    http_error_codes = data.get("http_error_codes")
    if bool(data.get("timed_out")):
        current_database, tables_by_database, columns_by_table = _merge_known_sqlmap_state(
            state,
            current_database=str(data.get("current_database") or "").strip(),
            tables_by_database=_string_list_mapping(data.get("tables_by_database")),
            columns_by_table=_string_list_mapping(data.get("columns_by_table")),
        )
        preferred_database = _preferred_sqlmap_database(current_database, tables_by_database)
        preferred_table = _preferred_sqlmap_table(preferred_database, tables_by_database, columns_by_table)
        preferred_columns = columns_by_table.get(preferred_table, []) if preferred_table else []
        retry_switches = _sqlmap_timeout_retry_switches(
            _string_list(data.get("suggested_switches")),
            preferred_table=preferred_table,
            preferred_columns=preferred_columns,
        )
        timeout_retry_hint = _sqlmap_timeout_retry_hint(
            current_database=current_database,
            preferred_database=preferred_database,
            preferred_table=preferred_table,
            preferred_columns=preferred_columns,
            retry_switches=retry_switches,
        )
        if state.planning.phase == "recon":
            state.planning.phase = "validation"
        if state.planning.phase != "verification":
            if timeout_retry_hint:
                state.planning.next_action_hint = timeout_retry_hint
            elif any(
                item.id == "db-error-parameterized-endpoint" and item.status == "supported"
                for item in state.planning.hypotheses
            ):
                state.planning.next_action_hint = (
                    f"sqlmap timed out while testing the concrete DB-error surface {effective_url or 'the selected target'}. "
                    "Stay on this exact request: read the saved stdout artifact, then retry the same endpoint with a longer timeout "
                    "or narrower follow-up args such as --current-db, --tables, or --dump instead of branching back to wrapper pages."
                )
            else:
                state.planning.next_action_hint = (
                    f"sqlmap timed out while testing {effective_url or 'the selected target'}. "
                    "Read the saved stdout artifact, then retry the same request with a longer timeout or narrower follow-up args "
                    "before discarding the surface."
                )
        upsert_hypothesis(
            state.planning,
            hypothesis_id="sqlmap-timeout",
            statement=f"sqlmap timed out while testing {effective_url or 'the selected target'}.",
            status="supported",
            evidence_ids=evidence_ids,
        )
        if timeout_retry_hint:
            timeout_statement = "sqlmap 在已确认注入面的定向枚举阶段发生超时，需要继续沿同一条 sqlmap 利用链重试。"
            if preferred_database and preferred_table and preferred_columns:
                timeout_statement = (
                    f"sqlmap 在转储 {preferred_database}.{preferred_table} 的数据阶段发生超时，"
                    "需要继续沿同一条 sqlmap 利用链重试。"
                )
            elif preferred_database and preferred_table:
                timeout_statement = (
                    f"sqlmap 在枚举 {preferred_database}.{preferred_table} 的列名阶段发生超时，"
                    "需要继续沿同一条 sqlmap 利用链重试。"
                )
            elif current_database:
                timeout_statement = (
                    f"sqlmap 在数据库 {current_database} 的定向枚举阶段发生超时，"
                    "需要继续沿同一条 sqlmap 利用链重试。"
                )
            upsert_hypothesis(
                state.planning,
                hypothesis_id="sqlmap-enumeration-timeout",
                statement=timeout_statement,
                status="supported",
                evidence_ids=evidence_ids,
            )
        return

    if transport_errors:
        if state.planning.phase == "recon":
            state.planning.phase = "validation"
        if state.planning.phase != "verification":
            first_error = transport_errors[0]
            if effective_url.startswith("https://"):
                http_variant = parse.urlunsplit(parse.urlsplit(effective_url)._replace(scheme="http"))
                state.planning.next_action_hint = (
                    f"sqlmap hit transport errors on {effective_url} (for example {first_error}). "
                    f"If the same host is reachable over HTTP, retry the same parameterized request at {http_variant} "
                    "before resuming manual probes."
                )
            else:
                state.planning.next_action_hint = (
                    f"sqlmap hit transport errors on {effective_url} (for example {first_error}). "
                    "Stabilize the request surface or transport first, then retry the same concrete request instead of switching back to low-information manual payload loops."
                )
        upsert_hypothesis(
            state.planning,
            hypothesis_id="sqlmap-transport-instability",
            statement=f"sqlmap encountered transport instability while testing {effective_url or 'the selected target'}.",
            status="supported",
            evidence_ids=evidence_ids,
        )
        return

    if false_positive_detected:
        if state.planning.phase == "recon":
            state.planning.phase = "validation"
        if state.planning.phase != "verification":
            state.planning.next_action_hint = (
                f"sqlmap observed a tentative injection signal on {effective_url or 'the selected target'} "
                "but rejected it as a false positive or unexploitable result. Do not claim success from that surface alone; "
                "compare sibling parameterized routes or retry on a more stable transport before spending more turns there."
            )
        upsert_hypothesis(
            state.planning,
            hypothesis_id="sqlmap-false-positive",
            statement=f"sqlmap saw a tentative but false-positive or unexploitable signal on {effective_url or 'the selected target'}.",
            status="supported",
            evidence_ids=evidence_ids,
        )
        return

    if isinstance(http_error_codes, list) and http_error_codes:
        codes = []
        for item in http_error_codes[:3]:
            if not isinstance(item, dict):
                continue
            code = str(item.get("code", "")).strip()
            label = str(item.get("label", "")).strip()
            if code:
                codes.append(f"{code}{f' ({label})' if label else ''}")
        if codes:
            if state.planning.phase == "recon":
                state.planning.phase = "validation"
            current_database, tables_by_database, columns_by_table = _merge_known_sqlmap_state(
                state,
                current_database=str(data.get("current_database") or "").strip(),
                tables_by_database=_string_list_mapping(data.get("tables_by_database")),
                columns_by_table=_string_list_mapping(data.get("columns_by_table")),
            )
            preferred_database = _preferred_sqlmap_database(current_database, tables_by_database)
            preferred_table = _preferred_sqlmap_table(preferred_database, tables_by_database, columns_by_table)
            preferred_columns = columns_by_table.get(preferred_table, []) if preferred_table else []
            visible_table, visible_columns = _visible_sql_schema_from_state(state)
            if not preferred_table and visible_table:
                preferred_table = visible_table
                preferred_columns = visible_columns
            if state.planning.phase != "verification":
                if current_database and preferred_table:
                    column_scope = f" -C {','.join(preferred_columns)}" if preferred_columns else ""
                    state.planning.next_action_hint = (
                        f"sqlmap 在已确认注入面的定向枚举阶段收到了不稳定的 HTTP 响应 "
                        f"({', '.join(codes)})。不要离开当前 SQLi 面；继续在同一个请求上重试更窄的 sqlmap 路径，"
                        f"优先使用 -D {current_database} -T {preferred_table} --dump{column_scope}，"
                        "必要时再重试 --tables/--columns，而不是回到兄弟页面或手工 payload。"
                    )
                elif current_database:
                    state.planning.next_action_hint = (
                        f"sqlmap 在数据库 {current_database} 的定向枚举阶段收到了不稳定的 HTTP 响应 "
                        f"({', '.join(codes)})。不要离开当前 SQLi 面；继续在同一个请求上重试更窄的 sqlmap 路径，"
                        "优先使用 --current-db、--tables、--columns 或 --dump 这类定向枚举，而不是回到兄弟页面。"
                    )
                else:
                    state.planning.next_action_hint = (
                        f"sqlmap received unstable HTTP responses while testing {effective_url or 'the selected target'} "
                        f"(for example {', '.join(codes)}). Retry the same confirmed request with a narrower sqlmap follow-up "
                        "before branching away from the surface."
                    )
            upsert_hypothesis(
                state.planning,
                hypothesis_id="sqlmap-http-instability",
                statement=f"sqlmap encountered unstable HTTP error responses while testing {effective_url or 'the selected target'}.",
                status="supported",
                evidence_ids=evidence_ids,
            )
            return

    artifact_ids = data.get("artifact_ids")
    if not isinstance(artifact_ids, list) or not artifact_ids:
        return
    if _has_sqlmap_confirmation(result) or _has_flag_candidates(data):
        return

    if state.planning.phase == "recon":
        state.planning.phase = "validation"
    if state.planning.phase != "verification":
        state.planning.next_action_hint = (
            "sqlmap finished without a confirmed injection point. Read the saved sqlmap stdout artifact before more manual probes; "
            "use its diagnostics to decide whether to retry the same request with narrower or stronger sqlmap settings."
        )
    upsert_hypothesis(
        state.planning,
        hypothesis_id="sqlmap-artifact-review",
        statement="The saved sqlmap stdout artifact may explain why automated confirmation failed and what retry settings to use.",
        status="active",
        evidence_ids=evidence_ids,
    )


def _best_dirsearch_target(hits: list[object]) -> str | None:
    normalized: list[tuple[int, str]] = []
    for item in hits[:20]:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "")
        path = str(item.get("path") or parse.urlsplit(url).path or "")
        if not path:
            continue
        score = 1
        if path.lower().endswith(_BACKUP_SUFFIXES):
            score = 3
        elif path.rstrip("/").endswith("/admin") or path in {"/admin", "/admin/"}:
            score = 2
        normalized.append((score, path))

    if not normalized:
        return None
    normalized.sort(key=lambda item: (-item[0], item[1]))
    return normalized[0][1]


def _apply_page_discovery_enrichment(
    state: AgentState,
    result: ToolResult,
    data: dict[str, object],
    evidence_ids: list[str],
) -> None:
    page_summary = _page_summary_from_result(result, data)
    current_url = str(data.get("url") or "")

    request_candidates = _string_list(page_summary.get("request_candidates"))
    parameterized_targets = _string_list(page_summary.get("parameterized_targets"))
    parameters = _string_list(page_summary.get("parameters"))
    scripts = _string_list(page_summary.get("scripts"))

    if current_url:
        current_params = _query_param_names(current_url)
        if current_params:
            parameterized_targets = list(dict.fromkeys([current_url, *parameterized_targets]))
            parameters = list(dict.fromkeys([*parameters, *current_params]))
            request_candidates = list(dict.fromkeys([current_url, *request_candidates]))

    observed_parameters = _observed_parameter_names(state)
    candidate_parameters = list(dict.fromkeys([*parameters, *observed_parameters]))
    data_endpoint_candidates = [
        candidate
        for candidate in [*parameterized_targets, *request_candidates]
        if _looks_like_data_endpoint(candidate)
    ]
    if current_url and _looks_like_data_endpoint(current_url):
        data_endpoint_candidates = list(dict.fromkeys([current_url, *data_endpoint_candidates]))

    if data_endpoint_candidates and _should_prioritize_data_endpoint(state):
        best_target = _best_data_endpoint(data_endpoint_candidates)
        if best_target is not None:
            parameter_text = _parameter_hint_text(candidate_parameters)
            example_url = _parameterized_example_url(best_target, candidate_parameters, state)
            if state.planning.phase in {"recon", "validation"}:
                state.planning.phase = "exploitation"
            if state.planning.challenge_type_guess in (None, "unknown"):
                state.planning.challenge_type_guess = "sql_injection"
            if state.planning.phase != "verification":
                state.planning.next_action_hint = (
                    f"Client-side code exposed a data endpoint at {best_target}. "
                    "Pivot to that endpoint instead of the surrounding HTML page shell. "
                    f"Retry it with observed parameters such as {parameter_text}"
                    f"{_example_clause(example_url)}, compare baseline vs quote-mutated responses, "
                    "and confirm promising behavior with sqlmap against the data endpoint itself."
                )
            upsert_hypothesis(
                state.planning,
                hypothesis_id="client-data-endpoint",
                statement=f"Client-side code exposes a likely data endpoint at {best_target}.",
                status="supported" if parse.urlsplit(best_target).query else "active",
                evidence_ids=evidence_ids,
            )
            return

    if not parameterized_targets and not parameters:
        best_script = _best_app_script(scripts)
        if best_script is not None:
            if state.planning.phase == "recon":
                state.planning.phase = "validation"
            if state.planning.phase != "verification":
                state.planning.next_action_hint = (
                    f"The current page depends on client-side script {best_script}. "
                    "Fetch that script to discover the real data request or hidden parameter flow before spending more turns on manual payloads against the page shell."
                )
            upsert_hypothesis(
                state.planning,
                hypothesis_id="client-script-flow",
                statement=f"Client-side script {best_script} may reveal the real request flow behind the visible page.",
                status="active",
                evidence_ids=evidence_ids,
            )
            return

    if parameterized_targets:
        best_target = _best_web_target(parameterized_targets)
        if best_target is None:
            return

        parameter_text = _parameter_hint_text(candidate_parameters)
        if state.planning.phase == "recon":
            state.planning.phase = "validation"
        if state.planning.challenge_type_guess in (None, "unknown") and _looks_like_sqli_surface(best_target):
            state.planning.challenge_type_guess = "sql_injection"
        if state.planning.phase != "verification":
            state.planning.next_action_hint = (
                f"A parameterized endpoint is exposed at {best_target}. "
                f"Probe parameters such as {parameter_text} with a baseline request and a quote-mutated variant, "
                "then confirm promising inputs with sqlmap using the observed parameterized request URL or body, not just the bare path."
            )
        upsert_hypothesis(
            state.planning,
            hypothesis_id="parameterized-interface",
            statement=f"A parameterized application endpoint is exposed at {best_target}.",
            status="active",
            evidence_ids=evidence_ids,
        )
        return

    if request_candidates:
        sibling_routes = _sibling_dynamic_routes(request_candidates, current_url=current_url)
        if len(sibling_routes) >= 3:
            examples = ", ".join(sibling_routes[:3])
            if state.planning.phase == "recon":
                state.planning.phase = "validation"
            if state.planning.phase != "verification":
                state.planning.next_action_hint = (
                    "The current landing page exposes several sibling application routes "
                    f"({examples}). Fetch a few of them and compare visible SQL snippets, return logic, or parameter flows "
                    "before committing to the first link."
                )
            upsert_hypothesis(
                state.planning,
                hypothesis_id="multiple-sibling-routes",
                statement="The landing page exposes multiple sibling application routes that may represent distinct challenge surfaces.",
                status="active",
                evidence_ids=evidence_ids,
            )
            return

        best_target = _best_web_target(request_candidates)
        if best_target is None:
            return
        if state.planning.phase == "recon" and not state.planning.next_action_hint:
            state.planning.next_action_hint = (
                f"Fetch and inspect the exposed path {best_target} before broadening reconnaissance."
            )
        upsert_hypothesis(
            state.planning,
            hypothesis_id="candidate-web-entrypoint",
            statement=f"An exposed application path may contain the primary attack surface, beginning with {best_target}.",
            status="active",
            evidence_ids=evidence_ids,
        )


def _apply_repeated_parameterized_response_enrichment(
    state: AgentState,
    result: ToolResult,
    data: dict[str, object],
    evidence_ids: list[str],
) -> None:
    if result["tool"] not in {"fetch_url", "manual_request"}:
        return

    current_url = str(data.get("url") or "").strip()
    if not current_url or not parse.urlsplit(current_url).query:
        return

    status_code = data.get("status_code")
    body_hash = str(data.get("body_sha256_prefix") or "").strip()
    if not isinstance(status_code, int) or not body_hash:
        return

    current_parts = parse.urlsplit(current_url)
    matching_urls = {
        str(item.get("url") or "")
        for item in state.runtime.http_observations
        if item.get("status_code") == status_code
        and item.get("body_sha256_prefix") == body_hash
        and parse.urlsplit(str(item.get("url") or "")).path == current_parts.path
        and parse.urlsplit(str(item.get("url") or "")).query
    }
    if len(matching_urls) < 3:
        return

    if state.planning.challenge_type_guess in (None, "unknown"):
        state.planning.challenge_type_guess = "sql_injection"
    if state.planning.phase in {"recon", "validation"}:
        state.planning.phase = "exploitation"
    if state.planning.phase != "verification":
        if _looks_like_data_endpoint(current_url):
            base_endpoint = parse.urlunsplit(current_parts._replace(query="", fragment=""))
            observed_parameters = _observed_parameter_names(state)
            example_url = _parameterized_example_url(base_endpoint, observed_parameters, state)
            state.planning.next_action_hint = (
                f"Multiple distinct parameterized requests to {current_parts.path or current_url} returned the same body fingerprint {body_hash}. "
                f"Stop manual payload loops and run sqlmap against the real data endpoint now{_example_clause(example_url)} using parameters such as {_parameter_hint_text(observed_parameters)}. "
                "Only fall back to hand-crafted UNION or error-based probes if sqlmap is inconclusive."
            )
        else:
            state.planning.next_action_hint = (
                f"Multiple distinct parameterized requests to {current_parts.path or current_url} returned the same body fingerprint {body_hash}. "
                "Stop spending turns on near-duplicate manual payloads; inspect full saved bodies if needed, then escalate to sqlmap or a higher-information UNION/error-based probe."
            )
    upsert_hypothesis(
        state.planning,
        hypothesis_id="low-signal-parameter-testing",
        statement=(
            f"Multiple parameter variations on {current_parts.path or current_url} are returning the same response fingerprint {body_hash}."
        ),
        status="supported",
        evidence_ids=evidence_ids,
    )
    _upsert_sqli_surface(
        state,
        url=current_url,
        parameter_names=_query_param_names(current_url),
        signal_type="uniform_parameterized_responses",
        preferred_technique="T" if _looks_like_data_endpoint(current_url) else None,
    )


def _apply_empty_data_endpoint_enrichment(
    state: AgentState,
    result: ToolResult,
    data: dict[str, object],
    evidence_ids: list[str],
) -> None:
    if result["tool"] not in {"fetch_url", "manual_request"}:
        return

    current_url = str(data.get("url") or "").strip()
    if not current_url or not _looks_like_data_endpoint(current_url):
        return
    if parse.urlsplit(current_url).query:
        return

    status_code = data.get("status_code")
    body_length = data.get("body_length")
    if status_code != 200 or body_length != 0:
        return

    observed_parameters = _observed_parameter_names(state)
    if not observed_parameters:
        return

    example_url = _parameterized_example_url(current_url, observed_parameters, state)
    if state.planning.phase in {"recon", "validation"}:
        state.planning.phase = "exploitation"
    if state.planning.challenge_type_guess in (None, "unknown"):
        state.planning.challenge_type_guess = "sql_injection"
    if state.planning.phase != "verification":
        state.planning.next_action_hint = (
            f"The data endpoint {current_url} returned an empty baseline response without parameters. "
            f"Retry it with observed parameters such as {_parameter_hint_text(observed_parameters)}"
            f"{_example_clause(example_url)} before discarding it, then validate the parameterized API request with sqlmap if it starts returning rows."
        )
    upsert_hypothesis(
        state.planning,
        hypothesis_id="empty-data-endpoint-needs-parameters",
        statement=(
            f"The data endpoint {current_url} likely expects query parameters because the empty baseline response had no body."
        ),
        status="supported",
        evidence_ids=evidence_ids,
    )
    _upsert_sqli_surface(
        state,
        url=current_url,
        parameter_names=observed_parameters,
        signal_type="requires_parameters",
    )


def _apply_parameterized_response_divergence_enrichment(
    state: AgentState,
    result: ToolResult,
    data: dict[str, object],
    evidence_ids: list[str],
) -> None:
    if result["tool"] not in {"fetch_url", "manual_request"}:
        return

    current_url = str(data.get("url") or "").strip()
    if not current_url:
        return

    current_parts = parse.urlsplit(current_url)
    if not current_parts.query:
        return

    current_status = data.get("status_code")
    current_hash = str(data.get("body_sha256_prefix") or "").strip()
    current_length = data.get("body_length")
    current_values = _query_parameter_values(current_url)
    if not isinstance(current_status, int) or not current_hash or not current_values:
        return

    current_keys = tuple(sorted(current_values))
    current_mutated = _looks_like_quote_mutated_payload(current_values)
    current_path = current_parts.path or "/"
    comparator = None

    for item in reversed(state.runtime.http_observations[:-1]):
        candidate_url = str(item.get("url") or "").strip()
        if not candidate_url:
            continue
        candidate_parts = parse.urlsplit(candidate_url)
        if (candidate_parts.path or "/") != current_path or not candidate_parts.query:
            continue
        candidate_values = _query_parameter_values(candidate_url)
        if tuple(sorted(candidate_values)) != current_keys:
            continue
        candidate_mutated = _looks_like_quote_mutated_payload(candidate_values)
        if candidate_mutated == current_mutated:
            continue
        candidate_hash = str(item.get("body_sha256_prefix") or "").strip()
        candidate_length = item.get("body_length")
        if not candidate_hash:
            continue
        if candidate_hash == current_hash and candidate_length == current_length:
            continue
        comparator = {
            "url": candidate_url,
            "body_sha256_prefix": candidate_hash,
            "body_length": candidate_length,
        }
        break

    if comparator is None:
        return

    if state.planning.challenge_type_guess in (None, "unknown", "directory_or_backup_leak"):
        state.planning.challenge_type_guess = "sql_injection"
    if state.planning.phase in {"recon", "validation"}:
        state.planning.phase = "exploitation"
    if state.planning.phase != "verification":
        state.planning.next_action_hint = (
            f"The parameterized endpoint {current_url} diverged from a baseline request ({comparator['url']}) "
            "after a quote-mutated payload changed the response fingerprint. Treat this as a suspected SQL injection "
            "surface and stop collecting more near-duplicate manual payloads. Run sqlmap against this exact request now."
        )

    upsert_hypothesis(
        state.planning,
        hypothesis_id="sqli-suspected",
        statement=(
            f"The parameterized endpoint {current_url} changed response fingerprint after a quote-mutated input, "
            "which is consistent with SQL injection behavior."
        ),
        status="active",
        evidence_ids=evidence_ids,
    )
    _upsert_sqli_surface(
        state,
        url=current_url,
        parameter_names=list(current_keys),
        signal_type="parameterized_response_divergence",
        preferred_technique="T" if _looks_like_data_endpoint(current_url) else None,
    )


def _apply_visible_sql_query_enrichment(
    state: AgentState,
    result: ToolResult,
    data: dict[str, object],
    evidence_ids: list[str],
) -> None:
    if result["tool"] not in {"fetch_url", "manual_request", "read_artifact"}:
        return

    text = str(data.get("text") or data.get("body_text_preview") or data.get("body_excerpt") or "")
    if not _looks_like_visible_sql_query(text):
        return

    parameters = list(dict.fromkeys(_REQUEST_PARAM_RE.findall(text)))
    parameter_text = ", ".join(parameters[:3]) or "the observed input parameter"
    data_endpoint = _best_observed_data_endpoint(state)
    prioritized_parameters = list(dict.fromkeys([*parameters, *_observed_parameter_names(state)]))
    example_url = _parameterized_example_url(data_endpoint, prioritized_parameters, state) if data_endpoint else None
    visible_table, visible_columns = _extract_visible_sql_schema(text)
    schema_clause = ""
    if visible_table and visible_columns:
        schema_clause = (
            f" The visible query already targets table {visible_table} and selects columns "
            f"{', '.join(visible_columns[:4])}. "
        )

    if state.planning.challenge_type_guess in (None, "unknown", "directory_or_backup_leak"):
        state.planning.challenge_type_guess = "sql_injection"
    if state.planning.phase in {"recon", "validation"}:
        state.planning.phase = "exploitation"
    if state.planning.phase != "verification":
        if data_endpoint:
            state.planning.next_action_hint = (
                f"The full page source exposes a SQL query that interpolates {parameter_text}. "
                f"{schema_clause}"
                f"The likely live data request is {data_endpoint}; move exploitation there with parameters such as {_parameter_hint_text(prioritized_parameters)}"
                f"{_example_clause(example_url)} and validate that endpoint with sqlmap rather than revisiting wrapper pages. "
                "Once the real endpoint is confirmed, prefer targeted sqlmap enumeration before broader blind expansion."
            )
        else:
            state.planning.next_action_hint = (
                f"The full page source exposes a SQL query that interpolates {parameter_text}. "
                f"{schema_clause}"
                "Treat injection as effectively confirmed and move to exploitation: prefer sqlmap or a UNION-style payload instead of repeating equivalent manual requests."
            )
    upsert_hypothesis(
        state.planning,
        hypothesis_id="visible-sql-query",
        statement=f"The full page source exposes a SQL query that uses {parameter_text} directly.",
        status="supported",
        evidence_ids=evidence_ids,
    )
    if visible_table and visible_columns:
        upsert_hypothesis(
            state.planning,
            hypothesis_id="visible-sql-schema",
            statement=f"Visible SQL query selects {', '.join(visible_columns)} from {visible_table}.",
            status="supported",
            evidence_ids=evidence_ids,
        )
    if data_endpoint:
        _upsert_sqli_surface(
            state,
            url=data_endpoint,
            parameter_names=prioritized_parameters,
            signal_type="visible_sql_query",
        )


def _apply_unexplored_sibling_route_enrichment(
    state: AgentState,
    result: ToolResult,
    data: dict[str, object],
    evidence_ids: list[str],
) -> None:
    if result["tool"] not in {"fetch_url", "manual_request", "read_artifact"}:
        return
    if state.planning.phase == "verification" or state.runtime.flag_candidates:
        return
    if any(
        item.id in {"visible-sql-query", "sqli-confirmed"}
        and item.status == "supported"
        for item in state.planning.hypotheses
    ):
        return

    unexplored_routes = _unexplored_sibling_routes(state)
    if not unexplored_routes:
        return

    examples = ", ".join(unexplored_routes[:3])
    best_route = unexplored_routes[0]
    if state.planning.phase == "recon":
        state.planning.phase = "validation"
    if state.planning.phase != "verification":
        state.planning.next_action_hint = (
            "The landing page exposes several sibling application routes, and some remain unexplored. "
            f"Before committing more budget to a noisy surface, fetch the unexplored siblings beginning with {best_route} "
            f"(remaining examples: {examples}) and prefer the route that exposes direct SQL snippets, stable data responses, "
            "or clearer parameter flow."
        )
    upsert_hypothesis(
        state.planning,
        hypothesis_id="unexplored-sibling-routes",
        statement="The landing page still has unexplored sibling application routes that may contain a clearer challenge surface.",
        status="active",
        evidence_ids=evidence_ids,
    )


def _apply_parameterized_sql_error_surface_enrichment(
    state: AgentState,
    result: ToolResult,
    data: dict[str, object],
    evidence_ids: list[str],
) -> None:
    if not _is_concrete_parameterized_sql_error_surface(result, data):
        return

    current_url = str(data.get("url") or "").strip()
    db_errors = _string_list(data.get("db_errors"))
    parameter_names = _query_param_names(current_url)
    parameter_text = _parameter_hint_text(parameter_names or _observed_parameter_names(state))
    db_error_text = ", ".join(db_errors[:2]) or "query failure traces"

    if state.planning.challenge_type_guess in (None, "unknown", "directory_or_backup_leak"):
        state.planning.challenge_type_guess = "sql_injection"
    if state.planning.phase in {"recon", "validation"}:
        state.planning.phase = "exploitation"
    if state.planning.phase != "verification":
        state.planning.next_action_hint = (
            f"The concrete parameterized request {current_url} returned database error markers ({db_error_text}). "
            "Treat this endpoint as the primary SQLi surface. "
            "Stop revisiting wrapper pages or rereading the same body and run sqlmap against this exact request now "
            f"using parameters such as {parameter_text}. "
            "Only fall back to manual UNION/error-based refinement if sqlmap is inconclusive."
        )
    upsert_hypothesis(
        state.planning,
        hypothesis_id="db-error-parameterized-endpoint",
        statement=(
            f"A concrete parameterized request to {current_url} returned database error markers "
            f"({db_error_text})."
        ),
        status="supported",
        evidence_ids=evidence_ids,
    )
    _upsert_sqli_surface(
        state,
        url=current_url,
        parameter_names=parameter_names,
        signal_type="db_error_parameterized",
        db_error_markers=db_errors,
    )


def _record_http_observation(state: AgentState, result: ToolResult, data: dict[str, object]) -> None:
    if result["tool"] not in {"fetch_url", "manual_request"}:
        return

    url = str(data.get("url") or "").strip()
    status_code = data.get("status_code")
    body_hash = str(data.get("body_sha256_prefix") or "").strip()
    body_length = data.get("body_length")
    if not url or not isinstance(status_code, int) or not body_hash:
        return

    page_summary = _page_summary_from_result(result, data)
    observation = {
        "url": url,
        "path": parse.urlsplit(url).path or "/",
        "status_code": status_code,
        "response_time_ms": int(data.get("response_time_ms")) if isinstance(data.get("response_time_ms"), int) else None,
        "body_sha256_prefix": body_hash,
        "body_length": int(body_length) if isinstance(body_length, int) else None,
        "insecure_tls_used": bool(data.get("insecure_tls_used")),
        "has_page_signal": _page_summary_has_signal(page_summary),
        "observed_parameters": sorted(
            {
                *_query_param_names(url),
                *_string_list(page_summary.get("parameters")),
            }
        ),
        "request_candidates": _string_list(page_summary.get("request_candidates"))[:10],
        "parameterized_targets": _string_list(page_summary.get("parameterized_targets"))[:10],
    }

    existing = state.runtime.http_observations
    if observation not in existing:
        existing.append(observation)
        del existing[:-20]


def _upsert_sqli_surface(
    state: AgentState,
    *,
    url: str,
    parameter_names: list[str],
    signal_type: str,
    db_error_markers: list[str] | None = None,
    preferred_technique: str | None = None,
) -> None:
    normalized_url = str(url).strip()
    if not normalized_url:
        return

    parsed = parse.urlsplit(normalized_url)
    path = parsed.path or "/"
    normalized_parameters = [name for name in dict.fromkeys(parameter_names) if str(name).strip()]
    observed_values = _query_parameter_values(normalized_url)
    normalized_markers = [marker for marker in dict.fromkeys(db_error_markers or []) if str(marker).strip()]

    for surface in reversed(state.runtime.sqli_surfaces):
        if surface.method != "GET" or surface.path != path:
            continue
        if parsed.query:
            surface.url = normalized_url
        elif not parse.urlsplit(surface.url).query:
            surface.url = normalized_url
        surface.parameter_names = list(dict.fromkeys([*surface.parameter_names, *normalized_parameters]))
        merged_values = dict(surface.observed_values)
        merged_values.update({key: value for key, value in observed_values.items() if value})
        surface.observed_values = merged_values
        surface.signal_types = list(dict.fromkeys([*surface.signal_types, signal_type]))
        surface.db_error_markers = list(dict.fromkeys([*surface.db_error_markers, *normalized_markers]))
        if preferred_technique and surface.preferred_technique != preferred_technique:
            surface.preferred_technique = preferred_technique
        return

    state.runtime.sqli_surfaces.append(
        SqliSurface(
            path=path,
            url=normalized_url,
            method="GET",
            parameter_names=normalized_parameters,
            observed_values=observed_values,
            signal_types=[signal_type],
            db_error_markers=normalized_markers,
            preferred_technique=preferred_technique,
        )
    )
    del state.runtime.sqli_surfaces[:-12]


def _apply_fallback_page_enrichment(
    state: AgentState,
    result: ToolResult,
    data: dict[str, object],
    evidence_ids: list[str],
) -> None:
    if result["tool"] not in {"fetch_url", "manual_request"}:
        return

    status_code = data.get("status_code")
    body_hash = str(data.get("body_sha256_prefix") or "").strip()
    page_summary = _page_summary_from_result(result, data)
    if status_code != 404 or not body_hash or _page_summary_has_signal(page_summary):
        return

    matching_paths = {
        str(item.get("path") or "")
        for item in state.runtime.http_observations
        if item.get("status_code") == 404
        and item.get("body_sha256_prefix") == body_hash
        and not item.get("has_page_signal")
    }
    if len(matching_paths) < 3:
        return

    if state.planning.challenge_type_guess == "directory_or_backup_leak":
        state.planning.challenge_type_guess = None
    if state.planning.phase != "verification":
        state.planning.next_action_hint = (
            "Multiple distinct paths returned the same fallback 404 page. "
            "Treat it as a generic error surface instead of a discovered endpoint; "
            "avoid blind path guessing and verify the challenge entrypoint or richer application routes first."
        )
    upsert_hypothesis(
        state.planning,
        hypothesis_id="generic-fallback-page",
        statement=(
            "Multiple distinct paths are returning the same low-signal 404 fallback page "
            f"(fingerprint {body_hash})."
        ),
        status="supported",
        evidence_ids=evidence_ids,
    )


def _page_summary_from_result(result: ToolResult, data: dict[str, object]) -> dict[str, object]:
    if result["tool"] in {"fetch_url", "manual_request"}:
        page_summary = data.get("page_summary")
        if isinstance(page_summary, dict):
            return page_summary

    if result["tool"] == "parse_html":
        return {
            key: value
            for key, value in data.items()
            if key in {"forms", "links", "parameters", "request_candidates", "parameterized_targets"}
        }

    return {}


def _string_list_mapping(value: object) -> dict[str, list[str]]:
    if not isinstance(value, dict):
        return {}
    normalized: dict[str, list[str]] = {}
    for key, item in value.items():
        key_text = str(key).strip()
        if not key_text or not isinstance(item, list):
            continue
        normalized[key_text] = [str(entry).strip() for entry in item if str(entry).strip()]
    return normalized


def _sqlmap_enumeration_failures(value: object) -> list[dict[str, str]]:
    if not isinstance(value, list):
        return []
    failures: list[dict[str, str]] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind") or "").strip()
        if not kind:
            continue
        failures.append(
            {
                "kind": kind,
                "table": str(item.get("table") or "").strip(),
                "database": str(item.get("database") or "").strip(),
            }
        )
    return failures


def _sqlmap_retry_hint(
    *,
    preferred_database: str | None,
    preferred_table: str | None,
    preferred_columns: list[str],
    retry_switches: list[str],
    enumeration_failures: list[dict[str, str]],
) -> str | None:
    if preferred_columns or not enumeration_failures:
        return None

    failure_kinds = {item.get("kind") for item in enumeration_failures}
    if "column_names_unavailable" not in failure_kinds and "dump_rows_unavailable" not in failure_kinds:
        return None

    switch_text = "、".join(retry_switches) if retry_switches else "--hex、--no-cast"
    if preferred_table and preferred_database:
        return (
            f"sqlmap 在枚举 {preferred_database}.{preferred_table} 时遇到了数据提取限制。"
            f"继续停留在 sqlmap 利用链中，优先使用 {switch_text} 这类恢复选项重试，"
            "必要时再补充 `--common-columns`，不要切回手工 UNION 探测。"
        )
    if preferred_table:
        return (
            f"sqlmap 在枚举表 {preferred_table} 时遇到了数据提取限制。"
            f"继续停留在 sqlmap 利用链中，优先使用 {switch_text} 这类恢复选项重试，"
            "不要切回手工 UNION 探测。"
        )
    return None


def _sqlmap_timeout_retry_switches(
    retry_switches: list[str],
    *,
    preferred_table: str | None,
    preferred_columns: list[str],
) -> list[str]:
    normalized = [item for item in dict.fromkeys(retry_switches) if item]
    if not normalized:
        normalized = ["--hex", "--no-cast"]
    if preferred_table and not preferred_columns and "--common-columns" not in normalized:
        normalized.append("--common-columns")
    return normalized


def _sqlmap_timeout_retry_hint(
    *,
    current_database: str,
    preferred_database: str | None,
    preferred_table: str | None,
    preferred_columns: list[str],
    retry_switches: list[str],
) -> str | None:
    switch_text = "、".join(f"`{item}`" for item in retry_switches) if retry_switches else ""
    if preferred_database and preferred_table and preferred_columns:
        dump_columns = _preferred_sqlmap_dump_columns(preferred_columns)
        column_scope = ""
        if dump_columns:
            column_scope = f"，必要时可先用 `-C {','.join(dump_columns)}` 缩小字段范围"
        return (
            f"sqlmap 在转储 {preferred_database}.{preferred_table} 的数据时发生超时。"
            f"继续留在 sqlmap 利用链中，优先重试 `-D {preferred_database} -T {preferred_table} --dump`"
            f"{column_scope}，并适当提高超时；不要切回手工 payload。"
        )
    if preferred_database and preferred_table:
        switch_clause = f" 并补充 {switch_text}" if switch_text else ""
        return (
            f"sqlmap 在枚举 {preferred_database}.{preferred_table} 的列名时发生超时。"
            f"继续留在 sqlmap 利用链中，优先重试 `-D {preferred_database} -T {preferred_table} --columns`"
            f"{switch_clause}，必要时再提高超时，不要切回手工 payload。"
        )
    if current_database:
        return (
            f"sqlmap 在数据库 {current_database} 的定向枚举阶段发生超时。"
            f"继续留在 sqlmap 利用链中，优先重试 `-D {current_database} --tables`，"
            "不要切回低收益的手工 payload 试探。"
        )
    return None


def _preferred_sqlmap_database(
    current_database: str,
    tables_by_database: dict[str, list[str]],
) -> str | None:
    if current_database and current_database in tables_by_database:
        return current_database
    non_system = [
        database
        for database, tables in tables_by_database.items()
        if tables and database.lower() not in _SYSTEM_DATABASES
    ]
    if non_system:
        return sorted(non_system, key=lambda item: (item.lower() == "test", len(item), item))[0]
    for database, tables in tables_by_database.items():
        if tables:
            return database
    return None


def _preferred_sqlmap_table(
    preferred_database: str | None,
    tables_by_database: dict[str, list[str]],
    columns_by_table: dict[str, list[str]],
) -> str | None:
    candidates = list(tables_by_database.get(preferred_database or "", []))
    if not candidates:
        candidates = list(columns_by_table.keys())
    if not candidates:
        return None

    scored = sorted(
        candidates,
        key=lambda table: (-_score_sqlmap_table_name(table), len(table), table.lower()),
    )
    if len(scored) == 1 or _score_sqlmap_table_name(scored[0]) > 0:
        return scored[0]
    return None


def _score_sqlmap_table_name(table_name: str) -> int:
    lowered = table_name.lower()
    return sum(2 if token in lowered else 0 for token in _HIGH_VALUE_TABLE_TOKENS)


def _score_sqlmap_column_name(column_name: str) -> int:
    lowered = column_name.lower()
    return sum(2 if token in lowered else 0 for token in _HIGH_VALUE_COLUMN_TOKENS)


def _preferred_sqlmap_dump_columns(columns: list[str]) -> list[str]:
    scored = sorted(
        [column for column in columns if column],
        key=lambda column: (-_score_sqlmap_column_name(column), len(column), column.lower()),
    )
    return [column for column in scored if _score_sqlmap_column_name(column) > 0][:3]


def _string_list(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if str(item).strip()]


def _merge_known_sqlmap_state(
    state: AgentState,
    *,
    current_database: str,
    tables_by_database: dict[str, list[str]],
    columns_by_table: dict[str, list[str]],
) -> tuple[str, dict[str, list[str]], dict[str, list[str]]]:
    merged_current_database = current_database or _known_sqlmap_current_database_from_state(state)
    merged_tables = _merge_string_list_mapping(_known_sqlmap_tables_from_state(state), tables_by_database)
    merged_columns = _merge_string_list_mapping(_known_sqlmap_columns_from_state(state), columns_by_table)
    return merged_current_database, merged_tables, merged_columns


def _known_sqlmap_current_database_from_state(state: AgentState) -> str:
    for item in reversed(state.planning.hypotheses):
        if item.id != "sqlmap-current-db-known" or item.status != "supported":
            continue
        match = _SQLMAP_HYPOTHESIS_CURRENT_DB_RE.match(item.statement.strip())
        if match:
            return match.group(1).strip()
    for item in reversed(state.evidence):
        if item.source_tool != "run_sqlmap":
            continue
        match = _SQLMAP_EVIDENCE_CURRENT_DB_RE.match(item.summary.strip())
        if match:
            return match.group(1).strip()
    return ""


def _known_sqlmap_tables_from_state(state: AgentState) -> dict[str, list[str]]:
    tables_by_database: dict[str, list[str]] = {}
    for item in state.planning.hypotheses:
        if item.id != "sqlmap-table-candidates" or item.status != "supported":
            continue
        match = _SQLMAP_HYPOTHESIS_TABLES_RE.match(item.statement.strip())
        if not match:
            continue
        database = match.group(1).strip()
        tables = [part.strip() for part in match.group(2).split(",") if part.strip()]
        if database and tables:
            tables_by_database[database] = list(dict.fromkeys([*tables_by_database.get(database, []), *tables]))
    for item in state.evidence:
        if item.source_tool != "run_sqlmap":
            continue
        match = _SQLMAP_EVIDENCE_TABLES_RE.match(item.summary.strip())
        if not match:
            continue
        database = match.group(1).strip()
        tables = [part.strip() for part in match.group(2).split(",") if part.strip()]
        if database and tables:
            tables_by_database[database] = list(dict.fromkeys([*tables_by_database.get(database, []), *tables]))
    return tables_by_database


def _known_sqlmap_columns_from_state(state: AgentState) -> dict[str, list[str]]:
    columns_by_table: dict[str, list[str]] = {}
    for item in state.planning.hypotheses:
        if item.id != "sqlmap-column-candidates" or item.status != "supported":
            continue
        match = _SQLMAP_HYPOTHESIS_COLUMNS_RE.match(item.statement.strip())
        if not match:
            continue
        table = match.group(1).strip()
        columns = [part.strip() for part in match.group(2).split(",") if part.strip()]
        if table and columns:
            columns_by_table[table] = list(dict.fromkeys([*columns_by_table.get(table, []), *columns]))
    for item in state.evidence:
        if item.source_tool != "run_sqlmap":
            continue
        match = _SQLMAP_EVIDENCE_COLUMNS_RE.match(item.summary.strip())
        if not match:
            continue
        table = match.group(1).strip()
        columns = [part.strip() for part in match.group(2).split(",") if part.strip()]
        if table and columns:
            columns_by_table[table] = list(dict.fromkeys([*columns_by_table.get(table, []), *columns]))
    return columns_by_table


def _merge_string_list_mapping(
    base: dict[str, list[str]],
    update: dict[str, list[str]],
) -> dict[str, list[str]]:
    merged = {key: list(value) for key, value in base.items()}
    for key, items in update.items():
        merged[key] = list(dict.fromkeys([*merged.get(key, []), *items]))
    return merged


def _page_summary_has_signal(page_summary: dict[str, object]) -> bool:
    forms = page_summary.get("forms")
    form_entries = forms if isinstance(forms, list) else []
    return bool(
        _string_list(page_summary.get("links"))
        or _string_list(page_summary.get("parameters"))
        or _string_list(page_summary.get("request_candidates"))
        or [
            item
            for item in form_entries
            if isinstance(item, dict)
        ]
    )


def _query_param_names(url: str) -> list[str]:
    parsed = parse.urlsplit(url)
    return [key for key, _ in parse.parse_qsl(parsed.query, keep_blank_values=True)]


def _query_parameter_values(url: str) -> dict[str, str]:
    parsed = parse.urlsplit(url)
    return {
        key: value
        for key, value in parse.parse_qsl(parsed.query, keep_blank_values=True)
        if key and value
    }


def _observed_parameter_names(state: AgentState) -> list[str]:
    names: list[str] = []
    for item in reversed(state.runtime.http_observations):
        raw_names = item.get("observed_parameters")
        if not isinstance(raw_names, list):
            continue
        for name in raw_names:
            normalized = str(name).strip()
            if normalized and normalized not in names:
                names.append(normalized)
    return names


def _observed_parameter_examples(state: AgentState) -> dict[str, str]:
    examples: dict[str, str] = {}
    for item in reversed(state.runtime.http_observations):
        candidate_url = str(item.get("url") or "").strip()
        if not candidate_url:
            continue
        for key, value in parse.parse_qsl(parse.urlsplit(candidate_url).query, keep_blank_values=True):
            if key and value and key not in examples:
                examples[key] = value
    return examples


def _parameter_hint_text(parameters: list[str]) -> str:
    return ", ".join(parameters[:3]) or "known parameters"


def _parameterized_example_url(target: str, parameters: list[str], state: AgentState) -> str | None:
    if not parameters:
        return None

    examples = _observed_parameter_examples(state)
    example_params: list[tuple[str, str]] = []
    for name in parameters[:2]:
        value = examples.get(name) or _default_parameter_value(name)
        if value:
            example_params.append((name, value))
    if not example_params:
        return None

    parsed = parse.urlsplit(target)
    merged = dict(parse.parse_qsl(parsed.query, keep_blank_values=True))
    for key, value in example_params:
        merged.setdefault(key, value)
    return parse.urlunsplit(parsed._replace(query=parse.urlencode(merged, doseq=True)))


def _example_clause(example_url: str | None) -> str:
    if not example_url:
        return ""
    return f" (for example {example_url})"


def _is_concrete_parameterized_sql_error_surface(result: ToolResult, data: dict[str, object]) -> bool:
    if result["tool"] not in {"fetch_url", "manual_request"}:
        return False

    current_url = str(data.get("url") or "").strip()
    if not current_url or not parse.urlsplit(current_url).query:
        return False

    return _has_sql_error_signals(data)


def _default_parameter_value(parameter: str) -> str:
    lowered = parameter.lower()
    if lowered.endswith("id") or lowered in {"id", "uid", "item", "page", "num"}:
        return "1"
    return "test"


def _looks_like_quote_mutated_payload(values: dict[str, str]) -> bool:
    for value in values.values():
        lowered = value.lower()
        if "'" in value or '"' in value:
            return True
        if any(token in lowered for token in (" or ", " and ", " union ", "--", "#", "/*", "sleep(", "benchmark(")):
            return True
    return False


def _looks_like_visible_sql_query(text: str) -> bool:
    lowered = text.lower()
    return (
        "select " in lowered
        and " from " in lowered
        and " where " in lowered
        and any(token in text for token in ("$_GET[", "$_POST[", "$_REQUEST["))
    )


def _extract_visible_sql_schema(text: str) -> tuple[str, list[str]]:
    if not text:
        return "", []

    match = _VISIBLE_SQL_SELECT_RE.search(text)
    if not match:
        return "", []

    table = _normalize_sql_identifier(match.group("table"))
    if not table:
        return "", []

    columns: list[str] = []
    for raw_column in match.group("columns").split(","):
        normalized = _normalize_sql_identifier(raw_column)
        if normalized and normalized not in columns:
            columns.append(normalized)
    return table, columns


def _normalize_sql_identifier(value: str) -> str:
    normalized = value.strip().strip("`\"'")
    if not normalized:
        return ""

    normalized = re.sub(r"\s+as\s+.+$", "", normalized, flags=re.IGNORECASE).strip()
    normalized = normalized.split()[0]
    if "." in normalized:
        normalized = normalized.split(".")[-1]
    normalized = normalized.strip("`\"'")
    if normalized == "*":
        return ""
    return normalized if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", normalized) else ""


def _visible_sql_schema_from_state(state: AgentState) -> tuple[str, list[str]]:
    for item in reversed(state.planning.hypotheses):
        if item.id != "visible-sql-schema" or item.status != "supported":
            continue
        match = _VISIBLE_SQL_SCHEMA_HYPOTHESIS_RE.match(item.statement.strip())
        if not match:
            continue
        table = match.group("table").strip().strip("`")
        columns = [
            part.strip().strip("`")
            for part in match.group("columns").split(",")
            if part.strip()
        ]
        if table:
            return table, columns
    return "", []


def _best_web_target(candidates: list[object]) -> str | None:
    normalized: list[tuple[int, str]] = []
    for candidate in candidates[:20]:
        if not isinstance(candidate, str) or not candidate.strip():
            continue
        score = _score_web_target(candidate)
        normalized.append((score, candidate))

    if not normalized:
        return None
    normalized.sort(key=lambda item: (-item[0], item[1]))
    return normalized[0][1]


def _best_data_endpoint(candidates: list[object]) -> str | None:
    normalized: list[tuple[int, str]] = []
    for candidate in candidates[:20]:
        if not isinstance(candidate, str) or not candidate.strip():
            continue
        score = _score_web_target(candidate)
        if _looks_like_data_endpoint(candidate):
            score += 4
        normalized.append((score, candidate))

    if not normalized:
        return None
    normalized.sort(key=lambda item: (-item[0], item[1]))
    return normalized[0][1]


def _best_observed_data_endpoint(state: AgentState) -> str | None:
    candidates: list[str] = []
    for item in reversed(state.runtime.http_observations):
        current_url = str(item.get("url") or "").strip()
        if current_url and _looks_like_data_endpoint(current_url):
            candidates.append(current_url)

        raw_candidates = item.get("request_candidates")
        if isinstance(raw_candidates, list):
            for candidate in raw_candidates:
                normalized = str(candidate).strip()
                if normalized and _looks_like_data_endpoint(normalized):
                    candidates.append(normalized)

    deduped = list(dict.fromkeys(candidates))
    return _best_data_endpoint(deduped)


def _best_app_script(candidates: list[object]) -> str | None:
    normalized: list[tuple[int, str]] = []
    for candidate in candidates[:20]:
        if not isinstance(candidate, str) or not candidate.strip():
            continue
        if not _looks_like_app_script(candidate):
            continue
        score = 1
        path = parse.urlsplit(candidate).path.lower()
        if any(token in path for token in ("data", "app", "main", "client")):
            score += 2
        if not path.endswith(".min.js"):
            score += 1
        normalized.append((score, candidate))

    if not normalized:
        return None
    normalized.sort(key=lambda item: (-item[0], item[1]))
    return normalized[0][1]


def _score_web_target(candidate: str) -> int:
    parsed = parse.urlsplit(candidate)
    path = parsed.path.lower()
    query_names = _query_param_names(candidate)

    score = 1
    if parsed.query:
        score += 4
    if path.endswith((".php", ".asp", ".aspx", ".jsp")):
        score += 2
    if any(token in path for token in _PRIORITY_WEB_TOKENS):
        score += 2
    if any(name in {"id", "uid", "user", "item", "page", "search", "query"} for name in query_names):
        score += 2
    if path in {"", "/", "/index.php"}:
        score -= 2
    return score


def _looks_like_sqli_surface(candidate: str) -> bool:
    lowered = parse.urlsplit(candidate).path.lower()
    return any(token in lowered for token in ("select", "query", "search", "sql"))


def _looks_like_data_endpoint(candidate: str) -> bool:
    path = parse.urlsplit(candidate).path.lower()
    if not path:
        return False
    if path.endswith(_STATIC_ASSET_SUFFIXES):
        return False

    segments = [segment for segment in path.split("/") if segment]
    tail = segments[-1] if segments else ""
    stem = tail.rsplit(".", 1)[0] if tail else ""
    tokens = {tail, stem, *segments}
    return any(token in _DATA_ENDPOINT_TOKENS for token in tokens) or any(
        f"/{token}/" in path for token in _DATA_ENDPOINT_TOKENS
    )


def _should_prioritize_data_endpoint(state: AgentState) -> bool:
    if state.planning.challenge_type_guess == "sql_injection":
        return True
    return any(
        item.id in {"visible-sql-query", "sqli-confirmed", "sqli-suspected"}
        and item.status in {"active", "supported"}
        for item in state.planning.hypotheses
    )


def _looks_like_app_script(candidate: str) -> bool:
    path = parse.urlsplit(candidate).path.lower()
    return path.endswith(".js") and not any(token in path for token in _COMMON_SCRIPT_TOKENS)


def _sibling_dynamic_routes(candidates: list[object], *, current_url: str) -> list[str]:
    current_parts = parse.urlsplit(current_url)
    current_dir = current_parts.path.rsplit("/", 1)[0]
    normalized: list[str] = []
    for candidate in candidates[:20]:
        if not isinstance(candidate, str) or not candidate.strip():
            continue
        parsed = parse.urlsplit(candidate)
        path = parsed.path.lower()
        if not path or path.endswith(_STATIC_ASSET_SUFFIXES):
            continue
        if not path.endswith((".php", ".asp", ".aspx", ".jsp")):
            continue
        candidate_dir = path.rsplit("/", 1)[0]
        if current_dir and candidate_dir != current_dir:
            continue
        if path in {"", "/", "/index.php"}:
            continue
        normalized.append(candidate)
    return list(dict.fromkeys(normalized))


def _unexplored_sibling_routes(state: AgentState) -> list[str]:
    candidates: list[str] = []
    for item in state.runtime.http_observations:
        raw_candidates = item.get("request_candidates")
        if not isinstance(raw_candidates, list):
            continue
        candidates.extend(str(candidate) for candidate in raw_candidates if str(candidate).strip())

    sibling_routes = _sibling_dynamic_routes(candidates, current_url=state.challenge.target_url)
    if not sibling_routes:
        return []

    visited_paths = {
        (parse.urlsplit(str(item.get("url") or "")).path or "/").lower()
        for item in state.runtime.http_observations
        if str(item.get("url") or "").strip()
    }
    unexplored = [
        route
        for route in sibling_routes
        if (parse.urlsplit(route).path or "/").lower() not in visited_paths
    ]
    return sorted(
        list(dict.fromkeys(unexplored)),
        key=lambda route: (_route_suffix_sort_key(route), route),
    )


def _route_suffix_sort_key(route: str) -> tuple[int, int]:
    path = parse.urlsplit(route).path
    match = re.search(r"(\d+)(?=\.[A-Za-z0-9]+$)", path)
    if match is None:
        return (1, 0)
    return (0, -int(match.group(1)))
