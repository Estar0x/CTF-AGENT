from __future__ import annotations

import hashlib
import http.client
import json
import re
import ssl
from html import unescape
from html.parser import HTMLParser
from http.cookies import SimpleCookie
from pathlib import Path
from time import perf_counter
from urllib import error, parse, request

from agent_app.recovery.retry import exponential_backoff_delay, retry_sync
from agent_app.runtime.session import merge_cookie_jar, merge_headers
from agent_app.runtime.state import AgentState, ToolResult, flag_candidates_from_text
from agent_app.tools.handlers.common import save_artifact


class RetriableHTTPError(RuntimeError):
    """Retryable HTTP failure."""


class MalformedRequestURL(RuntimeError):
    """Request URL could not be normalized into a valid HTTP target."""


_IGNORED_URL_PREFIXES = ("javascript:", "mailto:", "tel:", "data:", "#")
_HTML_SNIPPET_MARKERS = ("<!doctype html", "<html", "<body", "<form", "<a ", "<script")
_INLINE_REQUEST_PATTERNS = (
    re.compile(r"""fetch\(\s*["']([^"']+)["']""", flags=re.IGNORECASE),
    re.compile(r"""axios\.(?:get|post|put|delete)\(\s*["']([^"']+)["']""", flags=re.IGNORECASE),
    re.compile(r"""\$\.(?:get|post)\(\s*["']([^"']+)["']""", flags=re.IGNORECASE),
    re.compile(r"""url\s*:\s*["']([^"']+)["']""", flags=re.IGNORECASE),
    re.compile(r"""open\(\s*["'][A-Z]+["']\s*,\s*["']([^"']+)["']""", flags=re.IGNORECASE),
)
_QUOTED_ENDPOINT_RE = re.compile(
    r"""["']((?:https?://|/|\./|\.\./)[^"'<> ]+\.(?:php|asp|aspx|jsp|json|txt|cgi|bak|zip|sql)(?:\?[^"'<> ]*)?)["']""",
    flags=re.IGNORECASE,
)
_ATTRIBUTE_VALUE_RE = re.compile(
    r"""(?:href|src|action)\s*=\s*["']([^"']+)["']""",
    flags=re.IGNORECASE,
)
_ABSOLUTE_URL_RE = re.compile(r"""https?://[^\s"'<>]+""", flags=re.IGNORECASE)
_DB_ERROR_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"call to a member function\s+"
            r"(fetch_(?:object|assoc|array|row)|num_rows)\(\)\s+on bool",
            flags=re.IGNORECASE,
        ),
        "query result bool dereference",
    ),
    (
        re.compile(
            r"supplied argument is not a valid (?:mysql|mysqli|postgresql|sqlite) result",
            flags=re.IGNORECASE,
        ),
        "invalid database result",
    ),
    (
        re.compile(
            r"expects parameter \d+ to be (?:mysqli_result|pg_result|sqlite3result|resource), bool given",
            flags=re.IGNORECASE,
        ),
        "database result type mismatch",
    ),
)
_FAKE_HTML_PATHS = {
    "/a",
    "/body",
    "/dd",
    "/div",
    "/dl",
    "/form",
    "/head",
    "/html",
    "/input",
    "/li",
    "/link",
    "/meta",
    "/p",
    "/pre",
    "/script",
    "/span",
    "/style",
    "/title",
    "/ul",
}


class _FormAwareHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.in_title = False
        self.current_form: dict[str, object] | None = None
        self.title_parts: list[str] = []
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict[str, object]] = []
        self.params: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {key: value or "" for key, value in attrs}
        if tag == "title":
            self.in_title = True
        elif tag == "a":
            href = _clean_candidate_value(attr_map.get("href", ""))
            if href:
                self.links.append(href)
                self.params.update(_query_param_names(href))
        elif tag == "script":
            src = _clean_candidate_value(attr_map.get("src", ""))
            if src:
                self.scripts.append(src)
        elif tag == "form":
            action = _clean_candidate_value(attr_map.get("action", ""), allow_empty=True) or ""
            self.current_form = {
                "method": (attr_map.get("method") or "GET").upper(),
                "action": action,
                "inputs": [],
            }
            self.params.update(_query_param_names(action))
        elif tag == "input" and self.current_form is not None:
            field_name = attr_map.get("name", "")
            if field_name:
                cast_inputs = self.current_form.setdefault("inputs", [])
                assert isinstance(cast_inputs, list)
                cast_inputs.append(
                    {
                        "name": field_name,
                        "type": attr_map.get("type", "text"),
                    }
                )
                self.params.add(field_name)

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self.in_title = False
        elif tag == "form" and self.current_form is not None:
            self.forms.append(self.current_form)
            self.current_form = None

    def handle_data(self, data: str) -> None:
        if self.in_title and data.strip():
            self.title_parts.append(data.strip())


def fetch_url(tool_input: dict[str, object], state: AgentState) -> ToolResult:
    url = str(tool_input.get("url") or state.challenge.target_url)
    method = str(tool_input.get("method", "GET")).upper()
    params = _mapping_from_any(tool_input.get("params"))
    form = _mapping_from_any(tool_input.get("form"))
    body = tool_input.get("body")
    headers = _mapping_from_any(tool_input.get("headers"))
    cookies = _mapping_from_any(tool_input.get("cookies"))
    timeout_s = int(tool_input.get("timeout_s", 15))
    save_body_artifact = bool(tool_input.get("save_body_artifact", False))
    insecure_tls = bool(tool_input.get("insecure_tls", state.runtime.insecure_tls))

    requested_url = _build_url(url, params)
    full_url, url_normalization_note = _normalize_request_url(requested_url)
    merged_headers = merge_headers(state.session.default_headers, headers)
    merged_cookies = merge_cookie_jar(state.session.cookie_jar, cookies)
    if merged_cookies and "Cookie" not in merged_headers:
        merged_headers["Cookie"] = "; ".join(f"{key}={value}" for key, value in merged_cookies.items())

    body_bytes = _body_to_bytes(body, form)
    if body_bytes is not None and "Content-Type" not in merged_headers and form:
        merged_headers["Content-Type"] = "application/x-www-form-urlencoded"

    network_timing: dict[str, int] = {"response_time_ms": 0}

    def _send() -> tuple[request.addinfourl, bytes]:
        started = perf_counter()
        try:
            response, response_body = _perform_request(
                full_url,
                method=method,
                headers=merged_headers,
                body=body_bytes,
                timeout_s=timeout_s,
                proxy=state.runtime.http_proxy,
                insecure_tls=insecure_tls,
            )
        except (ValueError, http.client.InvalidURL) as exc:
            raise MalformedRequestURL(str(exc)) from exc
        except error.HTTPError as exc:
            if method in {"GET", "HEAD"} and exc.code in {429, 500, 502, 503, 504}:
                raise RetriableHTTPError(f"HTTP {exc.code} for {full_url}") from exc
            response_body = exc.read()
            network_timing["response_time_ms"] = max(int((perf_counter() - started) * 1000), 0)
            return exc, response_body
        network_timing["response_time_ms"] = max(int((perf_counter() - started) * 1000), 0)
        return response, response_body

    try:
        response, response_body = retry_sync(
            _send,
            attempts=3 if method in {"GET", "HEAD"} else 1,
            retriable=(RetriableHTTPError,),
            delay_strategy=exponential_backoff_delay,
        )
    except MalformedRequestURL as exc:
        summary = (
            f"Invalid request URL for {method} {requested_url}: {exc}. "
            f"{_invalid_url_recovery_hint(requested_url, params)}"
        )
        data = {
            "url": full_url,
            "requested_url": requested_url,
            "url_normalized_from": requested_url if requested_url != full_url else None,
            "url_normalization_note": url_normalization_note,
        }
        return ToolResult(
            ok=False,
            tool="fetch_url",
            summary=summary,
            execution_time_ms=0,
            data=data,
            artifacts=[],
            session_updates={},
            progress_signal=False,
            error={
                "code": "invalid_url",
                "summary": summary,
                "recoverable": True,
            },
        )

    status_code = getattr(response, "status", None) or response.getcode()
    response_headers = dict(response.headers.items())
    session_updates = {"cookie_jar": _extract_cookies(response.headers)}
    content_type = response_headers.get("Content-Type", "")
    text_response = _is_text_response(content_type)
    body_excerpt = ""
    body_length = len(response_body)
    body_sha256_prefix = hashlib.sha256(response_body).hexdigest()[:16]
    artifacts: list[dict[str, object]] = []
    page_summary: dict[str, object] | None = None
    page_evidence: list[dict[str, object]] = []
    indicator_source = ""

    if text_response:
        body_text = response_body.decode(_charset_from_content_type(content_type), errors="replace")
        indicator_source = body_text[:8000]
        if save_body_artifact or len(body_text) > 4000:
            artifacts.append(
                save_artifact(
                    state,
                    source_tool="fetch_url",
                    content=response_body,
                    suggested_name=_artifact_name_for_url(full_url, suffix=".txt"),
                    mime_type=content_type or "text/plain",
                    summary=f"Saved HTTP body from {full_url}",
                    kind="http_body",
                )
            )
        body_excerpt = body_text[:2000]
        if _looks_like_html(content_type, body_text):
            page_summary = _summarize_html_page(body_text, base_url=full_url)
            if _page_summary_has_signal(page_summary):
                page_evidence.append(
                    {
                        "id": f"html-structure-{len(state.evidence) + 1}",
                        "source_tool": "fetch_url",
                        "summary": (
                            "Structured HTML signals discovered: "
                            f"{len(_string_list(page_summary.get('links')))} link(s), "
                            f"{len(_list_of_dicts(page_summary.get('forms')))} form(s), "
                            f"{len(_string_list(page_summary.get('request_candidates')))} request candidate(s)"
                        ),
                        "tags": ["html", "recon"],
                        "url": full_url,
                        "artifact_ids": [str(item["id"]) for item in artifacts],
                        "confidence": 0.75,
                    }
                )
        else:
            page_summary = _summarize_text_request_candidates(
                body_text,
                base_url=_text_candidate_base_url(full_url, content_type=content_type, state=state),
            )
            if _page_summary_has_signal(page_summary):
                page_evidence.append(
                    {
                        "id": f"text-structure-{len(state.evidence) + 1}",
                        "source_tool": "fetch_url",
                        "summary": (
                            "Structured text endpoint signals discovered: "
                            f"{len(_string_list(page_summary.get('request_candidates')))} request candidate(s)"
                        ),
                        "tags": ["text", "recon"],
                        "url": full_url,
                        "artifact_ids": [str(item["id"]) for item in artifacts],
                        "confidence": 0.72,
                    }
                )
    else:
        artifacts.append(
            save_artifact(
                state,
                source_tool="fetch_url",
                content=response_body,
                suggested_name=_artifact_name_for_url(full_url, suffix=".bin"),
                mime_type=content_type or "application/octet-stream",
                summary=f"Binary response from {full_url}",
                kind="binary",
            )
        )

    indicators = extract_indicators({"text": indicator_source or body_excerpt or ""}, state)
    indicator_data = indicators["data"]
    progress_signal = (
        200 <= status_code < 400
        or _page_summary_has_signal(page_summary)
        or bool(
            indicator_data.get("flags")
            or indicator_data.get("db_errors")
            or indicator_data.get("file_paths")
        )
    )
    evidence_payload = {
        "id": f"ev-{len(state.evidence) + 1}",
        "source_tool": "fetch_url",
        "summary": f"Fetched {full_url} with status {status_code}",
        "tags": ["http", "fetch"],
        "url": full_url,
        "artifact_ids": [str(item["id"]) for item in artifacts],
        "confidence": 0.8,
    }
    data = {
        "url": full_url,
        "requested_url": requested_url,
        "url_normalized_from": requested_url if requested_url != full_url else None,
        "url_normalization_note": url_normalization_note,
        "status_code": status_code,
        "response_time_ms": network_timing["response_time_ms"],
        "response_headers": _header_preview(response_headers),
        "insecure_tls_used": insecure_tls,
        "body_excerpt": body_excerpt,
        "body_text_preview": indicator_source,
        "body_length": body_length,
        "body_sha256_prefix": body_sha256_prefix,
        "content_type": content_type,
        "page_summary": page_summary,
        "flags": indicator_data.get("flags", []),
        "db_errors": indicator_data.get("db_errors", []),
        "file_paths": indicator_data.get("file_paths", []),
        "evidence": [evidence_payload, *page_evidence, *indicators["data"].get("evidence", [])],
    }
    summary = f"{method} {full_url} -> {status_code}"
    if not text_response:
        summary += f" (binary saved to {artifacts[0]['path']})"

    return ToolResult(
        ok=200 <= status_code < 400,
        tool="fetch_url",
        summary=summary,
        execution_time_ms=0,
        data=data,
        artifacts=artifacts,
        session_updates=session_updates,
        progress_signal=progress_signal,
        error=None if 200 <= status_code < 400 else {
            "code": f"http_{status_code}",
            "summary": f"HTTP {status_code} returned from {full_url}",
            "recoverable": status_code in {429, 500, 502, 503, 504},
        },
    )


def manual_request(tool_input: dict[str, object], state: AgentState) -> ToolResult:
    result = fetch_url(tool_input, state)
    result["tool"] = "manual_request"
    response_time = result["data"].get("response_time_ms")
    if response_time is not None:
        result["summary"] = f"{result['summary']} ({response_time} ms)"
    return result


def parse_html(tool_input: dict[str, object], _state: AgentState) -> ToolResult:
    html = str(tool_input.get("html") or tool_input.get("text") or "")
    base_url = str(tool_input.get("base_url", "")).strip() or None
    page_summary = _summarize_html_page(html, base_url=base_url)
    forms = _list_of_dicts(page_summary.get("forms"))
    links = _string_list(page_summary.get("links"))
    request_candidates = _string_list(page_summary.get("request_candidates"))
    title = str(page_summary.get("title") or "")
    data = {
        **page_summary,
        "evidence": [
            {
                "id": "parsed-html",
                "source_tool": "parse_html",
                "summary": (
                    f"Parsed HTML with {len(forms)} form(s), {len(links)} link(s), "
                    f"and {len(request_candidates)} request candidate(s)"
                ),
                "tags": ["html", "recon"],
                "url": base_url,
                "artifact_ids": [],
                "confidence": 0.7,
            }
        ],
    }
    summary = (
        f"Parsed HTML: title={title or 'N/A'}, forms={len(forms)}, "
        f"links={len(links)}, requests={len(request_candidates)}"
    )
    return ToolResult(
        ok=True,
        tool="parse_html",
        summary=summary,
        execution_time_ms=0,
        data=data,
        artifacts=[],
        session_updates={},
        progress_signal=_page_summary_has_signal(page_summary),
        error=None,
    )


def extract_indicators(tool_input: dict[str, object], _state: AgentState) -> ToolResult:
    text = unescape(str(tool_input.get("text", "")))
    flags = flag_candidates_from_text(text)
    db_errors = _extract_db_errors(text)
    file_paths = _extract_file_paths(text)[:10]
    evidence: list[dict[str, object]] = []
    if flags:
        evidence.append(
            {
                "id": "flag-candidate",
                "source_tool": "extract_indicators",
                "summary": f"Found {len(flags)} flag candidate(s)",
                "tags": ["flag"],
                "url": None,
                "artifact_ids": [],
                "confidence": 0.9,
            }
        )
    if db_errors:
        evidence.append(
            {
                "id": "db-error",
                "source_tool": "extract_indicators",
                "summary": f"Detected database error markers: {', '.join(db_errors[:3])}",
                "tags": ["sql", "error"],
                "url": None,
                "artifact_ids": [],
                "confidence": 0.7,
            }
        )

    summary_parts = []
    if flags:
        summary_parts.append(f"flags={len(flags)}")
    if db_errors:
        summary_parts.append(f"db_errors={len(db_errors)}")
    if file_paths:
        summary_parts.append(f"paths={len(file_paths)}")
    summary = "Indicators: " + (", ".join(summary_parts) if summary_parts else "none")
    return ToolResult(
        ok=True,
        tool="extract_indicators",
        summary=summary,
        execution_time_ms=0,
        data={"flags": flags, "db_errors": db_errors, "file_paths": file_paths, "evidence": evidence},
        artifacts=[],
        session_updates={},
        progress_signal=bool(flags or db_errors or file_paths),
        error=None,
    )


def _extract_db_errors(text: str) -> list[str]:
    lowered = text.lower()
    matches: list[str] = []
    for marker in (
        "sql syntax",
        "mysql",
        "postgresql",
        "sqlite",
        "odbc",
        "oracle error",
        "warning: mysql",
        "warning: mysqli",
        "mysqli_sql_exception",
        "pdoexception",
        "sqlstate[",
    ):
        if marker in lowered and marker not in matches:
            matches.append(marker)

    for pattern, label in _DB_ERROR_PATTERNS:
        if pattern.search(text) and label not in matches:
            matches.append(label)

    return matches


def record_finding(tool_input: dict[str, object], _state: AgentState) -> ToolResult:
    summary = str(tool_input.get("summary", "")).strip() or "Recorded finding"
    tags = [str(tag) for tag in tool_input.get("tags", [])] if isinstance(tool_input.get("tags"), list) else []
    url = str(tool_input.get("url")) if tool_input.get("url") else None
    evidence = {
        "id": str(tool_input.get("id") or f"finding-{abs(hash(summary)) % 100000}"),
        "source_tool": "record_finding",
        "summary": summary,
        "tags": tags,
        "url": url,
        "artifact_ids": [],
        "confidence": float(tool_input.get("confidence", 0.8)),
    }
    return ToolResult(
        ok=True,
        tool="record_finding",
        summary=summary,
        execution_time_ms=0,
        data={"evidence": [evidence]},
        artifacts=[],
        session_updates={},
        progress_signal=True,
        error=None,
    )


def update_plan_state(tool_input: dict[str, object], state: AgentState) -> ToolResult:
    updates = []
    changed = False
    if "phase" in tool_input:
        candidate_phase = str(tool_input["phase"])
        if candidate_phase != state.planning.phase:
            state.planning.phase = candidate_phase  # type: ignore[assignment]
            updates.append(f"phase={state.planning.phase}")
            changed = True
    if "challenge_type_guess" in tool_input:
        candidate_type = str(tool_input["challenge_type_guess"])
        if candidate_type != state.planning.challenge_type_guess:
            state.planning.challenge_type_guess = candidate_type
            updates.append(f"type={state.planning.challenge_type_guess}")
            changed = True
    if "next_action_hint" in tool_input:
        candidate_hint = str(tool_input["next_action_hint"])
        sanitized_hint = _sanitize_plan_hint(state, candidate_hint)
        if sanitized_hint != candidate_hint and sanitized_hint == (state.planning.next_action_hint or ""):
            updates.append("next_action_hint kept on sqlmap lane")
        elif sanitized_hint != state.planning.next_action_hint:
            updates.append("next_action_hint updated")
            changed = True
        state.planning.next_action_hint = sanitized_hint
    if changed:
        summary = f"Plan updated: {', '.join(updates)}"
    elif updates:
        summary = f"Plan unchanged: {', '.join(updates)}"
    else:
        summary = "Plan unchanged: no fields updated"
    return ToolResult(
        ok=True,
        tool="update_plan_state",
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
        progress_signal=changed,
        error=None,
    )


def _sanitize_plan_hint(state: AgentState, candidate_hint: str) -> str:
    candidate = candidate_hint.strip()
    if not candidate:
        return candidate

    if not _has_protected_sqlmap_lane(state):
        return candidate

    current_hint = (state.planning.next_action_hint or "").strip()
    if current_hint and _sqlmap_hint_specificity(current_hint) > _sqlmap_hint_specificity(candidate):
        return current_hint

    lowered = candidate.lower()
    manual_markers = (" manual", "union", "手动", "基础响应", "wrapper", "fetch")
    sqlmap_markers = ("sqlmap", "--hex", "--no-cast", "--common-columns", "--dump", "--columns", "artifact")
    if any(marker in lowered for marker in manual_markers) and not any(
        marker in lowered for marker in sqlmap_markers
    ):
        return state.planning.next_action_hint or candidate

    return candidate


def _has_protected_sqlmap_lane(state: AgentState) -> bool:
    protected_ids = {
        "sqlmap-current-db-known",
        "sqlmap-table-candidates",
        "sqlmap-column-candidates",
        "sqlmap-enumeration-retry-needed",
    }
    return any(
        item.id in protected_ids and item.status == "supported"
        for item in state.planning.hypotheses
    )


def _sqlmap_hint_specificity(text: str) -> int:
    normalized = text.strip().lower()
    if not normalized:
        return 0

    markers = {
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
    for marker, weight in markers.items():
        score += normalized.count(marker) * weight
    return score


def _summarize_html_page(html_text: str, *, base_url: str | None = None) -> dict[str, object]:
    normalized_html = unescape(html_text or "")
    parser = _FormAwareHTMLParser()
    parser.feed(normalized_html)
    parser.close()

    title = " ".join(parser.title_parts).strip()
    links = _normalize_candidate_list(parser.links, base_url=base_url)
    scripts = _normalize_candidate_list(parser.scripts, base_url=base_url)

    forms: list[dict[str, object]] = []
    form_action_urls: list[str] = []
    parameters = set(parser.params)
    for form in parser.forms[:10]:
        raw_action = str(form.get("action", "")).strip()
        action_url = _resolve_candidate_url(raw_action, base_url=base_url) if raw_action else (base_url or "")
        if action_url:
            form_action_urls.append(action_url)
            parameters.update(_query_param_names(action_url))

        inputs_payload: list[dict[str, str]] = []
        raw_inputs = form.get("inputs", [])
        if isinstance(raw_inputs, list):
            for item in raw_inputs[:20]:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name", "")).strip()
                if not name:
                    continue
                inputs_payload.append(
                    {
                        "name": name,
                        "type": str(item.get("type", "text") or "text"),
                    }
                )
                parameters.add(name)

        forms.append(
            {
                "method": str(form.get("method", "GET") or "GET").upper(),
                "action": raw_action,
                "action_url": action_url,
                "inputs": inputs_payload,
            }
        )

    inline_request_candidates = _extract_inline_request_candidates(normalized_html, base_url=base_url)
    request_candidates = _dedupe_preserve_order(
        [*links, *scripts, *form_action_urls, *inline_request_candidates]
    )[:20]
    parameterized_targets = [
        candidate
        for candidate in request_candidates
        if parse.urlsplit(candidate).query
    ][:10]

    return {
        "title": title,
        "forms": forms,
        "links": links[:20],
        "scripts": scripts[:20],
        "parameters": sorted(parameters),
        "request_candidates": request_candidates,
        "parameterized_targets": parameterized_targets,
    }


def _summarize_text_request_candidates(text: str, *, base_url: str | None = None) -> dict[str, object]:
    request_candidates = _extract_inline_request_candidates(text, base_url=base_url)[:20]
    parameters = sorted(
        {
            parameter
            for candidate in request_candidates
            for parameter in _query_param_names(candidate)
        }
    )
    parameterized_targets = [
        candidate
        for candidate in request_candidates
        if parse.urlsplit(candidate).query
    ][:10]
    return {
        "title": "",
        "forms": [],
        "links": [],
        "scripts": [],
        "parameters": parameters,
        "request_candidates": request_candidates,
        "parameterized_targets": parameterized_targets,
    }


def _text_candidate_base_url(url: str, *, content_type: str, state: AgentState) -> str:
    if not _looks_like_javascript_asset(url, content_type):
        return url

    referrer_url = _find_referring_page_url(state, url)
    return referrer_url or url


def _looks_like_javascript_asset(url: str, content_type: str) -> bool:
    lowered_type = content_type.lower()
    path = parse.urlsplit(url).path.lower()
    return "javascript" in lowered_type or path.endswith(".js")


def _find_referring_page_url(state: AgentState, target_url: str) -> str | None:
    for item in reversed(state.runtime.http_observations):
        raw_candidates = item.get("request_candidates")
        if not isinstance(raw_candidates, list):
            continue
        candidates = {str(candidate).strip() for candidate in raw_candidates if str(candidate).strip()}
        if target_url not in candidates:
            continue

        candidate_url = str(item.get("url") or "").strip()
        if candidate_url:
            return candidate_url
    return None


def _perform_request(
    url: str,
    *,
    method: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout_s: int,
    proxy: str | None,
    insecure_tls: bool,
) -> tuple[request.addinfourl, bytes]:
    handlers: list[object] = [request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {})]
    if insecure_tls:
        handlers.append(request.HTTPSHandler(context=ssl._create_unverified_context()))
    opener = request.build_opener(*handlers)
    req = request.Request(url, data=body, headers=headers, method=method)
    with opener.open(req, timeout=timeout_s) as response:
        return response, response.read()


def _mapping_from_any(value: object) -> dict[str, str]:
    if isinstance(value, dict):
        return {str(key): str(item) for key, item in value.items()}
    return {}


def _build_url(url: str, params: dict[str, str]) -> str:
    if not params:
        return url
    parsed = parse.urlsplit(url)
    existing = dict(parse.parse_qsl(parsed.query, keep_blank_values=True))
    existing.update(params)
    return parse.urlunsplit(parsed._replace(query=parse.urlencode(existing, doseq=True)))


def _normalize_request_url(url: str) -> tuple[str, str | None]:
    candidate = str(url or "").strip()
    if not candidate:
        return candidate, None

    parsed = parse.urlsplit(candidate)
    normalized_path = parse.quote(parsed.path, safe="/%:@!$&'()*+,;=-._~")
    normalized_query = parse.quote(parsed.query, safe="=&%:@!$'()*+,;/-._~[]")
    normalized_fragment = parse.quote(parsed.fragment, safe="%:@!$&'()*+,;=/?-._~[]")
    normalized = parse.urlunsplit(
        parsed._replace(
            path=normalized_path,
            query=normalized_query,
            fragment=normalized_fragment,
        )
    )

    if normalized == candidate:
        return normalized, None
    return normalized, "percent-encoded unsafe URL characters before dispatch"


def _invalid_url_recovery_hint(url: str, params: dict[str, str]) -> str:
    parsed = parse.urlsplit(url.strip())
    if parsed.query and not params and any(character.isspace() for character in url):
        base_url = parse.urlunsplit(parsed._replace(query="", fragment=""))
        param_names = [key for key, _ in parse.parse_qsl(parsed.query, keep_blank_values=True)]
        if param_names:
            return (
                "The raw URL contains unencoded query payload text. Prefer passing the payload through the "
                f"`params` field instead, for example `{base_url}` with params like `{param_names[0]}=...`."
            )
    return (
        "Percent-encode unsafe URL characters, or split query payloads into the structured `params` field "
        "instead of embedding raw spaces/control characters in the URL."
    )


def _body_to_bytes(body: object, form: dict[str, str]) -> bytes | None:
    if form:
        return parse.urlencode(form, doseq=True).encode("utf-8")
    if body is None:
        return None
    if isinstance(body, (dict, list)):
        return json.dumps(body).encode("utf-8")
    return str(body).encode("utf-8")


def _extract_cookies(headers) -> dict[str, str]:
    cookie_jar: dict[str, str] = {}
    raw_values = headers.get_all("Set-Cookie", []) if hasattr(headers, "get_all") else []
    for raw_value in raw_values:
        cookie = SimpleCookie()
        cookie.load(raw_value)
        for key, morsel in cookie.items():
            cookie_jar[key] = morsel.value
    return cookie_jar


def _header_preview(headers: dict[str, str]) -> dict[str, str]:
    wanted = ("Content-Type", "Content-Length", "Location", "Server")
    return {key: value for key, value in headers.items() if key in wanted}


def _is_text_response(content_type: str) -> bool:
    lowered = content_type.lower()
    return (
        lowered.startswith("text/")
        or "json" in lowered
        or "xml" in lowered
        or "javascript" in lowered
        or "x-www-form-urlencoded" in lowered
        or lowered == ""
    )


def _charset_from_content_type(content_type: str) -> str:
    lowered = content_type.lower()
    if "charset=" in lowered:
        return lowered.split("charset=", 1)[1].split(";", 1)[0].strip()
    return "utf-8"


def _artifact_name_for_url(url: str, *, suffix: str) -> str:
    parsed = parse.urlsplit(url)
    name = Path(parsed.path or "response").name or "response"
    if not name.endswith(suffix):
        name = f"{name}{suffix}"
    return name


def _query_param_names(url: str) -> set[str]:
    parsed = parse.urlsplit(url)
    return {key for key, _ in parse.parse_qsl(parsed.query, keep_blank_values=True)}


def _clean_candidate_value(value: str, *, allow_empty: bool = False) -> str | None:
    candidate = unescape(value).strip()
    if not candidate:
        return "" if allow_empty else None
    lowered = candidate.lower()
    if lowered.startswith(_IGNORED_URL_PREFIXES):
        return "" if allow_empty else None
    return candidate


def _resolve_candidate_url(candidate: str, *, base_url: str | None = None) -> str:
    return parse.urljoin(base_url, candidate) if base_url else candidate


def _normalize_candidate_list(values: list[str], *, base_url: str | None = None) -> list[str]:
    normalized: list[str] = []
    for raw_value in values:
        cleaned = _clean_candidate_value(raw_value)
        if not cleaned:
            continue
        normalized.append(_resolve_candidate_url(cleaned, base_url=base_url))
    return _dedupe_preserve_order(normalized)


def _extract_inline_request_candidates(text: str, *, base_url: str | None = None) -> list[str]:
    raw_candidates: list[str] = []
    for pattern in _INLINE_REQUEST_PATTERNS:
        raw_candidates.extend(pattern.findall(text))
    raw_candidates.extend(_QUOTED_ENDPOINT_RE.findall(text))

    normalized: list[str] = []
    for candidate in raw_candidates:
        cleaned = _clean_candidate_value(candidate)
        if not cleaned:
            continue
        normalized.append(_resolve_candidate_url(cleaned, base_url=base_url))
    return _dedupe_preserve_order(normalized)


def _extract_file_paths(text: str) -> list[str]:
    raw_candidates = [
        *_ATTRIBUTE_VALUE_RE.findall(text),
        *_ABSOLUTE_URL_RE.findall(text),
        *_QUOTED_ENDPOINT_RE.findall(text),
    ]
    normalized: list[str] = []
    for candidate in raw_candidates:
        cleaned = _clean_candidate_value(candidate)
        if not cleaned:
            continue
        if cleaned.lower() in _FAKE_HTML_PATHS:
            continue
        normalized.append(cleaned)
    return _dedupe_preserve_order(normalized)


def _looks_like_html(content_type: str, body_text: str) -> bool:
    lowered_type = content_type.lower()
    if "html" in lowered_type:
        return True
    lowered_body = body_text[:1000].lower()
    return any(marker in lowered_body for marker in _HTML_SNIPPET_MARKERS)


def _page_summary_has_signal(page_summary: dict[str, object] | None) -> bool:
    if not isinstance(page_summary, dict):
        return False
    return bool(
        _string_list(page_summary.get("links"))
        or _string_list(page_summary.get("scripts"))
        or _string_list(page_summary.get("request_candidates"))
        or _string_list(page_summary.get("parameters"))
        or _list_of_dicts(page_summary.get("forms"))
    )


def _dedupe_preserve_order(values: list[str]) -> list[str]:
    seen: set[str] = set()
    deduped: list[str] = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        deduped.append(value)
    return deduped


def _string_list(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if str(item).strip()]


def _list_of_dicts(value: object) -> list[dict[str, object]]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]
