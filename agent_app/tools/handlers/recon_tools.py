from __future__ import annotations

import re
from pathlib import Path
from urllib import parse

from agent_app.runtime.state import AgentState, ToolResult
from agent_app.tools.command_runner import CommandExecutionError, run_command
from agent_app.tools.handlers.common import ensure_artifacts_dir, save_artifact
from agent_app.tools.handlers.http_tools import fetch_url
from agent_app.tools.tool_paths import resolve_dirsearch_command

_DIRSEARCH_CONSOLE_RE = re.compile(
    r"^\[(?P<timestamp>\d{2}:\d{2}:\d{2})\]\s+"
    r"(?P<status>\d{3})\s+-\s+(?P<size>\S+)\s+-\s+(?P<location>\S+)"
    r"(?:\s+->\s+(?P<redirect>\S+))?\s*$",
    re.MULTILINE,
)
_DIRSEARCH_PLAIN_RE = re.compile(
    r"^(?P<status>\d{3})\s+(?P<size>\S+)\s+(?P<location>\S+)"
    r"(?:\s+->\s+(?P<redirect>\S+))?\s*$",
    re.MULTILINE,
)


def probe_common_files(tool_input: dict[str, object], state: AgentState) -> ToolResult:
    base_url = str(tool_input.get("url") or state.challenge.target_url).rstrip("/")
    paths = tool_input.get(
        "paths",
        [".git/config", "robots.txt", "index.php.bak", "www.zip", "backup.zip"],
    )
    if not isinstance(paths, list):
        paths = [".git/config"]

    findings: list[dict[str, object]] = []
    hit_count = 0
    for raw_path in paths[:10]:
        candidate_url = parse.urljoin(f"{base_url}/", str(raw_path))
        result = fetch_url({"url": candidate_url, "method": "GET"}, state)
        status_code = result["data"].get("status_code", 0)
        if isinstance(status_code, int) and status_code in {200, 206, 301, 302, 403}:
            hit_count += 1
            findings.append(
                {
                    "id": f"probe-{hit_count}",
                    "source_tool": "probe_common_files",
                    "summary": f"Interesting path {candidate_url} returned status {status_code}",
                    "tags": ["recon", "path"],
                    "url": candidate_url,
                    "artifact_ids": [artifact["id"] for artifact in result.get("artifacts", [])],
                    "confidence": 0.7,
                }
            )

    return ToolResult(
        ok=True,
        tool="probe_common_files",
        summary=f"Probed {len(paths[:10])} common files, hits={hit_count}",
        execution_time_ms=0,
        data={"hits": findings, "evidence": findings},
        artifacts=[],
        session_updates={},
        progress_signal=bool(findings),
        error=None,
    )


def run_dirsearch(tool_input: dict[str, object], state: AgentState) -> ToolResult:
    resolved_command = resolve_dirsearch_command()
    if resolved_command is None:
        return ToolResult(
            ok=False,
            tool="run_dirsearch",
            summary="dirsearch is not installed or not available in PATH",
            execution_time_ms=0,
            data={},
            artifacts=[],
            session_updates={},
            progress_signal=False,
            error={"code": "missing_dependency", "summary": "dirsearch not found in PATH", "recoverable": False},
        )

    target_url = str(tool_input.get("url") or state.challenge.target_url)
    threads = int(tool_input.get("threads", 5))
    timeout_s = int(tool_input.get("timeout_s", 60))
    cookie_header = "; ".join(f"{key}={value}" for key, value in state.session.cookie_jar.items())
    extensions = str(tool_input.get("extensions", "php,txt,zip,bak,old,sql"))
    output_file = _dirsearch_output_file(state)
    command = [
        *resolved_command,
        "-u",
        target_url,
        "-t",
        str(max(1, threads)),
        "-e",
        extensions,
        "-q",
        "--full-url",
        "-O",
        "plain",
        "-o",
        str(output_file),
    ]
    if cookie_header:
        command.extend(["--cookie", cookie_header])
    command.extend(_dirsearch_header_args(state.session.default_headers))

    try:
        result = run_command(
            command,
            timeout_s=timeout_s,
            proxy=state.runtime.http_proxy,
            max_output_bytes=32768,
        )
    except CommandExecutionError as error:
        return ToolResult(
            ok=False,
            tool="run_dirsearch",
            summary=f"dirsearch failed to start: {error}",
            execution_time_ms=0,
            data={},
            artifacts=[],
            session_updates={},
            progress_signal=False,
            error={"code": "command_runner_error", "summary": str(error), "recoverable": False},
        )

    artifacts = []
    for artifact in result.artifacts:
        artifacts.append(
            save_artifact(
                state,
                source_tool="run_dirsearch",
                content=artifact.content,
                suggested_name=artifact.name,
                mime_type=artifact.mime_type,
                summary=f"dirsearch {artifact.name}",
                kind="stdout",
            )
        )

    report_text = output_file.read_text(encoding="utf-8", errors="replace") if output_file.is_file() else ""
    if report_text:
        artifacts.append(
            save_artifact(
                state,
                source_tool="run_dirsearch",
                content=report_text.encode("utf-8"),
                suggested_name="dirsearch-report.txt",
                mime_type="text/plain",
                summary="dirsearch plain report",
                kind="report",
            )
        )

    combined_output = "\n".join(part for part in (report_text, result.stdout, result.stderr) if part)
    hits = _parse_dirsearch_hits(combined_output, target_url)
    evidence = [
        {
            "id": f"dirsearch-hit-{index}",
            "source_tool": "run_dirsearch",
            "summary": f"Found path {hit['url']} with status {hit['status_code']}",
            "tags": ["recon", "directory", "path"],
            "url": hit["url"],
            "artifact_ids": [str(artifact["id"]) for artifact in artifacts],
            "confidence": 0.85 if hit["status_code"] == 200 else 0.75,
        }
        for index, hit in enumerate(hits[:10], start=1)
    ]

    summary = f"dirsearch completed for {target_url}"
    if result.timed_out:
        summary = f"dirsearch timed out for {target_url}"
    elif hits:
        preview_paths = ", ".join(hit["path"] for hit in hits[:3])
        summary = f"dirsearch found {len(hits)} interesting path(s): {preview_paths}"

    return ToolResult(
        ok=not result.timed_out and (result.returncode == 0 or result.returncode is None),
        tool="run_dirsearch",
        summary=summary,
        execution_time_ms=0,
        data={
            "stdout_preview": result.stdout[:2000],
            "stderr_preview": result.stderr[:1000],
            "report_preview": report_text[:2000],
            "returncode": result.returncode,
            "timed_out": result.timed_out,
            "output_truncated": result.truncated,
            "hits": hits,
            "hit_count": len(hits),
            "interesting_paths": [hit["path"] for hit in hits[:10]],
            "evidence": evidence,
        },
        artifacts=artifacts,
        session_updates={},
        progress_signal=bool(hits),
        error=None if not result.timed_out else {
            "code": "tool_timeout",
            "summary": f"dirsearch timed out after {timeout_s}s",
            "recoverable": True,
        },
    )


def _dirsearch_header_args(headers: dict[str, str]) -> list[str]:
    args: list[str] = []
    for key, value in headers.items():
        if key.lower() == "cookie":
            continue
        args.extend(["-H", f"{key}: {value}"])
    return args


def _dirsearch_output_file(state: AgentState) -> Path:
    return ensure_artifacts_dir(state) / "dirsearch-output.txt"


def _parse_dirsearch_hits(output: str, target_url: str) -> list[dict[str, object]]:
    hits: list[dict[str, object]] = []
    seen: set[tuple[int, str, str]] = set()

    for pattern in (_DIRSEARCH_CONSOLE_RE, _DIRSEARCH_PLAIN_RE):
        for match in pattern.finditer(output):
            location = match.group("location")
            if location.startswith("#"):
                continue

            status_code = int(match.group("status"))
            normalized_url = _normalize_dirsearch_location(location, target_url)
            redirect = match.group("redirect") or ""
            dedupe_key = (status_code, normalized_url, redirect)
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)

            hits.append(
                {
                    "status_code": status_code,
                    "size_text": match.group("size"),
                    "size_bytes": _size_text_to_bytes(match.group("size")),
                    "path": parse.urlsplit(normalized_url).path or "/",
                    "url": normalized_url,
                    "redirect": _normalize_dirsearch_location(redirect, target_url) if redirect else None,
                }
            )

    hits.sort(key=lambda item: (item["status_code"] != 200, str(item["path"])))
    return hits


def _normalize_dirsearch_location(location: str, target_url: str) -> str:
    if location.startswith(("http://", "https://")):
        return location
    if not location.startswith("/"):
        location = f"/{location}"
    return parse.urljoin(target_url.rstrip("/") + "/", location.lstrip("/"))


def _size_text_to_bytes(size_text: str) -> int | None:
    match = re.fullmatch(r"(?P<value>\d+(?:\.\d+)?)(?P<unit>[KMG]?B)", size_text.upper())
    if not match:
        return None

    value = float(match.group("value"))
    multiplier = {
        "B": 1,
        "KB": 1024,
        "MB": 1024 * 1024,
        "GB": 1024 * 1024 * 1024,
    }[match.group("unit")]
    return int(value * multiplier)
