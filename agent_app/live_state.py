from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent_app.runtime.state import AgentState

_TOOL_LABELS = {
    "fetch_url": "页面获取",
    "manual_request": "手工请求",
    "parse_html": "HTML 解析",
    "extract_indicators": "指标提取",
    "run_dirsearch": "目录扫描",
    "run_sqlmap": "sqlmap 利用",
    "read_artifact": "工件阅读",
    "record_finding": "记录发现",
    "update_plan_state": "更新计划",
    "echo": "回显测试",
}

_STATUS_LABELS = {
    "pending": "等待中",
    "running": "运行中",
    "completed": "已完成",
    "failed": "失败",
}

_FINAL_STATUS_LABELS = {
    "success": "成功",
    "candidate_found": "发现候选 Flag",
    "path_confirmed": "已确认利用路径",
    "in_progress": "已取得阶段性进展",
    "failed": "失败",
}

_PHASE_LABELS = {
    "recon": "侦察",
    "validation": "验证",
    "exploitation": "利用",
    "verification": "确认",
    "done": "完成",
}


def write_live_state(
    run_dir: str | Path,
    state: AgentState,
    *,
    status: str,
    started_at: str,
    updated_at: str | None = None,
    finished_at: str | None = None,
    active_event: dict[str, Any] | None = None,
    final_output: dict[str, Any] | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    run_path = Path(run_dir)
    payload = build_live_state(
        state,
        status=status,
        started_at=started_at,
        updated_at=updated_at or iso_now(),
        finished_at=finished_at,
        active_event=active_event,
        final_output=final_output,
        error=error,
    )
    (run_path / "live_state.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return payload


def build_live_state(
    state: AgentState,
    *,
    status: str,
    started_at: str,
    updated_at: str,
    finished_at: str | None = None,
    active_event: dict[str, Any] | None = None,
    final_output: dict[str, Any] | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    timeline = timeline_from_messages(state.conversation.messages)
    resolved_result = final_output or {}
    flag = str(resolved_result.get("flag") or state.runtime.verified_flag or "")
    flag_candidates = list(resolved_result.get("flag_candidates") or state.runtime.flag_candidates)
    return {
        "run_id": state.runtime.run_id,
        "run_dir": state.runtime.run_dir,
        "status": status,
        "status_label": _STATUS_LABELS.get(status, status),
        "target": {
            "url": state.challenge.target_url,
            "description": state.challenge.description,
            "hints": list(state.challenge.hints),
        },
        "planning": {
            "phase": state.planning.phase,
            "phase_label": _PHASE_LABELS.get(state.planning.phase, state.planning.phase),
            "challenge_type_guess": state.planning.challenge_type_guess or "unknown",
            "next_action_hint": state.planning.next_action_hint or "",
        },
        "metrics": {
            "turn_count": state.runtime.turn_count,
            "tool_call_count": state.runtime.tool_call_count,
            "consecutive_no_progress": state.runtime.consecutive_no_progress,
        },
        "result": {
            "stop_reason": state.runtime.stop_reason,
            "flag": flag,
            "flag_candidates": flag_candidates,
            "flag_status": resolved_result.get("flag_status", ""),
            "verification_note": resolved_result.get("verification_note", ""),
            "display_summary": resolved_result.get("display_summary", ""),
            "exploit_path_steps": list(resolved_result.get("exploit_path_steps") or []),
            "final_status": resolved_result.get("final_status", ""),
            "final_status_label": _FINAL_STATUS_LABELS.get(resolved_result.get("final_status", ""), ""),
            "summary": resolved_result.get("summary", ""),
        },
        "timeline": timeline,
        "timeline_count": len(timeline),
        "recent_evidence": [
            {
                "summary": item.summary,
                "source_tool": item.source_tool,
                "confidence": item.confidence,
            }
            for item in state.evidence[-6:]
        ],
        "active_event": active_event or {},
        "error": error or "",
        "timestamps": {
            "started_at": started_at,
            "updated_at": updated_at,
            "finished_at": finished_at,
        },
    }


def timeline_from_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for index, message in enumerate(messages, start=1):
        role = str(message.get("role", "user"))
        content = message.get("content")

        if role == "user" and isinstance(content, str):
            if content.startswith("Target information:"):
                events.append(
                    {
                        "id": f"timeline-{index}",
                        "kind": "input",
                        "title": "任务输入",
                        "summary": _challenge_prompt_summary(content),
                    }
                )
                continue
            if "Continue exactly from where you left off" in content:
                events.append(
                    {
                        "id": f"timeline-{index}",
                        "kind": "system",
                        "title": "自动续写",
                        "summary": "模型达到长度上限，系统已自动请求继续生成。",
                    }
                )
                continue

        if role == "assistant":
            tool_calls = [
                item
                for item in message.get("tool_calls", [])
                if isinstance(item, dict) and item.get("name")
            ]
            text = str(content or "").strip()
            if tool_calls:
                tool_names = [str(item["name"]) for item in tool_calls]
                summary = text or f"计划调用 {len(tool_names)} 个工具：{'、'.join(_tool_label(name) for name in tool_names)}。"
                events.append(
                    {
                        "id": f"timeline-{index}",
                        "kind": "assistant_action",
                        "title": "阶段决策",
                        "summary": summary,
                        "tool_names": tool_names,
                    }
                )
                continue
            if text:
                events.append(
                    {
                        "id": f"timeline-{index}",
                        "kind": "assistant_summary",
                        "title": "阶段总结",
                        "summary": text,
                    }
                )
                continue

        if role == "user" and isinstance(content, list):
            for offset, item in enumerate(content, start=1):
                if not isinstance(item, dict) or item.get("type") != "tool_result":
                    continue
                tool_name = str(item.get("name", "tool"))
                ok = not bool(item.get("is_error", False))
                summary = str(item.get("content", "")).strip()
                data = item.get("data") if isinstance(item.get("data"), dict) else {}
                events.append(
                    {
                        "id": f"timeline-{index}-{offset}",
                        "kind": "tool_result",
                        "title": _tool_label(tool_name),
                        "summary": summary,
                        "ok": ok,
                        "tool_name": tool_name,
                        "meta": tool_result_meta(data, item.get("execution_time_ms")),
                    }
                )
    return events


def tool_result_meta(data: dict[str, Any], execution_time_ms: Any) -> list[str]:
    meta: list[str] = []
    url = str(data.get("url") or data.get("effective_url") or "").strip()
    if url:
        meta.append(url)
    status_code = data.get("status_code")
    if isinstance(status_code, int):
        meta.append(f"HTTP {status_code}")
    if isinstance(execution_time_ms, int) and execution_time_ms > 0:
        meta.append(f"{execution_time_ms} ms")
    return meta


def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def read_json_file(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def read_text_file(path: Path) -> str:
    if not path.is_file():
        return ""
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return ""


def collect_run_dirs(output_root: str | Path) -> list[Path]:
    root = Path(output_root)
    if not root.exists():
        return []

    candidates: set[Path] = set()
    for pattern in ("live_state.json", "run.json", "report.md", "transcript.jsonl"):
        for path in root.rglob(pattern):
            candidates.add(path.parent)

    return sorted(
        candidates,
        key=lambda run_dir: run_dir.stat().st_mtime,
        reverse=True,
    )


def summarize_run(run_dir: Path) -> dict[str, Any]:
    live_state = read_json_file(run_dir / "live_state.json") or {}
    run_payload = read_json_file(run_dir / "run.json") or {}
    challenge = live_state.get("target") or run_payload.get("challenge") or {}
    result = live_state.get("result") or run_payload.get("final_output") or {}
    planning = live_state.get("planning") or {}
    metrics = live_state.get("metrics") or {}
    timestamps = live_state.get("timestamps") or {}

    status = live_state.get("status") or ("completed" if run_payload else "pending")
    return {
        "run_id": run_dir.name,
        "run_dir": str(run_dir),
        "status": status,
        "status_label": live_state.get("status_label") or _STATUS_LABELS.get(status, status),
        "target_url": challenge.get("url") or challenge.get("target_url") or "",
        "description": challenge.get("description") or "",
        "phase": planning.get("phase") or "",
        "phase_label": planning.get("phase_label") or _PHASE_LABELS.get(planning.get("phase") or "", ""),
        "final_status": result.get("final_status") or "",
        "final_status_label": result.get("final_status_label")
        or _FINAL_STATUS_LABELS.get(result.get("final_status") or "", ""),
        "flag": result.get("flag") or "",
        "turn_count": metrics.get("turn_count") or run_payload.get("tool_metrics", {}).get("turn_count", 0),
        "tool_call_count": metrics.get("tool_call_count") or run_payload.get("tool_metrics", {}).get("tool_call_count", 0),
        "updated_at": timestamps.get("updated_at") or datetime.fromtimestamp(run_dir.stat().st_mtime, timezone.utc).isoformat(),
    }


def load_run_snapshot(run_dir: Path) -> dict[str, Any]:
    live_state = read_json_file(run_dir / "live_state.json")
    if live_state is not None:
        return live_state

    run_payload = read_json_file(run_dir / "run.json") or {}
    transcript = read_transcript(run_dir / "transcript.jsonl")
    timeline = timeline_from_messages(transcript)
    final_output = run_payload.get("final_output") or {}
    challenge = run_payload.get("challenge") or {}
    return {
        "run_id": run_dir.name,
        "run_dir": str(run_dir),
        "status": "completed" if run_payload else "pending",
        "status_label": _STATUS_LABELS.get("completed", "已完成"),
        "target": {
            "url": challenge.get("target_url", ""),
            "description": challenge.get("description", ""),
            "hints": challenge.get("hints", []),
        },
        "planning": {
            "phase": final_output.get("attack_path", [""])[-1] if final_output.get("attack_path") else "",
            "phase_label": _PHASE_LABELS.get(final_output.get("attack_path", [""])[-1] if final_output.get("attack_path") else "", ""),
            "challenge_type_guess": final_output.get("challenge_type", "unknown"),
            "next_action_hint": "",
        },
        "metrics": run_payload.get("tool_metrics", {}),
        "result": {
            "stop_reason": final_output.get("stop_reason", ""),
            "flag": final_output.get("flag", ""),
            "flag_candidates": final_output.get("flag_candidates", []),
            "flag_status": final_output.get("flag_status", ""),
            "verification_note": final_output.get("verification_note", ""),
            "display_summary": final_output.get("display_summary", ""),
            "exploit_path_steps": final_output.get("exploit_path_steps", []),
            "final_status": final_output.get("final_status", ""),
            "final_status_label": _FINAL_STATUS_LABELS.get(final_output.get("final_status", ""), ""),
            "summary": final_output.get("summary", ""),
        },
        "timeline": timeline,
        "timeline_count": len(timeline),
        "recent_evidence": [],
        "active_event": {},
        "error": "",
        "timestamps": {
            "started_at": "",
            "updated_at": datetime.fromtimestamp(run_dir.stat().st_mtime, timezone.utc).isoformat(),
            "finished_at": "",
        },
    }


def read_transcript(path: Path) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    if not path.is_file():
        return messages
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            messages.append(json.loads(line))
    except (OSError, json.JSONDecodeError):
        return []
    return messages


def _compact_multiline(text: str, *, max_lines: int = 4) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) <= max_lines:
        return " / ".join(lines)
    return " / ".join(lines[:max_lines]) + " ..."


def _challenge_prompt_summary(text: str) -> str:
    url = ""
    description = ""
    hints: list[str] = []
    in_hints = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("- URL:"):
            url = line.split(":", 1)[1].strip()
            in_hints = False
            continue
        if line.startswith("- Description:"):
            description = line.split(":", 1)[1].strip()
            in_hints = False
            continue
        if line.startswith("- Hints:"):
            in_hints = True
            continue
        if in_hints and line.startswith("-"):
            hints.append(line.lstrip("- ").strip())

    parts = []
    if url:
        parts.append(f"目标：{url}")
    if description:
        parts.append(f"说明：{description}")
    if hints:
        parts.append(f"提示：{'；'.join(hints[:3])}")
    if parts:
        return " / ".join(parts)
    return _compact_multiline(text)


def _tool_label(tool_name: str) -> str:
    return _TOOL_LABELS.get(tool_name, tool_name)
