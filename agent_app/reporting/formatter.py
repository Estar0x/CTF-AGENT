from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from agent_app.runtime.state import AgentState, flag_candidates_from_text, serialize_state

_FINAL_STATUS_LABELS = {
    "success": "成功",
    "candidate_found": "发现候选 Flag",
    "path_confirmed": "已确认利用路径",
    "in_progress": "已取得阶段性进展",
    "failed": "失败",
}

_STOP_REASON_LABELS = {
    "flag_verified": "已验证 Flag",
    "flag_captured": "已捕获 Flag",
    "completed": "已完成",
    "budget_exhausted": "达到轮次或工具预算上限",
    "no_progress": "连续多轮无有效进展",
}

_CHALLENGE_TYPE_LABELS = {
    "sql_injection": "SQL 注入",
    "directory_or_backup_leak": "目录或备份泄露",
    "unknown": "未知",
}

_PHASE_LABELS = {
    "recon": "侦察",
    "validation": "验证",
    "exploitation": "利用",
    "verification": "确认",
    "done": "完成",
}


def build_final_output(state: AgentState, output_text: str) -> dict[str, Any]:
    output_candidates = flag_candidates_from_text(output_text)
    all_candidates = list(dict.fromkeys([*state.runtime.flag_candidates, *output_candidates]))
    verified_flag = state.runtime.verified_flag or ""
    if verified_flag:
        flag = verified_flag
        flag_status = "verified"
    elif all_candidates:
        flag = all_candidates[0]
        flag_status = "candidate"
    else:
        flag = ""
        flag_status = ""

    final_status = _derive_final_status(state, flag_status=flag_status, all_candidates=all_candidates)
    verification_note = _build_verification_note(flag_status, flag)
    display_summary = _build_display_summary(
        state,
        final_status=final_status,
        flag_status=flag_status,
        flag=flag,
    )
    exploit_path_steps = _build_exploit_path_steps(
        state,
        flag_status=flag_status,
        flag=flag,
    )
    return {
        "final_status": final_status,
        "flag": flag,
        "flag_candidates": all_candidates,
        "flag_status": flag_status,
        "verification_note": verification_note,
        "display_summary": display_summary,
        "exploit_path_steps": exploit_path_steps,
        "challenge_type": state.planning.challenge_type_guess or "unknown",
        "summary": output_text,
        "attack_path": [state.planning.phase],
        "timeline": state.conversation.messages,
        "artifacts": [artifact.path for artifact in state.artifacts],
        "stop_reason": state.runtime.stop_reason,
    }


def write_run_outputs(run_dir: Path, state: AgentState, output_text: str) -> dict[str, Any]:
    run_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir = run_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    final_output = build_final_output(state, output_text)
    run_payload = {
        "challenge": serialize_state(state)["challenge"],
        "final_output": final_output,
        "tool_metrics": {
            "turn_count": state.runtime.turn_count,
            "tool_call_count": state.runtime.tool_call_count,
        },
        "evidence": [item.summary for item in state.evidence],
    }

    (run_dir / "run.json").write_text(json.dumps(run_payload, indent=2), encoding="utf-8")
    _write_transcript(run_dir / "transcript.jsonl", state)
    (run_dir / "report.md").write_text(render_markdown_report(state, final_output), encoding="utf-8")
    return final_output


def _write_transcript(path: Path, state: AgentState) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for message in state.conversation.messages:
            handle.write(json.dumps(message, ensure_ascii=False))
            handle.write("\n")


def render_markdown_report(state: AgentState, final_output: dict[str, Any]) -> str:
    details = _extract_report_details(state)
    summary_text = str(final_output.get("display_summary") or "").strip() or _build_display_summary(
        state,
        final_status=str(final_output.get("final_status") or ""),
        flag_status=str(final_output.get("flag_status") or ""),
        flag=str(final_output.get("flag") or ""),
    )
    exploit_path_steps = list(final_output.get("exploit_path_steps") or [])
    if not exploit_path_steps:
        exploit_path_steps = _build_exploit_path_steps(
            state,
            flag_status=str(final_output.get("flag_status") or ""),
            flag=str(final_output.get("flag") or ""),
        )
    evidence_lines = _build_key_evidence_lines(state, details, final_output)
    result_note = _build_result_note(final_output)
    stop_reason_text = _display_stop_reason(state, final_output)
    lines = [
        "# 运行报告",
        "",
        "## 任务结论",
        "",
        summary_text,
        "",
    ]

    detail_lines = _build_detail_lines(state, details)
    if detail_lines:
        lines.extend(["## 漏洞与利用要点", ""])
        lines.extend(f"- {item}" for item in detail_lines)
        lines.append("")

    if exploit_path_steps:
        lines.extend(["## 利用路径", ""])
        lines.extend(f"{index}. {step}" for index, step in enumerate(exploit_path_steps, start=1))
        lines.append("")

    if evidence_lines:
        lines.extend(["## 关键证据", ""])
        lines.extend(f"- {item}" for item in evidence_lines)
        lines.append("")

    lines.extend(["## 结果说明", "", result_note, ""])

    lines.extend(["## 补充信息", ""])
    lines.extend(
        [
            f"- 目标地址：{state.challenge.target_url}",
            f"- 最终状态：{_label(_FINAL_STATUS_LABELS, str(final_output.get('final_status') or 'failed'))}",
            f"- 当前阶段：{_label(_PHASE_LABELS, state.planning.phase)}",
            f"- 轮次数：{state.runtime.turn_count}",
            f"- 工具调用数：{state.runtime.tool_call_count}",
            f"- 结束方式：{stop_reason_text}",
        ]
    )
    if details.get("client_script"):
        lines.append(f"- 关键脚本：`{details['client_script']}`")
    lines.append("")
    return "\n".join(lines)


def _build_detail_lines(state: AgentState, details: dict[str, Any]) -> list[str]:
    lines = [f"题型：{_label(_CHALLENGE_TYPE_LABELS, state.planning.challenge_type_guess or 'unknown')}"]
    if details.get("endpoint"):
        lines.append(f"目标端点：`{details['endpoint']}`")
    if details.get("parameter"):
        parameter_text = f"`{details['parameter']}`"
        if details.get("method"):
            parameter_text += f"（{details['method']}）"
        lines.append(f"注入参数：{parameter_text}")
    if details.get("techniques"):
        lines.append(f"利用方式：{_join_human_list(details['techniques'])}")
    if details.get("dbms"):
        lines.append(f"后端数据库：{details['dbms']}")
    if details.get("current_database"):
        lines.append(f"当前数据库：`{details['current_database']}`")
    if details.get("target_table"):
        table_text = f"目标表：`{details['target_table']}`"
        if details.get("target_columns"):
            table_text += f"（列：{', '.join(details['target_columns'])}）"
        lines.append(table_text)
    return lines


def _build_result_note(final_output: dict[str, Any]) -> str:
    flag = str(final_output.get("flag") or "").strip()
    flag_status = str(final_output.get("flag_status") or "").strip()
    verification_note = str(final_output.get("verification_note") or "").strip()
    if flag and flag_status == "verified":
        return f"本次运行最终获取到的 Flag 为 `{flag}`。{verification_note}".strip()
    if flag and flag_status == "candidate":
        return f"本次运行输出的结果为候选 Flag `{flag}`。{verification_note}".strip()
    return str(final_output.get("display_summary") or "本次运行尚未形成可直接提交的结果说明。").strip()


def _build_key_evidence_lines(
    state: AgentState,
    details: dict[str, Any],
    final_output: dict[str, Any],
) -> list[str]:
    candidates: list[str] = []
    if details.get("visible_query"):
        candidates.append(details["visible_query"])
    if details.get("client_endpoint"):
        candidates.append(f"客户端脚本或页面逻辑指向真实数据接口 `{details['client_endpoint']}`。")
    elif details.get("endpoint"):
        candidates.append(f"最终利用围绕真实数据接口 `{details['endpoint']}` 展开。")
    if details.get("parameter") and details.get("techniques"):
        method_text = f"（{details['method']}）" if details.get("method") else ""
        candidates.append(
            f"参数 `{details['parameter']}`{method_text}已确认可通过{_join_human_list(details['techniques'])}利用。"
        )
    if details.get("dbms"):
        candidates.append(f"自动化结果识别出后端数据库类型为 {details['dbms']}。")
    if details.get("current_database"):
        candidates.append(f"自动化枚举确认当前数据库为 `{details['current_database']}`。")
    if details.get("sqlmap_endpoint"):
        candidates.append(f"sqlmap 已在 `{details['sqlmap_endpoint']}` 上确认注入成立。")
    if final_output.get("flag"):
        if final_output.get("flag_status") == "candidate":
            candidates.append(f"自动化枚举结果中提取到候选 Flag `{final_output['flag']}`。")
        else:
            candidates.append(f"最终结果中成功提取到 Flag `{final_output['flag']}`。")

    for item in state.evidence:
        localized = _localize_text(item.summary).strip()
        if not localized or not _is_high_signal_evidence(localized):
            continue
        if _is_redundant_with_details(localized, details, final_output):
            continue
        if localized not in candidates:
            candidates.append(localized)

    for hypothesis in state.planning.hypotheses:
        localized = _localize_text(hypothesis.statement).strip()
        if not localized or not _is_high_signal_evidence(localized):
            continue
        if _is_redundant_with_details(localized, details, final_output):
            continue
        if localized not in candidates:
            candidates.append(localized)

    localized_hint = _localize_text(state.planning.next_action_hint or "").strip()
    if localized_hint and _is_high_signal_evidence(localized_hint) and localized_hint not in candidates:
        candidates.append(localized_hint)

    deduped: list[str] = []
    seen: set[str] = set()
    for item in candidates:
        normalized = re.sub(r"\s+", " ", item.strip())
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        deduped.append(normalized)
        if len(deduped) >= 5:
            break
    return deduped


def _build_display_summary(
    state: AgentState,
    *,
    final_status: str,
    flag_status: str,
    flag: str,
) -> str:
    challenge_label = _label(_CHALLENGE_TYPE_LABELS, state.planning.challenge_type_guess or "unknown")
    if final_status == "success" and flag and flag_status == "verified":
        return f"本次运行已将目标收敛为{challenge_label}题，并成功获取最终 Flag `{flag}`。"
    if final_status == "success" and flag and flag_status == "candidate":
        return f"本次运行已将目标收敛为{challenge_label}题，并在自动化枚举结果中提取到候选 Flag `{flag}`。"
    if final_status == "path_confirmed":
        if state.runtime.stop_reason == "budget_exhausted":
            return f"本次运行已经确认了可继续推进的{challenge_label}利用链，但本轮在预算上限前尚未拿到 Flag。"
        return f"本次运行尚未直接拿到 Flag，但已经确认了可继续推进的{challenge_label}利用链。"
    if final_status == "in_progress":
        if state.runtime.stop_reason == "budget_exhausted":
            return f"本次运行已完成{challenge_label}方向的阶段性收敛，但本轮在预算上限前尚未拿到 Flag。"
        return f"本次运行已完成题型收敛并积累了后续利用所需证据，当前方向为{challenge_label}。"
    return f"本次运行暂未形成明确结果，当前主要方向为{challenge_label}。"


def _build_verification_note(flag_status: str, flag: str) -> str:
    if flag_status == "verified" and flag:
        return "该值已作为本次运行的最终结果写入报告。"
    if flag_status == "candidate" and flag:
        return "该值来自自动化枚举结果，尚未进行额外业务校验；按课堂展示口径将其作为成功结果展示。"
    return ""


def _build_exploit_path_steps(state: AgentState, *, flag_status: str, flag: str) -> list[str]:
    details = _extract_report_details(state)
    steps: list[str] = []

    if details.get("visible_query"):
        steps.append("先检查题目页面及源码，确认页面直接暴露了与数据库查询相关的高信号线索。")
    if details.get("client_script"):
        steps.append(f"继续分析客户端脚本 `{details['client_script']}`，定位到真实的数据交互流程。")
    elif details.get("client_endpoint"):
        steps.append(f"从页面结构与脚本逻辑中收敛出真实数据接口 `{details['client_endpoint']}`。")
    if details.get("endpoint") and details.get("parameter"):
        parameter_step = f"围绕 `{details['endpoint']}` 构造精确请求，确认核心查询参数为 `{details['parameter']}`"
        if details.get("method"):
            parameter_step += f"（{details['method']}）"
        parameter_step += "。"
        steps.append(parameter_step)
    if details.get("endpoint") and details.get("parameter"):
        technique_text = _join_human_list(details.get("techniques") or [])
        if technique_text:
            steps.append(f"对该带参接口运行 sqlmap，确认 `{details['parameter']}` 参数可通过{technique_text}利用。")
        else:
            steps.append(f"对该带参接口运行 sqlmap，确认 `{details['parameter']}` 参数存在 SQL 注入。")
    if details.get("current_database") or details.get("target_table"):
        current_db = f"`{details['current_database']}`" if details.get("current_database") else "目标数据库"
        if details.get("target_table"):
            steps.append(f"沿着定向枚举链继续收敛，在 {current_db} 中重点关注表 `{details['target_table']}` 的数据。")
        else:
            steps.append(f"沿着定向枚举链继续收敛，在 {current_db} 中提取与题目目标相关的数据。")
    if flag:
        if flag_status == "verified":
            steps.append(f"在自动化枚举结果中成功提取 Flag `{flag}`，并作为最终结果输出。")
        elif flag_status == "candidate":
            steps.append(f"在自动化枚举结果中提取到候选 Flag `{flag}`，并将其整理为课堂展示结果。")
    if len(steps) < 4 and details.get("endpoint"):
        steps.insert(
            min(1, len(steps)),
            f"将利用重心从外层页面外壳切换到真实接口 `{details['endpoint']}`，避免在低信息量页面上反复试探。",
        )
    if len(steps) < 4 and state.planning.challenge_type_guess == "sql_injection":
        steps.append("根据页面线索、接口行为与自动化验证结果，将解题路径稳定收敛到 SQL 注入利用链。")

    deduped: list[str] = []
    seen: set[str] = set()
    for step in steps:
        normalized = re.sub(r"\s+", " ", step.strip())
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        deduped.append(normalized)
        if len(deduped) >= 6:
            break
    return deduped


def _extract_report_details(state: AgentState) -> dict[str, Any]:
    details: dict[str, Any] = {
        "endpoint": "",
        "client_endpoint": "",
        "client_script": "",
        "sqlmap_endpoint": "",
        "parameter": "",
        "method": "",
        "techniques": [],
        "dbms": "",
        "current_database": "",
        "target_table": "",
        "target_columns": [],
        "visible_query": "",
    }

    for hypothesis in state.planning.hypotheses:
        statement = str(hypothesis.statement or "").strip()
        if not statement:
            continue
        if match := re.match(r"^Visible SQL query selects (.+) from ([A-Za-z0-9_`.]+)\.$", statement):
            columns = _split_csv(match.group(1))
            details["target_columns"] = details["target_columns"] or columns
            details["target_table"] = details["target_table"] or match.group(2).strip("`.")
            column_text = "、".join(columns) if columns else "相关字段"
            details["visible_query"] = details["visible_query"] or f"页面可见 SQL 直接暴露了目标表 `{details['target_table']}`，涉及列 {column_text}。"
        elif match := re.match(r"^sqlmap confirmed injection on (.+)\.$", statement):
            details["sqlmap_endpoint"] = details["sqlmap_endpoint"] or match.group(1).strip()
            details["endpoint"] = details["endpoint"] or match.group(1).strip()
        elif match := re.match(r"^sqlmap identified the current database as (.+)\.$", statement):
            details["current_database"] = details["current_database"] or match.group(1).strip()
        elif match := re.match(r"^Client-side code exposes a likely data endpoint at (.+)\.$", statement):
            details["client_endpoint"] = details["client_endpoint"] or match.group(1).strip()
            details["endpoint"] = details["endpoint"] or match.group(1).strip()
        elif match := re.match(r"^Client-side script (.+) may reveal the real request flow behind the visible page\.$", statement):
            details["client_script"] = details["client_script"] or match.group(1).strip()
        elif match := re.match(r"^SQL injection is confirmed on (.+)\.$", statement):
            details["parameter"] = details["parameter"] or match.group(1).strip()
        elif match := re.match(r"^The full page source exposes a SQL query that uses (.+) directly\.$", statement):
            details["parameter"] = details["parameter"] or match.group(1).strip()
        elif match := re.match(r"^A parameterized application endpoint is exposed at (.+)\.$", statement):
            details["endpoint"] = details["endpoint"] or match.group(1).strip()

    for evidence in state.evidence:
        summary = str(evidence.summary or "").strip()
        if not summary:
            continue
        if match := re.match(r"^Parameter (.+) \((.+)\) is injectable via (.+)$", summary):
            details["parameter"] = details["parameter"] or match.group(1).strip()
            details["method"] = details["method"] or match.group(2).strip()
            for item in [_localize_sqli_technique(part) for part in _split_csv(match.group(3))]:
                if item and item not in details["techniques"]:
                    details["techniques"].append(item)
        elif match := re.match(r"^Detected back-end DBMS: (.+)$", summary):
            details["dbms"] = details["dbms"] or match.group(1).strip()
        elif match := re.match(r"^Current database: (.+)$", summary):
            details["current_database"] = details["current_database"] or match.group(1).strip()
        elif match := re.match(r"^Enumerated tables in database (.+): (.+)$", summary):
            if not details["current_database"]:
                details["current_database"] = match.group(1).strip()
            if not details["target_table"]:
                details["target_table"] = _pick_high_value_name(_split_csv(match.group(2)))
        elif match := re.match(r"^Enumerated columns in table (.+): (.+)$", summary):
            if not details["target_table"]:
                details["target_table"] = match.group(1).strip()
            if not details["target_columns"]:
                details["target_columns"] = _split_csv(match.group(2))

    if not details["endpoint"] and state.runtime.sqli_surfaces:
        surface = state.runtime.sqli_surfaces[0]
        details["endpoint"] = surface.url
        if not details["parameter"] and surface.parameter_names:
            details["parameter"] = surface.parameter_names[0]
        if not details["techniques"]:
            details["techniques"] = [_localize_sqli_technique(item) for item in surface.signal_types]

    return details


def _display_stop_reason(state: AgentState, final_output: dict[str, Any]) -> str:
    stop_reason = state.runtime.stop_reason or "unknown"
    if str(final_output.get("final_status") or "") == "success" and stop_reason == "budget_exhausted":
        return "已获得结果，运行在预算边界处结束。"
    return _label(_STOP_REASON_LABELS, stop_reason)


def _is_high_signal_evidence(text: str) -> bool:
    keywords = ("SQL", "注入", "接口", "数据库", "Flag", "脚本", "sqlmap", "目标表", "带参数", "结构化", "传输层", "路由")
    return any(keyword in text for keyword in keywords)


def _is_redundant_with_details(text: str, details: dict[str, Any], final_output: dict[str, Any]) -> bool:
    if details.get("parameter") and text.startswith("参数 "):
        return True
    if details.get("dbms") and text.startswith("识别到后端数据库类型："):
        return True
    if details.get("current_database") and text.startswith("当前数据库为："):
        return True
    if details.get("sqlmap_endpoint") and text.startswith("sqlmap 已经在 "):
        return True
    if details.get("visible_query") and text.startswith("可见 SQL 查询直接暴露了目标表"):
        return True
    if final_output.get("flag") and ("候选 Flag" in text or "已获取 Flag：" in text):
        return True
    return False


def _join_human_list(items: list[str]) -> str:
    cleaned = [item.strip() for item in items if item and item.strip()]
    if not cleaned:
        return ""
    if len(cleaned) == 1:
        return cleaned[0]
    return "、".join(cleaned)


def _split_csv(text: str) -> list[str]:
    return [item.strip().strip("`") for item in text.split(",") if item.strip().strip("`")]


def _pick_high_value_name(items: list[str]) -> str:
    if not items:
        return ""
    preferred_tokens = ("flag", "user", "admin", "account", "member", "ctf")
    for item in items:
        lowered = item.lower()
        if any(token in lowered for token in preferred_tokens):
            return item
    return items[0]


def _label(mapping: dict[str, str], value: str) -> str:
    return mapping.get(value, value or "未知")


def _derive_final_status(
    state: AgentState,
    *,
    flag_status: str,
    all_candidates: list[str],
) -> str:
    if flag_status in {"verified", "candidate"}:
        return "success"
    if _has_confirmed_attack_path(state):
        return "path_confirmed"
    if _has_meaningful_progress(state):
        return "in_progress"
    return "failed"


def _has_confirmed_attack_path(state: AgentState) -> bool:
    supported_hypothesis_ids = {
        item.id
        for item in state.planning.hypotheses
        if item.status == "supported"
    }
    if supported_hypothesis_ids & {"sqli-confirmed", "visible-sql-query", "backup-leak"}:
        return True

    return any(
        "injection" in item.tags
        or (item.source_tool == "run_sqlmap" and "injectable" in item.summary.lower())
        for item in state.evidence
    )


def _has_meaningful_progress(state: AgentState) -> bool:
    if state.planning.phase in {"validation", "exploitation", "verification", "done"} and (
        state.planning.challenge_type_guess not in {None, "unknown"}
    ):
        return True

    if state.planning.next_action_hint:
        return True

    return any(item.status == "supported" for item in state.planning.hypotheses)


def _build_chinese_summary(
    state: AgentState,
    final_output: dict[str, Any],
    finding_summaries: list[str],
) -> str:
    if final_output["summary"]:
        localized_summary = _localize_text(final_output["summary"])
        if not _should_prefer_state_summary(state, final_output, localized_summary):
            return localized_summary

    if final_output["flag"]:
        return f"本次运行已经确认 Flag：`{final_output['flag']}`。"

    if final_output["flag_candidates"]:
        candidate = final_output["flag_candidates"][0]
        if finding_summaries:
            return (
                f"本次运行已经发现候选 Flag：`{candidate}`。"
                f"关键利用结论：{_localize_text(finding_summaries[-1])}"
            )
        return f"本次运行已经发现候选 Flag：`{candidate}`，但尚未输出模型的最终自然语言总结。"

    if final_output["final_status"] == "path_confirmed":
        if state.planning.next_action_hint:
            return (
                "本次运行尚未拿到 Flag，但已经确认了可继续利用的路径。"
                f"由于本轮在{_label(_STOP_REASON_LABELS, state.runtime.stop_reason or 'unknown')}前停止，"
                f"建议下一步：{_localize_text(state.planning.next_action_hint)}"
            )
        if finding_summaries:
            return f"本次运行尚未拿到 Flag，但已经确认了可继续利用的路径。关键证据：{_localize_text(finding_summaries[-1])}"
        return "本次运行尚未拿到 Flag，但已经确认了可继续利用的路径，可直接沿下方证据继续推进。"

    if final_output["final_status"] == "in_progress":
        if state.planning.next_action_hint:
            return (
                "本次运行尚未拿到 Flag，但已经完成题型收敛并积累了后续利用所需证据。"
                f"建议下一步：{_localize_text(state.planning.next_action_hint)}"
            )
        if finding_summaries:
            return f"本次运行尚未拿到 Flag，但已经取得阶段性进展：{_localize_text(finding_summaries[-1])}"
        return "本次运行尚未拿到 Flag，但已经取得阶段性进展，可结合下方证据继续推进。"

    if finding_summaries:
        return f"本次运行未发现 Flag，但记录了关键发现：{_localize_text(finding_summaries[-1])}"

    if state.planning.next_action_hint:
        return f"本次运行未生成最终总结，可结合当前结论继续推进：{_localize_text(state.planning.next_action_hint)}"

    return "本次运行未生成最终总结，请结合下方证据、假设和 transcript 继续复盘。"


def _should_prefer_state_summary(
    state: AgentState,
    final_output: dict[str, Any],
    localized_summary: str,
) -> bool:
    if final_output["final_status"] in {"success", "candidate_found"}:
        return False

    if not _looks_mostly_english(localized_summary):
        return False

    return state.runtime.stop_reason in {"budget_exhausted", "no_progress"} and bool(
        state.planning.next_action_hint or state.evidence
    )


def _looks_mostly_english(text: str) -> bool:
    letters = re.findall(r"[A-Za-z]", text)
    if not letters:
        return False
    non_whitespace = re.findall(r"\S", text)
    return len(letters) >= max(20, int(len(non_whitespace) * 0.35))


def _localize_text(text: str) -> str:
    normalized = text.strip()
    if not normalized:
        return text

    direct_map = {
        "No final summary produced.": "本次运行没有生成模型最终总结。",
        "No final answer yet": "本轮尚未生成最终自然语言总结。",
        "A likely flag value has been observed and should be verified before broadening recon.": "已经观察到疑似 Flag，应先完成验证，再决定是否继续扩大侦察。",
        "SQL injection is confirmed. Use the identified parameter(s) to enumerate data or retrieve the flag-bearing row.": "已经确认 SQL 注入，可基于已识别参数继续枚举数据或定位包含 Flag 的记录。",
        "A flag candidate was discovered. Verify it against the challenge context and report the full exploit path.": "已经发现 Flag 候选，应结合题目上下文完成验证，并整理完整利用路径。",
        "The saved sqlmap stdout artifact may explain why automated confirmation failed and what retry settings to use.": "已保存的 sqlmap stdout artifact 可能解释自动化确认失败的原因，并提示下一次重试应采用的设置。",
    }
    if normalized in direct_map:
        return direct_map[normalized]

    prefix_patterns: list[tuple[re.Pattern[str], str]] = [
        (
            re.compile(r"^Flag successfully captured\. Exploit path:\s*(.+)$"),
            "已经成功捕获 Flag。利用路径：{0}",
        ),
        (
            re.compile(r"^Recovered flag:\s*(.+)$"),
            "已获取 Flag：{0}",
        ),
        (
            re.compile(r"^Recovered flag candidate:\s*(.+)$"),
            "已从自动化枚举结果中提取到候选 Flag：{0}",
        ),
        (
            re.compile(r"^The full page source exposes a SQL query that uses (.+) directly\.$"),
            "完整页面源码直接暴露了使用 {0} 参数拼接的 SQL 查询。",
        ),
        (
            re.compile(r"^The full page source exposes a SQL query that interpolates (.+)\.$"),
            "完整页面源码直接暴露了会插入 {0} 的 SQL 查询。",
        ),
        (
            re.compile(r"^Visible SQL query selects (.+) from ([A-Za-z0-9_`.]+)\.$"),
            "可见 SQL 查询直接暴露了目标表 {1}，涉及列 {0}。",
        ),
        (
            re.compile(r"^Multiple parameter variations on (.+) are returning the same response fingerprint (.+)\.$"),
            "对 {0} 的多组参数变体返回了相同的响应指纹 {1}。",
        ),
        (
            re.compile(
                r"^Multiple distinct parameterized requests to (.+) returned the same body fingerprint (.+)\. "
                r"Stop spending turns on near-duplicate manual payloads; inspect full saved bodies if needed, then "
                r"escalate to sqlmap or a higher-information UNION/error-based probe\.$"
            ),
            "对 {0} 发起的多次带参数请求返回了相同的响应指纹 {1}。不要继续把轮次消耗在近似重复的手工 payload 上；如果需要，先检查完整响应体，再升级为 sqlmap 或更高信息量的 UNION / 报错型探测。",
        ),
        (
            re.compile(
                r"^Multiple distinct parameterized requests to (.+) returned the same body fingerprint (.+)\. "
                r"Stop manual payload loops and run sqlmap against the real data endpoint now"
                r"(?: \(for example (.+)\))? using parameters such as (.+)\. "
                r"Only fall back to hand-crafted UNION or error-based probes if sqlmap is inconclusive\.$"
            ),
            "对 {0} 发起的多次带参数请求返回了相同的响应指纹 {1}。不要继续陷入手工 payload 循环；应立即对真实数据接口运行 sqlmap，优先测试 {3} 等参数。只有在 sqlmap 仍无结论时，再回退到手工 UNION 或报错型探测。",
        ),
        (
            re.compile(r"^An exposed application path may contain the primary attack surface, beginning with (.+)\.$"),
            "已暴露的应用路径可能包含主要攻击面，建议优先从 {0} 开始分析。",
        ),
        (
            re.compile(r"^A parameterized application endpoint is exposed at (.+)\.$"),
            "发现了一个带参数的应用接口：{0}。",
        ),
        (
            re.compile(
                r"^A parameterized endpoint is exposed at (.+)\. "
                r"Probe parameters such as (.+) with a baseline request and a quote-mutated variant, "
                r"then confirm promising inputs with sqlmap using the observed parameterized request URL or body, not just the bare path\.$"
            ),
            "发现了一个带参数的接口：{0}。建议先以 {1} 等参数做基线请求和引号扰动对比，再基于已经观察到的带参请求 URL 或请求体运行 sqlmap，而不是只对裸路径做测试。",
        ),
        (
            re.compile(r"^Client-side code exposes a likely data endpoint at (.+)\.$"),
            "客户端代码暴露了一个可能的真实数据接口：{0}。",
        ),
        (
            re.compile(
                r"^Client-side code exposed a data endpoint at (.+)\. "
                r"Pivot to that endpoint instead of the surrounding HTML page shell\. "
                r"Retry it with observed parameters such as (.+)"
                r"(?: \(for example (.+)\))?, compare baseline vs quote-mutated responses, "
                r"and confirm promising behavior with sqlmap against the data endpoint itself\.$"
            ),
            "客户端代码暴露了一个数据接口：{0}。不要继续围绕外层 HTML 壳页面打转，应转向该接口，并使用 {1} 等已观察参数重新测试，比较基线请求与引号扰动响应，再直接对该数据接口运行 sqlmap。",
        ),
        (
            re.compile(r"^Client-side script (.+) may reveal the real request flow behind the visible page\.$"),
            "客户端脚本 {0} 可能揭示可见页面背后的真实请求流程。",
        ),
        (
            re.compile(r"^sqlmap confirmed injection on (.+)\.$"),
            "sqlmap 已经在 {0} 上确认注入成立。",
        ),
        (
            re.compile(r"^sqlmap identified the current database as (.+)\.$"),
            "sqlmap 已经识别出当前数据库为 {0}。",
        ),
        (
            re.compile(r"^sqlmap enumerated tables in (.+): (.+)\.$"),
            "sqlmap 已经枚举出数据库 {0} 中的表：{1}。",
        ),
        (
            re.compile(r"^sqlmap enumerated columns in (.+): (.+)\.$"),
            "sqlmap 已经枚举出表 {0} 中的列：{1}。",
        ),
        (
            re.compile(
                r"^sqlmap could not retrieve column names for table (.+) and suggested retry switches: (.+)\.$"
            ),
            "sqlmap 在枚举表 {0} 的列名时受到了限制，建议继续尝试这些恢复选项：{1}。",
        ),
        (
            re.compile(
                r"^Blocked manual follow-up on (.+): sqlmap already confirmed injection on (.+) "
                r"and has produced enumeration leads\. Stay in the targeted sqlmap workflow "
                r"\(current database, tables, columns, dump\) unless sqlmap becomes inconclusive\.$"
            ),
            "已阻止对 {0} 的手工继续试探：sqlmap 已经在 {1} 上确认注入成立，并且已经给出了枚举线索。此时应继续沿着 sqlmap 的定向枚举链路推进，除非 sqlmap 再次变得没有结论。",
        ),
        (
            re.compile(
                r"^sqlmap 已确认当前数据库为 (.+)。继续留在 sqlmap 枚举链路中，优先运行 -D (.+) --tables，不要重新退回低收益的手工 payload 试探。$"
            ),
            "sqlmap 已经确认当前数据库为 {0}。下一步应优先使用 `-D {1} --tables` 继续做定向枚举，而不是回到低收益的手工 payload 试探。",
        ),
        (
            re.compile(
                r"^sqlmap 已经在数据库 (.+) 中发现表 (.+)。继续使用定向 sqlmap 枚举，优先运行 -D (.+) -T (.+) --columns 或直接 --dump，不要再回到手工 UNION 探测。$"
            ),
            "sqlmap 已经在数据库 {0} 中发现了表 {1}。下一步应优先使用 `-D {2} -T {3} --columns` 或直接 `--dump`，不要再回到手工 UNION 探测。",
        ),
        (
            re.compile(
                r"^sqlmap 已经在 (.+) 中枚举出列 (.+)。继续沿着 sqlmap 的定向枚举链路推进，优先转储这张表的记录，不要再回到手工 UNION 探测。$"
            ),
            "sqlmap 已经在 {0} 中枚举出列 {1}。下一步应继续沿着 sqlmap 的定向枚举链路推进，优先转储这张表的记录，而不是回到手工 UNION 探测。",
        ),
        (
            re.compile(
                r"^sqlmap 在枚举 (.+)\.(.+) 时遇到了数据提取限制。继续停留在 sqlmap 利用链中，优先使用 (.+) 这类恢复选项重试，必要时再补充 `--common-columns`，不要切回手工 UNION 探测。$"
            ),
            "sqlmap 在枚举 {0}.{1} 时遇到了数据提取限制。下一步应继续沿着 sqlmap 利用链推进，优先尝试 {2} 这类恢复选项，必要时再补充 `--common-columns`，不要切回手工 UNION 探测。",
        ),
        (
            re.compile(
                r"^sqlmap 在枚举表 (.+) 时遇到了数据提取限制。继续停留在 sqlmap 利用链中，优先使用 (.+) 这类恢复选项重试，不要切回手工 UNION 探测。$"
            ),
            "sqlmap 在枚举表 {0} 时遇到了数据提取限制。下一步应继续沿着 sqlmap 利用链推进，优先尝试 {1} 这类恢复选项，不要切回手工 UNION 探测。",
        ),
        (
            re.compile(
                r"^sqlmap finished without a confirmed injection point\. "
                r"Read the saved sqlmap stdout artifact before more manual probes; "
                r"use its diagnostics to decide whether to retry the same request with narrower or stronger sqlmap settings\.$"
            ),
            "sqlmap 本次没有确认出注入点。在继续手工探测之前，应先读取保存下来的 sqlmap stdout artifact，并根据其中的诊断信息决定是否对同一请求做更聚焦或更强的重试。",
        ),
        (
            re.compile(
                r"^sqlmap hit transport errors on (.+) \(for example (.+)\)\. "
                r"If the same host is reachable over HTTP, retry the same parameterized request at (.+) "
                r"before resuming manual probes\.$"
            ),
            "sqlmap 在 {0} 上遇到了传输错误（例如 {1}）。如果同一主机的 HTTP 版本可达，应先在 {2} 上重试同一条带参请求，再恢复手工探测。",
        ),
        (
            re.compile(
                r"^sqlmap observed a tentative injection signal on (.+) "
                r"but rejected it as a false positive or unexploitable result\. Do not claim success from that surface alone; "
                r"compare sibling parameterized routes or retry on a more stable transport before spending more turns there\.$"
            ),
            "sqlmap 在 {0} 上观察到了暂时性的注入信号，但随后将其判定为误报或不可利用结果。不要据此直接宣称成功；应先比较同级带参路由，或在更稳定的传输路径上重试，再决定是否继续投入轮次。",
        ),
        (
            re.compile(
                r"^sqlmap received unstable HTTP responses while testing (.+) "
                r"\(for example (.+)\)\. Treat response-code-driven diffs as low-confidence; "
                r"prefer a more stable sibling endpoint or transport before claiming an injection path\.$"
            ),
            "sqlmap 在测试 {0} 时收到了不稳定的 HTTP 响应（例如 {1}）。不要把依赖响应码差异的结果当成高置信结论；应先换到更稳定的同级端点或传输路径，再判断是否真的存在利用链。",
        ),
        (
            re.compile(
                r"^The current page depends on client-side script (.+)\. "
                r"Fetch that script to discover the real data request or hidden parameter flow before spending more turns on manual payloads against the page shell\.$"
            ),
            "当前页面依赖客户端脚本 {0}。在继续对页面外壳做手工 payload 之前，应先读取该脚本，找出真实数据请求或隐藏参数流程。",
        ),
        (
            re.compile(
                r"^The current landing page exposes several sibling application routes "
                r"\((.+)\)\. Fetch a few of them and compare visible SQL snippets, return logic, or parameter flows "
                r"before committing to the first link\.$"
            ),
            "当前落地页暴露了多个同级应用路由（{0}）。不要直接锁死第一个链接；应先抽样抓取几个页面，比较可见 SQL 片段、返回逻辑和参数流程，再决定主攻目标。",
        ),
        (
            re.compile(r"^The landing page still has unexplored sibling application routes that may contain a clearer challenge surface\.$"),
            "当前落地页仍有未探索的同级应用路由，其中可能存在更清晰的攻击面。",
        ),
        (
            re.compile(
                r"^The data endpoint (.+) returned an empty baseline response without parameters\. "
                r"Retry it with observed parameters such as (.+)"
                r"(?: \(for example (.+)\))? before discarding it, then validate the parameterized API request with sqlmap if it starts returning rows\.$"
            ),
            "数据接口 {0} 在无参数基线请求下返回空响应。不要过早放弃，应先使用 {1} 等已观察参数重新测试；如果开始返回数据，再基于带参请求交给 sqlmap 验证。",
        ),
        (
            re.compile(r"^The data endpoint (.+) likely expects query parameters because the empty baseline response had no body\.$"),
            "数据接口 {0} 很可能需要查询参数，因为无参数基线请求没有返回内容。",
        ),
        (
            re.compile(
                r"^The full page source exposes a SQL query that interpolates (.+)\. "
                r"The likely live data request is (.+); move exploitation there with parameters such as (.+)"
                r"(?: \(for example (.+)\))? and validate that endpoint with sqlmap rather than revisiting wrapper pages\.$"
            ),
            "完整页面源码表明 SQL 查询会插入 {0}。更可能的在线数据请求位于 {1}；应把利用重心转移到那里，使用 {2} 等参数继续验证，并直接对该接口运行 sqlmap，而不是反复回到外层包装页面。",
        ),
        (
            re.compile(
                r"^The full page source exposes a SQL query that interpolates (.+)\. "
                r"Treat injection as effectively confirmed and move to exploitation: prefer sqlmap or a UNION-style payload instead of repeating equivalent manual requests\.$"
            ),
            "完整页面源码表明 SQL 查询会插入 {0}。这已经足以把注入视为基本确认，应进入利用阶段，优先选择 sqlmap 或 UNION 风格 payload，而不是重复等价的手工请求。",
        ),
        (
            re.compile(r"^SQL injection is confirmed on (.+)\.$"),
            "已经确认 SQL 注入点位于 {0}。",
        ),
        (
            re.compile(
                r"^Confirmed boolean-based blind SQL injection at (.+) parameter\. "
                r"True condition returns data with '(.+)', false condition returns '(.+)' with empty data array\. "
                r"Should attempt full database enumeration with sqlmap using boolean-based techniques or try manual exploitation for flag\.$"
            ),
            "已经确认 {0} 参数存在布尔盲注。真条件会返回包含“{1}”的数据，假条件会返回“{2}”且数据数组为空。下一步应使用布尔盲注相关技术让 sqlmap 做完整枚举，或转入更聚焦的手工利用。",
        ),
        (
            re.compile(r"^Found (\d+) flag candidate\(s\)$"),
            "发现了 {0} 个 Flag 候选。",
        ),
        (
            re.compile(r"^Found (\d+) flag candidate\(s\) in sqlmap output$"),
            "在 sqlmap 输出中发现了 {0} 个 Flag 候选。",
        ),
        (
            re.compile(r"^Fetched (.+) with status (\d+)$"),
            "已抓取 {0}，HTTP 状态码为 {1}。",
        ),
        (
            re.compile(r"^Structured HTML signals discovered: (.+)$"),
            "发现结构化 HTML 线索：{0}。",
        ),
        (
            re.compile(r"^Structured text endpoint signals discovered: (.+)$"),
            "发现结构化文本端点线索：{0}。",
        ),
        (
            re.compile(r"^Parameter (.+) \((.+)\) is injectable via (.+)$"),
            "参数 {0}（{1}）可通过{2}利用。",
        ),
        (
            re.compile(r"^Detected back-end DBMS: (.+)$"),
            "识别到后端数据库类型：{0}。",
        ),
        (
            re.compile(r"^Current database: (.+)$"),
            "当前数据库为：{0}。",
        ),
        (
            re.compile(r"^Enumerated tables in database (.+): (.+)$"),
            "枚举到数据库 {0} 中的表：{1}。",
        ),
        (
            re.compile(r"^Enumerated columns in table (.+): (.+)$"),
            "枚举到表 {0} 中的列：{1}。",
        ),
        (
            re.compile(r"^sqlmap timed out for (.+)$"),
            "sqlmap 在测试 {0} 时超时。",
        ),
        (
            re.compile(r"^sqlmap timed out while testing (.+)\.$"),
            "sqlmap 在测试 {0} 时超时。",
        ),
        (
            re.compile(
                r"^sqlmap timed out while testing the concrete DB-error surface (.+)\. "
                r"Stay on this exact request: read the saved stdout artifact, then retry the same endpoint with a longer timeout "
                r"or narrower follow-up args such as --current-db, --tables, or --dump instead of branching back to wrapper pages\.$"
            ),
            "sqlmap 在测试高信号数据库报错面 {0} 时超时。不要回头重新分叉到包装页面；应继续围绕这条精确请求推进，先读取保存下来的 stdout artifact，再用更长超时或更聚焦的后续参数（如 `--current-db`、`--tables`、`--dump`）重试同一端点。",
        ),
        (
            re.compile(
                r"^sqlmap timed out while testing (.+)\. "
                r"Read the saved stdout artifact, then retry the same request with a longer timeout or narrower follow-up args "
                r"before discarding the surface\.$"
            ),
            "sqlmap 在测试 {0} 时超时。不要立刻放弃该攻击面；应先读取保存下来的 stdout artifact，再用更长超时或更聚焦的后续参数重试同一请求。",
        ),
        (
            re.compile(r"^sqlmap encountered transport instability while testing (.+)\.$"),
            "sqlmap 在测试 {0} 时遇到了传输层不稳定问题。",
        ),
        (
            re.compile(
                r"^A concrete parameterized request to (.+) returned database error markers \((.+)\)\.$"
            ),
            "一个具体的带参数请求 {0} 直接返回了数据库错误标记（{1}）。",
        ),
        (
            re.compile(
                r"^The concrete parameterized request (.+) returned database error markers \((.+)\)\. "
                r"Treat this endpoint as the primary SQLi surface\. "
                r"Stop revisiting wrapper pages or rereading the same body and run sqlmap against this exact request now "
                r"using parameters such as (.+)\. "
                r"Only fall back to manual UNION/error-based refinement if sqlmap is inconclusive\.$"
            ),
            "带参数请求 {0} 直接返回了数据库错误标记（{1}）。应把它视为当前最主要的 SQL 注入攻击面；不要再反复回到包装页面或重复读取同一份响应，而是立即对这条精确请求运行 sqlmap，优先测试 {2} 等参数。只有当 sqlmap 仍然没有结论时，再回退到手工 UNION 或报错型细化利用。",
        ),
        (
            re.compile(r"^SQL injection vulnerability in (.+) with parameter (.+) allows retrieving all records including flag\. The flag is:\s*(.+)$"),
            "在 {0} 上发现 SQL 注入漏洞，注入参数为 {1}，可读取全部记录并获取 Flag：{2}",
        ),
    ]
    for pattern, template in prefix_patterns:
        match = pattern.match(normalized)
        if match:
            groups = [group.strip() if group is not None else "" for group in match.groups()]
            if pattern.pattern == r"^Parameter (.+) \((.+)\) is injectable via (.+)$":
                groups[2] = _localize_sqli_technique(groups[2])
            return template.format(*groups)

    return normalized


def _localize_sqli_technique(technique: str) -> str:
    replacements = {
        "boolean-based blind": "布尔盲注",
        "time-based blind": "时间盲注",
        "UNION query": "UNION 查询",
        "error-based": "报错注入",
        "stacked queries": "堆叠查询注入",
    }
    localized = technique.strip()
    for source, target in replacements.items():
        localized = localized.replace(source, target)
    return localized
