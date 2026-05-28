from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any, Literal, TypedDict

Message = dict[str, Any]
StopReason = Literal["end_turn", "tool_use", "max_tokens"]
PlanningPhase = Literal["recon", "validation", "exploitation", "verification", "done"]
TodoStatus = Literal["pending", "in_progress", "done", "dropped"]
HypothesisStatus = Literal["active", "supported", "rejected"]


class ToolError(TypedDict, total=False):
    code: str
    summary: str
    recoverable: bool


class ToolResult(TypedDict):
    ok: bool
    tool: str
    summary: str
    execution_time_ms: int
    data: dict[str, Any]
    artifacts: list[dict[str, Any]]
    session_updates: dict[str, Any]
    progress_signal: bool
    error: ToolError | None


@dataclass(slots=True)
class ToolCall:
    id: str
    name: str
    input: dict[str, Any]


@dataclass(slots=True)
class AgentResponse:
    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    stop_reason: StopReason = "end_turn"


@dataclass(slots=True)
class ChallengeInput:
    target_url: str
    description: str
    hints: list[str] = field(default_factory=list)
    initial_cookies: dict[str, str] = field(default_factory=dict)
    initial_headers: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class SessionState:
    cookie_jar: dict[str, str] = field(default_factory=dict)
    default_headers: dict[str, str] = field(default_factory=dict)
    csrf_tokens: dict[str, str] = field(default_factory=dict)
    auth_state: str | None = "unknown"
    last_set_cookie_keys: list[str] = field(default_factory=list)


@dataclass(slots=True)
class TodoItem:
    id: str
    content: str
    status: TodoStatus = "pending"


@dataclass(slots=True)
class Hypothesis:
    id: str
    statement: str
    status: HypothesisStatus = "active"
    evidence_ids: list[str] = field(default_factory=list)


@dataclass(slots=True)
class PlanningState:
    phase: PlanningPhase = "recon"
    challenge_type_guess: str | None = None
    todos: list[TodoItem] = field(default_factory=list)
    hypotheses: list[Hypothesis] = field(default_factory=list)
    next_action_hint: str | None = None


@dataclass(slots=True)
class EvidenceItem:
    id: str
    source_tool: str
    summary: str
    tags: list[str] = field(default_factory=list)
    url: str | None = None
    artifact_ids: list[str] = field(default_factory=list)
    confidence: float = 0.5


@dataclass(slots=True)
class ArtifactRecord:
    id: str
    kind: str
    path: str
    mime_type: str | None = None
    size_bytes: int | None = None
    sha256: str | None = None
    source_tool: str = ""
    summary: str = ""


@dataclass(slots=True)
class SqliSurface:
    path: str
    url: str
    method: str = "GET"
    parameter_names: list[str] = field(default_factory=list)
    observed_values: dict[str, str] = field(default_factory=dict)
    signal_types: list[str] = field(default_factory=list)
    db_error_markers: list[str] = field(default_factory=list)
    preferred_technique: str | None = None


@dataclass(slots=True)
class RuntimeState:
    turn_count: int = 0
    tool_call_count: int = 0
    consecutive_no_progress: int = 0
    transition_reason: str | None = None
    last_error_code: str | None = None
    last_error_summary: str | None = None
    stop_reason: str | None = None
    run_id: str | None = None
    run_dir: str | None = None
    artifacts_dir: str | None = None
    http_proxy: str | None = None
    insecure_tls: bool = False
    flag_candidates: list[str] = field(default_factory=list)
    verified_flag: str | None = None
    http_observations: list[dict[str, Any]] = field(default_factory=list)
    sqli_surfaces: list[SqliSurface] = field(default_factory=list)


@dataclass(slots=True)
class ConversationState:
    messages: list[Message] = field(default_factory=list)
    compacted_history: list[Message] = field(default_factory=list)
    pending_output_fragments: list[str] = field(default_factory=list)


@dataclass(slots=True)
class RunConfig:
    max_turns: int = 20
    max_tool_calls: int = 40
    model_attempts: int = 3
    context_tail_turns: int = 8
    max_consecutive_no_progress: int = 3
    http_proxy: str | None = None
    insecure_tls: bool = False
    http_timeout_s: int = 15
    dirsearch_timeout_s: int = 60
    sqlmap_timeout_s: int = 180


@dataclass(slots=True)
class AgentState:
    challenge: ChallengeInput
    session: SessionState
    planning: PlanningState
    evidence: list[EvidenceItem] = field(default_factory=list)
    artifacts: list[ArtifactRecord] = field(default_factory=list)
    runtime: RuntimeState = field(default_factory=RuntimeState)
    conversation: ConversationState = field(default_factory=ConversationState)


_FLAG_PATTERNS = (
    re.compile(r"ctfshow\{[^}\n]+\}", re.IGNORECASE),
    re.compile(r"flag\{[^}\n]+\}", re.IGNORECASE),
)


def build_initial_user_prompt(challenge: ChallengeInput) -> str:
    lines = [
        "Target information:",
        f"- URL: {challenge.target_url}",
        f"- Description: {challenge.description.strip() or 'N/A'}",
    ]
    if challenge.hints:
        lines.append("- Hints:")
        lines.extend(f"  - {hint}" for hint in challenge.hints)
    return "\n".join(lines)


def create_initial_state(challenge: ChallengeInput) -> AgentState:
    state = AgentState(
        challenge=challenge,
        session=SessionState(
            cookie_jar=dict(challenge.initial_cookies),
            default_headers=dict(challenge.initial_headers),
        ),
        planning=PlanningState(),
    )
    state.conversation.messages.append(
        {
            "role": "user",
            "content": build_initial_user_prompt(challenge),
        }
    )
    return state


def assistant_message(response: AgentResponse) -> Message:
    return {
        "role": "assistant",
        "content": response.content,
        "tool_calls": [
            {"id": call.id, "name": call.name, "input": call.input} for call in response.tool_calls
        ],
    }


def tool_result_entry(tool_call: ToolCall, result: ToolResult) -> dict[str, Any]:
    return {
        "type": "tool_result",
        "tool_use_id": tool_call.id,
        "name": tool_call.name,
        "content": result["summary"],
        "is_error": not result["ok"],
        "data": result["data"],
        "execution_time_ms": result["execution_time_ms"],
    }


def tool_result_message(results: list[dict[str, Any]]) -> Message:
    return {"role": "user", "content": results}


def continuation_message() -> Message:
    return {
        "role": "user",
        "content": "Continue exactly from where you left off. Do not restart or repeat completed text.",
    }


def artifact_from_mapping(payload: dict[str, Any]) -> ArtifactRecord:
    return ArtifactRecord(
        id=str(payload.get("id", "")),
        kind=str(payload.get("kind", "artifact")),
        path=str(payload.get("path", "")),
        mime_type=payload.get("mime_type"),
        size_bytes=payload.get("size_bytes"),
        sha256=payload.get("sha256"),
        source_tool=str(payload.get("source_tool", "")),
        summary=str(payload.get("summary", "")),
    )


def evidence_from_mapping(payload: dict[str, Any]) -> EvidenceItem:
    return EvidenceItem(
        id=str(payload.get("id", "")),
        source_tool=str(payload.get("source_tool", "")),
        summary=str(payload.get("summary", "")),
        tags=list(payload.get("tags", [])),
        url=payload.get("url"),
        artifact_ids=list(payload.get("artifact_ids", [])),
        confidence=float(payload.get("confidence", 0.5)),
    )


def serialize_state(state: AgentState) -> dict[str, Any]:
    return asdict(state)


def flag_candidates_from_text(text: str) -> list[str]:
    matches: list[str] = []
    for pattern in _FLAG_PATTERNS:
        matches.extend(pattern.findall(text))
    return matches
