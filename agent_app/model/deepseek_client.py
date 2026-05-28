from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib import error, request

from agent_app.config import load_project_env
from agent_app.runtime.state import AgentResponse, AgentState, ToolCall


class DeepSeekClientError(RuntimeError):
    """Raised when the DeepSeek API call fails."""


@dataclass(slots=True)
class DeepSeekClient:
    api_key: str
    model_id: str
    base_url: str
    timeout_s: int = 60

    @classmethod
    def from_env(cls) -> "DeepSeekClient":
        load_project_env()
        api_key = os.getenv("LLM_API_KEY")
        model_id = os.getenv("LLM_MODEL_ID")
        base_url = os.getenv("LLM_BASE_URL")
        if not api_key:
            raise DeepSeekClientError("LLM_API_KEY is not set")
        if not model_id:
            raise DeepSeekClientError("LLM_MODEL_ID is not set")
        if not base_url:
            raise DeepSeekClientError("LLM_BASE_URL is not set")
        return cls(api_key=api_key, model_id=model_id, base_url=base_url)

    def generate(
        self,
        messages: list[dict[str, Any]],
        state: AgentState,
        tools: list[dict[str, Any]] | None = None,
    ) -> AgentResponse:
        serialized_messages = _serialize_messages_for_api(messages)
        payload = {
            "model": self.model_id,
            "messages": serialized_messages,
        }
        if tools:
            payload["tools"] = tools
        _write_protocol_debug(state, payload=payload)
        body = json.dumps(payload).encode("utf-8")
        endpoint = f"{self.base_url.rstrip('/')}/chat/completions"
        http_request = request.Request(
            endpoint,
            data=body,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )

        try:
            with request.urlopen(http_request, timeout=self.timeout_s) as response:
                payload = json.loads(response.read().decode("utf-8"))
                _write_protocol_debug(state, payload=payload, kind="response")
        except error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            _write_protocol_debug(
                state,
                payload={
                    "http_status": exc.code,
                    "detail": detail,
                },
                kind="error",
            )
            raise DeepSeekClientError(f"DeepSeek API returned HTTP {exc.code}: {detail}") from exc
        except error.URLError as exc:
            _write_protocol_debug(
                state,
                payload={"reason": str(exc.reason)},
                kind="error",
            )
            raise DeepSeekClientError(f"DeepSeek API request failed: {exc.reason}") from exc

        return _response_from_payload(payload)


def _serialize_messages_for_api(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    serialized: list[dict[str, Any]] = []
    for message in messages:
        role = str(message.get("role", "user"))
        content = message.get("content", "")

        if role == "assistant" and message.get("tool_calls"):
            serialized.append(
                {
                    "role": "assistant",
                    "content": _stringify_content(content),
                    "tool_calls": [
                        {
                            "id": str(tool_call.get("id", "")),
                            "type": "function",
                            "function": {
                                "name": str(tool_call.get("name", "")),
                                "arguments": json.dumps(tool_call.get("input", {}), ensure_ascii=False),
                            },
                        }
                        for tool_call in message.get("tool_calls", [])
                        if isinstance(tool_call, dict)
                    ],
                }
            )
            continue

        if role == "user" and isinstance(content, list):
            serialized.extend(_serialize_user_content_list(content))
            continue

        serialized.append(
            {
                "role": role,
                "content": _stringify_content(content),
            }
        )

    return serialized


def _serialize_user_content_list(content: list[Any]) -> list[dict[str, Any]]:
    serialized: list[dict[str, Any]] = []
    for item in content:
        if isinstance(item, dict) and item.get("type") == "tool_result":
            serialized.append(
                {
                    "role": "tool",
                    "tool_call_id": str(item.get("tool_use_id", "")),
                    "content": json.dumps(
                        {
                            "summary": str(item.get("content", "")),
                            "is_error": bool(item.get("is_error", False)),
                            "data": item.get("data", {}),
                            "execution_time_ms": item.get("execution_time_ms", 0),
                        },
                        ensure_ascii=False,
                    ),
                }
            )
            continue

        serialized.append(
            {
                "role": "user",
                "content": _stringify_content(item),
            }
        )
    return serialized


def _stringify_content(content: Any) -> str:
    if isinstance(content, str):
        return content
    if content is None:
        return ""
    if isinstance(content, (dict, list)):
        return json.dumps(content, ensure_ascii=False)
    return str(content)


def _write_protocol_debug(state: AgentState, *, payload: dict[str, Any], kind: str = "request") -> None:
    if not state.runtime.run_dir:
        return

    debug_dir = Path(state.runtime.run_dir) / "protocol_debug"
    debug_dir.mkdir(parents=True, exist_ok=True)
    turn_number = state.runtime.turn_count + 1
    path = _next_protocol_debug_path(debug_dir, prefix=f"turn-{turn_number:02d}", kind=kind)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _next_protocol_debug_path(debug_dir: Path, *, prefix: str, kind: str) -> Path:
    for index in range(1000):
        suffix = f"-{index:02d}" if index else ""
        candidate = debug_dir / f"{prefix}-{kind}{suffix}.json"
        if not candidate.exists():
            return candidate
    raise DeepSeekClientError(f"too many protocol debug files in {debug_dir}")


def _response_from_payload(payload: dict[str, Any]) -> AgentResponse:
    try:
        message = payload["choices"][0]["message"]
    except (KeyError, IndexError, TypeError) as exc:
        raise DeepSeekClientError(f"Unexpected DeepSeek response shape: {payload!r}") from exc

    tool_calls: list[ToolCall] = []
    for item in message.get("tool_calls", []):
        function = item.get("function", {})
        raw_arguments = function.get("arguments", "{}")
        try:
            parsed_arguments = json.loads(raw_arguments) if raw_arguments else {}
        except json.JSONDecodeError:
            parsed_arguments = {}
        tool_calls.append(
            ToolCall(
                id=str(item.get("id", "")),
                name=str(function.get("name", "")),
                input=parsed_arguments,
            )
        )

    finish_reason = payload["choices"][0].get("finish_reason")
    stop_reason = "tool_use" if tool_calls else "end_turn"
    if finish_reason == "length":
        stop_reason = "max_tokens"

    return AgentResponse(
        content=str(message.get("content") or ""),
        tool_calls=tool_calls,
        stop_reason=stop_reason,
    )
