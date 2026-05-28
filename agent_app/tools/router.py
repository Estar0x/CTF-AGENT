from __future__ import annotations

from collections.abc import Callable, Mapping
from time import perf_counter
from typing import Any

from agent_app.runtime.state import AgentState, ToolResult

ToolHandler = Callable[[dict[str, Any], AgentState], ToolResult | str]


class ToolDispatchError(RuntimeError):
    """Base tool-dispatch error."""


class UnknownToolError(ToolDispatchError):
    """Raised when a tool is not registered."""


class ToolHandlerError(ToolDispatchError):
    """Raised when a tool handler crashes."""


class ToolRouter:
    def __init__(self) -> None:
        self._handlers: dict[str, ToolHandler] = {}

    def register(self, name: str, handler: ToolHandler) -> None:
        self._handlers[name] = handler

    def dispatch(self, name: str, tool_input: dict[str, Any], state: AgentState) -> ToolResult:
        if name not in self._handlers:
            raise UnknownToolError(f"unknown tool '{name}'")

        started = perf_counter()
        try:
            raw_result = self._handlers[name](tool_input, state)
        except Exception as error:
            raise ToolHandlerError(
                f"tool '{name}' raised {type(error).__name__}: {error}"
            ) from error

        execution_time_ms = max(int((perf_counter() - started) * 1000), 0)
        return _normalize_tool_result(name, raw_result, execution_time_ms)


def _normalize_tool_result(
    tool_name: str,
    raw_result: ToolResult | str,
    execution_time_ms: int,
) -> ToolResult:
    if isinstance(raw_result, str):
        return ToolResult(
            ok=True,
            tool=tool_name,
            summary=raw_result,
            execution_time_ms=execution_time_ms,
            data={"value": raw_result},
            artifacts=[],
            session_updates={},
            progress_signal=True,
            error=None,
        )

    if not isinstance(raw_result, Mapping):
        raise ToolHandlerError(
            f"tool '{tool_name}' returned unsupported result type {type(raw_result).__name__}"
        )

    summary = str(raw_result.get("summary", ""))
    return ToolResult(
        ok=bool(raw_result.get("ok", True)),
        tool=str(raw_result.get("tool", tool_name)),
        summary=summary,
        execution_time_ms=execution_time_ms,
        data=dict(raw_result.get("data", {})),
        artifacts=list(raw_result.get("artifacts", [])),
        session_updates=dict(raw_result.get("session_updates", {})),
        progress_signal=bool(raw_result.get("progress_signal", bool(summary))),
        error=raw_result.get("error"),
    )
