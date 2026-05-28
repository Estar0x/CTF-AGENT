from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class PermissionDecision:
    allowed: bool
    reason: str = ""


ToolInputValidator = Callable[[dict[str, Any]], PermissionDecision]


class PermissionManager:
    def __init__(
        self,
        allowed_tools: set[str] | None = None,
        validators: dict[str, ToolInputValidator] | None = None,
    ) -> None:
        self.allowed_tools = allowed_tools
        self.validators = validators or {}

    def check_tool(
        self,
        tool_name: str,
        tool_input: dict[str, Any] | None = None,
    ) -> PermissionDecision:
        if self.allowed_tools is not None and tool_name not in self.allowed_tools:
            return PermissionDecision(
                allowed=False,
                reason=f"tool '{tool_name}' is not in the allowlist",
            )

        validator = self.validators.get(tool_name)
        if validator is None:
            return PermissionDecision(allowed=True)
        return validator(tool_input or {})
