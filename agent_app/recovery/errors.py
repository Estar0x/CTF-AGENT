from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class ErrorInfo:
    code: str
    summary: str
    recoverable: bool = False


class AgentRuntimeError(RuntimeError):
    """Base runtime error."""


class ModelCallError(AgentRuntimeError):
    """Model-call failure."""


class ToolTimeoutError(AgentRuntimeError):
    """Tool timed out."""
