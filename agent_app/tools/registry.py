from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from agent_app.runtime.state import AgentState, ToolResult
from agent_app.tools.handlers.artifact_tools import read_artifact
from agent_app.tools.handlers.exploit_tools import run_sqlmap
from agent_app.tools.handlers.http_tools import (
    extract_indicators,
    fetch_url,
    manual_request,
    parse_html,
    record_finding,
    update_plan_state,
)
from agent_app.tools.handlers.recon_tools import probe_common_files, run_dirsearch
from agent_app.tools.router import ToolHandler, ToolRouter
from agent_app.tools.tool_paths import resolve_dirsearch_command, resolve_sqlmap_command


@dataclass(slots=True)
class ToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any]
    handler: ToolHandler
    risk_level: str = "low"
    external_commands: list[str] = field(default_factory=list)


class ToolRegistry:
    def __init__(self) -> None:
        self._specs: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        self._specs[spec.name] = spec

    def get(self, name: str) -> ToolSpec:
        return self._specs[name]

    def specs(self) -> list[ToolSpec]:
        return list(self._specs.values())

    def attach(self, router: ToolRouter) -> None:
        for spec in self._specs.values():
            router.register(spec.name, spec.handler)

    def required_commands(self) -> set[str]:
        commands: set[str] = set()
        for spec in self._specs.values():
            commands.update(spec.external_commands)
        return commands

    def openai_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": spec.name,
                    "description": spec.description,
                    "parameters": spec.input_schema,
                },
            }
            for spec in self._specs.values()
        ]

    def tool_prompt_text(self) -> str:
        lines = ["Available tools:"]
        for spec in self._specs.values():
            lines.append(f"- {spec.name}: {spec.description}")
        return "\n".join(lines)


def _echo_tool(tool_input: dict[str, Any], _state: AgentState) -> str:
    return str(tool_input.get("text", ""))


def _http_request_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "url": {
                "type": "string",
                "description": "Absolute or relative URL to fetch. Defaults to the challenge target if omitted.",
            },
            "method": {
                "type": "string",
                "enum": ["GET", "POST", "PUT", "HEAD"],
                "description": "HTTP method to use.",
            },
            "params": {
                "type": "object",
                "description": "Query parameters to merge into the target URL.",
                "additionalProperties": {"type": "string"},
            },
            "form": {
                "type": "object",
                "description": "Form fields to send as application/x-www-form-urlencoded.",
                "additionalProperties": {"type": "string"},
            },
            "body": {
                "type": "string",
                "description": "Raw request body to send when you need manual control.",
            },
            "headers": {
                "type": "object",
                "description": "Request headers to merge with the shared session headers.",
                "additionalProperties": {"type": "string"},
            },
            "cookies": {
                "type": "object",
                "description": "Cookies to merge with the shared session cookie jar.",
                "additionalProperties": {"type": "string"},
            },
            "timeout_s": {
                "type": "integer",
                "minimum": 1,
                "maximum": 120,
                "description": "Per-request timeout in seconds.",
            },
            "save_body_artifact": {
                "type": "boolean",
                "description": "Persist the response body as an artifact even when it is textual.",
            },
            "insecure_tls": {
                "type": "boolean",
                "description": "Disable TLS certificate verification for bad-certificate CTF targets.",
            },
        },
        "additionalProperties": False,
    }


def _parse_html_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "html": {
                "type": "string",
                "description": "HTML or HTML-escaped text to parse.",
            },
            "text": {
                "type": "string",
                "description": "Fallback field for HTML content if html is not used.",
            },
            "base_url": {
                "type": "string",
                "description": "Base URL used to resolve relative links, scripts, and form actions.",
            },
        },
        "additionalProperties": False,
    }


def _update_plan_state_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "phase": {
                "type": "string",
                "enum": ["recon", "validation", "exploitation", "verification", "done"],
                "description": "Updated planning phase when the tool results justify a transition.",
            },
            "challenge_type_guess": {
                "type": "string",
                "description": "Current best challenge-type guess such as sql_injection or directory_or_backup_leak.",
            },
            "next_action_hint": {
                "type": "string",
                "description": "Concrete next step grounded in observed tool output.",
            },
        },
        "additionalProperties": False,
        "minProperties": 1,
    }


def build_default_registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(
        ToolSpec(
            name="echo",
            description="Echo a short text back to the caller. Useful for smoke tests.",
            input_schema={"type": "object", "properties": {"text": {"type": "string"}}},
            handler=_echo_tool,
            risk_level="low",
        )
    )
    registry.register(
        ToolSpec(
            name="read_artifact",
            description=(
                "Read a previously saved artifact by artifact_id or exact path. "
                "Use this to inspect full HTTP bodies or command output beyond the short excerpt returned by other tools."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "artifact_id": {"type": "string"},
                    "path": {"type": "string"},
                    "offset": {"type": "integer", "minimum": 0},
                    "max_chars": {"type": "integer", "minimum": 200, "maximum": 20000},
                },
            },
            handler=read_artifact,
            risk_level="low",
        )
    )
    registry.register(
        ToolSpec(
            name="fetch_url",
            description="Fetch a URL with shared session cookies and headers. Returns timing, content metadata, and structured page signals when the response is HTML.",
            input_schema=_http_request_schema(),
            handler=fetch_url,
            risk_level="medium",
        )
    )
    registry.register(
        ToolSpec(
            name="manual_request",
            description="Send a manually specified HTTP request, preserving timing metadata for comparison across payload variants.",
            input_schema=_http_request_schema(),
            handler=manual_request,
            risk_level="medium",
        )
    )
    registry.register(
        ToolSpec(
            name="parse_html",
            description="Parse HTML into a structured summary with forms, links, scripts, request candidates, and discovered parameters.",
            input_schema=_parse_html_schema(),
            handler=parse_html,
            risk_level="low",
        )
    )
    registry.register(
        ToolSpec(
            name="extract_indicators",
            description="Extract flag candidates, DB error hints, and file path hints from text.",
            input_schema={"type": "object", "properties": {"text": {"type": "string"}}},
            handler=extract_indicators,
            risk_level="low",
        )
    )
    registry.register(
        ToolSpec(
            name="record_finding",
            description="Record a structured finding into evidence state.",
            input_schema={"type": "object", "properties": {"summary": {"type": "string"}}},
            handler=record_finding,
            risk_level="low",
        )
    )
    registry.register(
        ToolSpec(
            name="update_plan_state",
            description="Update planning state only when you have a concrete phase, challenge-type, or next-step change grounded in tool evidence.",
            input_schema=_update_plan_state_schema(),
            handler=update_plan_state,
            risk_level="low",
        )
    )
    registry.register(
        ToolSpec(
            name="probe_common_files",
            description="Probe a short list of common backup or leak-prone files.",
            input_schema={"type": "object", "properties": {"url": {"type": "string"}}},
            handler=probe_common_files,
            risk_level="medium",
        )
    )
    if resolve_dirsearch_command() is not None:
        registry.register(
            ToolSpec(
                name="run_dirsearch",
                description="Run dirsearch with conservative defaults to discover paths and backups.",
                input_schema={
                    "type": "object",
                    "properties": {
                        "url": {"type": "string"},
                        "threads": {"type": "integer", "minimum": 1, "maximum": 20},
                        "timeout_s": {"type": "integer", "minimum": 5, "maximum": 300},
                    },
                },
                handler=run_dirsearch,
                risk_level="high",
                external_commands=["dirsearch"],
            )
        )
    if resolve_sqlmap_command() is not None:
        registry.register(
            ToolSpec(
                name="run_sqlmap",
                description=(
                    "Run sqlmap on a concrete, testable request with conservative defaults and shared session cookies. "
                    "For GET targets, prefer a URL that already includes the parameter (for example ?id=1); "
                    "the wrapper can also reuse previously observed parameterized requests."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "url": {"type": "string"},
                        "method": {"type": "string", "enum": ["GET", "POST", "PUT", "HEAD"]},
                        "params": {
                            "type": "object",
                            "description": "Query parameters to merge into the target URL before invoking sqlmap.",
                            "additionalProperties": {"type": "string"},
                        },
                        "data": {"type": "string"},
                        "body": {"type": "string"},
                        "form": {
                            "type": "object",
                            "description": "Form fields to encode as body data before invoking sqlmap.",
                            "additionalProperties": {"type": "string"},
                        },
                        "parameter": {"type": "string"},
                        "technique": {"type": "string"},
                        "threads": {"type": "integer", "minimum": 1, "maximum": 5},
                        "timeout_s": {"type": "integer", "minimum": 10, "maximum": 900},
                        "level": {"type": "integer", "minimum": 1, "maximum": 5},
                        "risk": {"type": "integer", "minimum": 1, "maximum": 3},
                        "sqlmap_args": {
                            "type": "array",
                            "description": (
                                "Extra sqlmap flags for focused follow-up, such as --current-db, --tables, "
                                "--dump, or technique narrowing once a concrete request is known."
                            ),
                            "items": {"type": "string"},
                        },
                    },
                },
                handler=run_sqlmap,
                risk_level="high",
                external_commands=["sqlmap"],
            )
        )
    return registry


def register_default_tools(router: ToolRouter, registry: ToolRegistry | None = None) -> ToolRegistry:
    active_registry = registry or build_default_registry()
    active_registry.attach(router)
    return active_registry
