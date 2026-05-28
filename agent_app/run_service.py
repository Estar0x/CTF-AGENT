from __future__ import annotations

import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_app.guardrails.permissions import PermissionManager
from agent_app.model.deepseek_client import DeepSeekClient
from agent_app.reporting.formatter import write_run_outputs
from agent_app.runtime.loop import EventCallback, ModelFn, run_agent_loop
from agent_app.runtime.state import (
    AgentResponse,
    AgentState,
    ChallengeInput,
    RunConfig,
    ToolCall,
)
from agent_app.tools.registry import ToolRegistry, register_default_tools
from agent_app.tools.router import ToolRouter
from agent_app.tools.tool_paths import is_tool_available


@dataclass(slots=True)
class RunExecutionResult:
    run_id: str
    run_dir: Path
    state: AgentState
    output_text: str
    final_output: dict[str, Any]


def parse_key_value_pairs(items: list[str], *, item_name: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"{item_name} must be in key=value format: {item}")
        key, value = item.split("=", 1)
        parsed[key.strip()] = value.strip()
    return parsed


def build_run_config(
    *,
    max_turns: int = 20,
    max_tool_calls: int = 40,
    http_proxy: str | None = None,
    insecure_tls: bool = False,
) -> RunConfig:
    return RunConfig(
        max_turns=max_turns,
        max_tool_calls=max_tool_calls,
        http_proxy=http_proxy,
        insecure_tls=insecure_tls,
    )


def build_challenge_input(
    *,
    target_url: str,
    description: str,
    hints: list[str] | None = None,
    initial_cookies: dict[str, str] | None = None,
    initial_headers: dict[str, str] | None = None,
) -> ChallengeInput:
    return ChallengeInput(
        target_url=target_url,
        description=description,
        hints=list(hints or []),
        initial_cookies=dict(initial_cookies or {}),
        initial_headers=dict(initial_headers or {}),
    )


def environment_preflight(output_root: Path, required_commands: set[str]) -> None:
    output_root.mkdir(parents=True, exist_ok=True)
    if not os.access(output_root, os.W_OK):
        raise RuntimeError(f"output directory is not writable: {output_root}")

    missing = sorted(command for command in required_commands if not is_tool_available(command))
    if missing:
        readable = ", ".join(missing)
        raise RuntimeError(f"required external commands not found in PATH: {readable}")


def prepare_run_directory(output_root: str | Path, run_id: str | None = None) -> tuple[str, Path]:
    root = Path(output_root)
    root.mkdir(parents=True, exist_ok=True)
    resolved_run_id = run_id or uuid.uuid4().hex[:12]
    run_dir = root / resolved_run_id
    (run_dir / "artifacts").mkdir(parents=True, exist_ok=True)
    return resolved_run_id, run_dir


def create_runtime(*, demo: bool = False) -> tuple[ToolRouter, ToolRegistry, PermissionManager, ModelFn]:
    router = ToolRouter()
    registry = register_default_tools(router)
    permissions = PermissionManager(allowed_tools={spec.name for spec in registry.specs()})
    model = demo_model if demo else build_live_model(DeepSeekClient.from_env(), registry)
    return router, registry, permissions, model


def execute_agent_run(
    *,
    challenge: ChallengeInput,
    config: RunConfig | None = None,
    output_root: str | Path = "outputs/runs",
    run_id: str | None = None,
    demo: bool = False,
    event_callback: EventCallback | None = None,
) -> RunExecutionResult:
    active_config = config or RunConfig()
    router, registry, permissions, model = create_runtime(demo=demo)
    environment_preflight(Path(output_root), registry.required_commands())
    resolved_run_id, run_dir = prepare_run_directory(output_root, run_id=run_id)

    state, output_text = run_agent_loop(
        challenge=challenge,
        model=model,
        router=router,
        permissions=permissions,
        config=active_config,
        run_directory=run_dir,
        tool_spec_text=registry.tool_prompt_text(),
        event_callback=event_callback,
    )
    final_output = write_run_outputs(run_dir, state, output_text)
    return RunExecutionResult(
        run_id=resolved_run_id,
        run_dir=run_dir,
        state=state,
        output_text=output_text,
        final_output=final_output,
    )


def demo_model(messages: list[dict[str, object]], state: AgentState) -> AgentResponse:
    if state.runtime.turn_count == 0:
        return AgentResponse(
            content="正在执行本地回显 smoke test。",
            tool_calls=[ToolCall(id="demo-echo", name="echo", input={"text": "hello from demo mode"})],
            stop_reason="tool_use",
        )

    last_result = messages[-1]["content"][0]["content"]
    return AgentResponse(content=f"Demo 运行完成，工具返回：{last_result}", stop_reason="end_turn")


def build_live_model(client: DeepSeekClient, registry: ToolRegistry) -> ModelFn:
    tool_schemas = registry.openai_tools()

    def _model(messages: list[dict[str, Any]], state: AgentState) -> AgentResponse:
        return client.generate(messages, state, tools=tool_schemas)

    return _model
