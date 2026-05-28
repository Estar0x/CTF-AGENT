from __future__ import annotations

import argparse
import os
import threading
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from agent_app.config import build_llm_env_help_text, localize_runtime_error, missing_llm_env_keys
from agent_app.live_state import (
    collect_run_dirs,
    iso_now,
    load_run_snapshot,
    read_text_file,
    summarize_run,
    write_live_state,
)
from agent_app.run_service import (
    build_challenge_input,
    build_run_config,
    execute_agent_run,
    prepare_run_directory,
)
from agent_app.runtime.state import create_initial_state

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PROJECT_RUNS_ROOT = PROJECT_ROOT / "outputs" / "runs"
DEFAULT_STORAGE_ROOT = PROJECT_RUNS_ROOT / "ui_demo"
DEFAULT_LAUNCH_ROOT = DEFAULT_STORAGE_ROOT
WEB_UI_DIR = Path(__file__).resolve().parent / "web_ui"


class RunCreateRequest(BaseModel):
    target_url: str
    hints: list[str] = Field(default_factory=list)
    description: str = "课堂演示运行"
    max_turns: int = 20
    max_tool_calls: int = 40
    insecure: bool = True
    demo: bool = False


class LiveRunObserver:
    def __init__(self, run_dir: Path, started_at: str) -> None:
        self.run_dir = run_dir
        self.started_at = started_at
        self.last_state = None

    def __call__(self, event_type: str, state, payload: dict[str, Any]) -> None:
        self.last_state = state
        write_live_state(
            self.run_dir,
            state,
            status="running",
            started_at=self.started_at,
            updated_at=iso_now(),
            active_event=self._format_event(event_type, payload),
        )

    def _format_event(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        if event_type == "run_started":
            return {
                "kind": "run_started",
                "title": "运行开始",
                "summary": "Agent 已启动，准备进入首轮侦察。",
            }
        if event_type == "assistant_response":
            tool_calls = payload.get("tool_calls") or []
            if tool_calls:
                names = "、".join(str(item.get("name", "")) for item in tool_calls[:4])
                return {
                    "kind": "assistant_response",
                    "title": "Agent 决策",
                    "summary": f"准备执行 {len(tool_calls)} 个操作：{names}",
                }
            return {
                "kind": "assistant_response",
                "title": "Agent 总结",
                "summary": str(payload.get("content", "")).strip() or "模型返回了阶段性文字输出。",
            }
        if event_type == "tool_started":
            return {
                "kind": "tool_started",
                "title": "工具执行中",
                "summary": f"正在执行 {payload.get('tool_name', 'tool')}。",
                "tool_name": payload.get("tool_name", ""),
            }
        if event_type == "tool_finished":
            return {
                "kind": "tool_finished",
                "title": "工具执行完成",
                "summary": str(payload.get("summary", "")).strip() or f"{payload.get('tool_name', 'tool')} 已返回结果。",
                "tool_name": payload.get("tool_name", ""),
                "ok": bool(payload.get("ok", False)),
            }
        if event_type == "tool_batch_recorded":
            return {
                "kind": "tool_batch_recorded",
                "title": "上下文已更新",
                "summary": f"本轮共写回 {payload.get('result_count', 0)} 条工具结果。",
            }
        if event_type == "continuation_requested":
            return {
                "kind": "continuation_requested",
                "title": "自动续写",
                "summary": "模型达到长度上限，系统已自动继续。",
            }
        if event_type == "run_finished":
            return {
                "kind": "run_finished",
                "title": "运行收敛",
                "summary": "主循环已经结束，正在整理最终报告。",
            }
        return {
            "kind": event_type,
            "title": event_type,
            "summary": "",
        }


def create_app(
    *,
    storage_root: str | Path = DEFAULT_STORAGE_ROOT,
    launch_root: str | Path = DEFAULT_LAUNCH_ROOT,
) -> FastAPI:
    app = FastAPI(title="CTF Agent Demo UI")
    app.state.storage_root = Path(storage_root)
    app.state.launch_root = Path(launch_root)
    app.state.launch_root.mkdir(parents=True, exist_ok=True)
    app.mount("/static", StaticFiles(directory=WEB_UI_DIR), name="static")

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(WEB_UI_DIR / "index.html")

    @app.get("/api/runs")
    def list_runs(limit: int = 20) -> JSONResponse:
        run_dirs = collect_run_dirs(app.state.storage_root)
        payload = [summarize_run(run_dir) for run_dir in run_dirs[:limit]]
        return JSONResponse({"runs": payload})

    @app.post("/api/runs")
    def create_run(request: RunCreateRequest) -> JSONResponse:
        if not request.demo:
            missing_keys = missing_llm_env_keys()
            if missing_keys:
                raise HTTPException(
                    status_code=400,
                    detail=f"{build_llm_env_help_text()} 当前缺少：{', '.join(missing_keys)}。",
                )
        challenge = build_challenge_input(
            target_url=request.target_url,
            description=request.description,
            hints=request.hints,
        )
        config = build_run_config(
            max_turns=request.max_turns,
            max_tool_calls=request.max_tool_calls,
            http_proxy=os.getenv("HTTP_PROXY") or os.getenv("http_proxy"),
            insecure_tls=request.insecure,
        )
        started_at = iso_now()
        run_id, run_dir = prepare_run_directory(app.state.launch_root)

        initial_state = create_initial_state(challenge)
        initial_state.runtime.run_id = run_id
        initial_state.runtime.run_dir = str(run_dir)
        initial_state.runtime.artifacts_dir = str(run_dir / "artifacts")
        initial_state.runtime.http_proxy = config.http_proxy
        initial_state.runtime.insecure_tls = config.insecure_tls
        write_live_state(
            run_dir,
            initial_state,
            status="pending",
            started_at=started_at,
            updated_at=started_at,
            active_event={
                "kind": "queued",
                "title": "任务已创建",
                "summary": "后台线程即将启动。",
            },
        )

        thread = threading.Thread(
            target=_run_in_background,
            kwargs={
                "challenge": challenge,
                "config": config,
                "run_id": run_id,
                "run_dir": run_dir,
                "launch_root": app.state.launch_root,
                "started_at": started_at,
                "demo": request.demo,
            },
            daemon=True,
        )
        thread.start()
        return JSONResponse({"run_id": run_id, "run_dir": str(run_dir)})

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str) -> JSONResponse:
        run_dir = _find_run_dir(app.state.storage_root, run_id)
        return JSONResponse(load_run_snapshot(run_dir))

    @app.get("/api/runs/{run_id}/timeline")
    def get_run_timeline(run_id: str) -> JSONResponse:
        run_dir = _find_run_dir(app.state.storage_root, run_id)
        snapshot = load_run_snapshot(run_dir)
        return JSONResponse(
            {
                "timeline": snapshot.get("timeline", []),
                "active_event": snapshot.get("active_event", {}),
            }
        )

    @app.get("/api/runs/{run_id}/report")
    def get_run_report(run_id: str) -> JSONResponse:
        run_dir = _find_run_dir(app.state.storage_root, run_id)
        return JSONResponse({"report_md": read_text_file(run_dir / "report.md")})

    return app


def _run_in_background(
    *,
    challenge,
    config,
    run_id: str,
    run_dir: Path,
    launch_root: Path,
    started_at: str,
    demo: bool,
) -> None:
    observer = LiveRunObserver(run_dir, started_at)
    initial_state = create_initial_state(challenge)
    initial_state.runtime.run_id = run_id
    initial_state.runtime.run_dir = str(run_dir)
    initial_state.runtime.artifacts_dir = str(run_dir / "artifacts")
    initial_state.runtime.http_proxy = config.http_proxy
    initial_state.runtime.insecure_tls = config.insecure_tls
    try:
        result = execute_agent_run(
            challenge=challenge,
            config=config,
            output_root=launch_root,
            run_id=run_id,
            demo=demo,
            event_callback=observer,
        )
        finished_at = iso_now()
        write_live_state(
            result.run_dir,
            result.state,
            status="completed",
            started_at=started_at,
            updated_at=finished_at,
            finished_at=finished_at,
            active_event={
                "kind": "completed",
                "title": "报告已生成",
                "summary": "本次运行的中文报告、时间线和产物已经落盘。",
            },
            final_output=result.final_output,
        )
    except Exception as exc:
        finished_at = iso_now()
        failed_state = observer.last_state or initial_state
        localized_error = localize_runtime_error(str(exc))
        write_live_state(
            run_dir,
            failed_state,
            status="failed",
            started_at=started_at,
            updated_at=finished_at,
            finished_at=finished_at,
            active_event={
                "kind": "failed",
                "title": "运行异常",
                "summary": "后台运行中断，请查看错误信息。",
            },
            error=localized_error,
        )


def _find_run_dir(storage_root: Path, run_id: str) -> Path:
    for run_dir in collect_run_dirs(storage_root):
        if run_dir.name == run_id:
            return run_dir
    raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the local CTF agent demo UI.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--output-root", default=str(DEFAULT_STORAGE_ROOT))
    parser.add_argument("--launch-root", default=str(DEFAULT_LAUNCH_ROOT))
    args = parser.parse_args(argv)

    import uvicorn

    uvicorn.run(
        create_app(storage_root=args.output_root, launch_root=args.launch_root),
        host=args.host,
        port=args.port,
    )
    return 0


app = create_app()


if __name__ == "__main__":
    raise SystemExit(main())
