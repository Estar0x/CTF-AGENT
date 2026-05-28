from __future__ import annotations

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

_LLM_REQUIRED_KEYS = ("LLM_API_KEY", "LLM_MODEL_ID", "LLM_BASE_URL")


def load_project_env(*, override: bool = False) -> None:
    for candidate in _candidate_env_paths():
        if not candidate.is_file():
            continue
        _load_env_file(candidate, override=override)


def missing_llm_env_keys() -> list[str]:
    load_project_env()
    return [key for key in _LLM_REQUIRED_KEYS if not os.getenv(key)]


def localize_runtime_error(message: str) -> str:
    normalized = (message or "").strip()
    if normalized == "LLM_API_KEY is not set":
        return (
            "未检测到 `LLM_API_KEY`。请在启动 UI/Agent 前导出该环境变量，"
            "或在项目根目录创建 `.env` 文件。"
        )
    if normalized == "LLM_MODEL_ID is not set":
        return (
            "未检测到 `LLM_MODEL_ID`。请在环境变量或项目根目录 `.env` 中配置模型名。"
        )
    if normalized == "LLM_BASE_URL is not set":
        return (
            "未检测到 `LLM_BASE_URL`。请在环境变量或项目根目录 `.env` 中配置接口地址。"
        )
    return normalized


def build_llm_env_help_text() -> str:
    return (
        "未完成大模型配置。请在项目根目录创建 `.env`，至少包含："
        " `LLM_API_KEY=...`、`LLM_MODEL_ID=deepseek-reasoner`、"
        " `LLM_BASE_URL=https://api.deepseek.com`。"
    )


def _candidate_env_paths() -> list[Path]:
    seen: set[Path] = set()
    candidates = [
        PROJECT_ROOT / ".env",
        Path.cwd() / ".env",
    ]
    resolved: list[Path] = []
    for path in candidates:
        real = path.resolve()
        if real in seen:
            continue
        seen.add(real)
        resolved.append(real)
    return resolved


def _load_env_file(path: Path, *, override: bool) -> None:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return

    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        value = _strip_quotes(value.strip())
        if override or key not in os.environ:
            os.environ[key] = value


def _strip_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value
