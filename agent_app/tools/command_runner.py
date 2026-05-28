from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from time import perf_counter
from typing import Sequence


class CommandExecutionError(RuntimeError):
    """Raised when an external command cannot be launched."""


@dataclass(slots=True)
class CommandArtifact:
    name: str
    content: bytes
    mime_type: str = "text/plain"


@dataclass(slots=True)
class CommandResult:
    command: list[str]
    returncode: int | None
    stdout: str
    stderr: str
    execution_time_ms: int
    timed_out: bool
    truncated: bool
    env_overrides: dict[str, str]
    artifacts: list[CommandArtifact] = field(default_factory=list)


def run_command(
    command: Sequence[str],
    *,
    timeout_s: int | float = 60,
    proxy: str | None = None,
    extra_env: dict[str, str] | None = None,
    non_interactive_args: Sequence[str] = (),
    max_output_bytes: int = 32768,
    cwd: str | Path | None = None,
    stdin_text: str | None = None,
) -> CommandResult:
    if not command:
        raise ValueError("command must not be empty")

    final_command = [*command, *non_interactive_args]
    env = os.environ.copy()
    env_overrides: dict[str, str] = {}

    if proxy:
        env_overrides.update(
            {
                "HTTP_PROXY": proxy,
                "HTTPS_PROXY": proxy,
                "http_proxy": proxy,
                "https_proxy": proxy,
            }
        )

    if extra_env:
        env_overrides.update({key: str(value) for key, value in extra_env.items()})

    env.update(env_overrides)
    started = perf_counter()

    try:
        completed = subprocess.run(
            final_command,
            input=stdin_text.encode("utf-8") if stdin_text is not None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout_s,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            check=False,
        )
        stdout_bytes = completed.stdout or b""
        stderr_bytes = completed.stderr or b""
        returncode = completed.returncode
        timed_out = False
    except subprocess.TimeoutExpired as error:
        stdout_bytes = error.stdout or b""
        stderr_bytes = error.stderr or b""
        returncode = None
        timed_out = True
    except FileNotFoundError as error:
        raise CommandExecutionError(f"command not found: {final_command[0]}") from error

    execution_time_ms = max(int((perf_counter() - started) * 1000), 0)
    truncated_stdout, stdout = _truncate_output(stdout_bytes, max_output_bytes)
    truncated_stderr, stderr = _truncate_output(stderr_bytes, max_output_bytes)
    truncated = truncated_stdout or truncated_stderr

    artifacts: list[CommandArtifact] = []
    if stdout_bytes:
        artifacts.append(CommandArtifact(name="stdout.txt", content=stdout_bytes))
    if stderr_bytes:
        artifacts.append(CommandArtifact(name="stderr.txt", content=stderr_bytes))

    return CommandResult(
        command=final_command,
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
        execution_time_ms=execution_time_ms,
        timed_out=timed_out,
        truncated=truncated,
        env_overrides=env_overrides,
        artifacts=artifacts,
    )


def _truncate_output(payload: bytes, max_output_bytes: int) -> tuple[bool, str]:
    if len(payload) <= max_output_bytes:
        return False, payload.decode("utf-8", errors="replace")

    preview = payload[:max_output_bytes].decode("utf-8", errors="replace")
    return True, f"{preview}\n...[truncated]"
