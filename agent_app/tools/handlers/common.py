from __future__ import annotations

import hashlib
import mimetypes
import re
import uuid
from pathlib import Path

from agent_app.runtime.state import AgentState


def ensure_artifacts_dir(state: AgentState) -> Path:
    path = Path(state.runtime.artifacts_dir or "outputs/runs/local/artifacts")
    path.mkdir(parents=True, exist_ok=True)
    return path


def save_artifact(
    state: AgentState,
    *,
    source_tool: str,
    content: bytes,
    suggested_name: str,
    mime_type: str | None = None,
    summary: str = "",
    kind: str = "artifact",
) -> dict[str, object]:
    artifacts_dir = ensure_artifacts_dir(state)
    safe_name = sanitize_filename(suggested_name)
    artifact_id = uuid.uuid4().hex[:12]
    filename = f"{artifact_id}-{safe_name}"
    path = artifacts_dir / filename
    path.write_bytes(content)
    detected_mime = mime_type or mimetypes.guess_type(filename)[0] or "application/octet-stream"
    return {
        "id": artifact_id,
        "kind": kind,
        "path": str(path),
        "mime_type": detected_mime,
        "size_bytes": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
        "source_tool": source_tool,
        "summary": summary or filename,
    }


def sanitize_filename(name: str) -> str:
    candidate = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-")
    return candidate or "artifact.bin"
