from __future__ import annotations

from pathlib import Path

from agent_app.runtime.state import AgentState, ArtifactRecord, ToolResult


def read_artifact(tool_input: dict[str, object], state: AgentState) -> ToolResult:
    artifact_id = str(tool_input.get("artifact_id") or "").strip()
    artifact_path = str(tool_input.get("path") or "").strip()
    max_chars = max(200, min(int(tool_input.get("max_chars", 12000)), 20000))
    offset = max(0, int(tool_input.get("offset", 0)))

    artifact = _resolve_artifact(state, artifact_id=artifact_id, artifact_path=artifact_path)
    if artifact is None:
        lookup = artifact_id or artifact_path or "<missing>"
        return ToolResult(
            ok=False,
            tool="read_artifact",
            summary=f"Artifact not found: {lookup}",
            execution_time_ms=0,
            data={},
            artifacts=[],
            session_updates={},
            progress_signal=False,
            error={"code": "artifact_not_found", "summary": f"Artifact not found: {lookup}", "recoverable": True},
        )

    path = Path(artifact.path)
    if not path.exists():
        return ToolResult(
            ok=False,
            tool="read_artifact",
            summary=f"Artifact path no longer exists: {artifact.path}",
            execution_time_ms=0,
            data={},
            artifacts=[],
            session_updates={},
            progress_signal=False,
            error={
                "code": "artifact_missing_on_disk",
                "summary": f"Artifact path no longer exists: {artifact.path}",
                "recoverable": True,
            },
        )

    content = path.read_bytes()
    mime_type = artifact.mime_type or "application/octet-stream"
    if _is_text_artifact(artifact, content):
        text = content.decode("utf-8", errors="replace")
        excerpt = text[offset:offset + max_chars]
        total_chars = len(text)
        truncated = offset + len(excerpt) < total_chars
        summary = f"Read artifact {artifact.id} ({total_chars} chars)"
        if truncated:
            summary += f" from offset {offset}"
        return ToolResult(
            ok=True,
            tool="read_artifact",
            summary=summary,
            execution_time_ms=0,
            data={
                "artifact_id": artifact.id,
                "path": artifact.path,
                "mime_type": mime_type,
                "size_bytes": artifact.size_bytes or len(content),
                "offset": offset,
                "total_chars": total_chars,
                "truncated": truncated,
                "text": excerpt,
                "summary": artifact.summary,
                "source_tool": artifact.source_tool,
            },
            artifacts=[],
            session_updates={},
            progress_signal=bool(excerpt.strip()),
            error=None,
        )

    byte_excerpt = content[offset:offset + min(max_chars, 4096)]
    hex_preview = byte_excerpt.hex()
    return ToolResult(
        ok=True,
        tool="read_artifact",
        summary=f"Read binary artifact {artifact.id} ({len(content)} bytes)",
        execution_time_ms=0,
        data={
            "artifact_id": artifact.id,
            "path": artifact.path,
            "mime_type": mime_type,
            "size_bytes": artifact.size_bytes or len(content),
            "offset": offset,
            "truncated": offset + len(byte_excerpt) < len(content),
            "hex_preview": hex_preview,
            "summary": artifact.summary,
            "source_tool": artifact.source_tool,
        },
        artifacts=[],
        session_updates={},
        progress_signal=bool(byte_excerpt),
        error=None,
    )


def _resolve_artifact(
    state: AgentState,
    *,
    artifact_id: str,
    artifact_path: str,
) -> ArtifactRecord | None:
    for artifact in reversed(state.artifacts):
        if artifact_id and artifact.id == artifact_id:
            return artifact
        if artifact_path and artifact.path == artifact_path:
            return artifact
    return None


def _is_text_artifact(artifact: ArtifactRecord, content: bytes) -> bool:
    mime_type = (artifact.mime_type or "").lower()
    if mime_type.startswith("text/"):
        return True
    if mime_type in {"application/json", "application/javascript", "application/xml"}:
        return True
    path = artifact.path.lower()
    if path.endswith((".txt", ".html", ".htm", ".json", ".js", ".xml", ".md", ".log")):
        return True

    sample = content[:512]
    return b"\x00" not in sample
