from __future__ import annotations

from typing import Any

from agent_app.runtime.state import Message


def compact_messages(messages: list[Message], *, tail_turns: int) -> tuple[list[Message], list[Message]]:
    tail_limit = max(tail_turns * 2, 1)
    if len(messages) <= tail_limit:
        return [], list(messages)

    older_messages = messages[:-tail_limit]
    summary_lines = ["Earlier conversation summary:"]
    for message in older_messages:
        summary_lines.append(f"- {message.get('role', 'unknown')}: {_content_to_text(message.get('content'))}")

    summary_message: Message = {
        "role": "system",
        "content": "\n".join(summary_lines),
    }
    return [summary_message], list(messages[-tail_limit:])


def _content_to_text(content: Any) -> str:
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict):
                parts.append(str(item.get("content", "")))
            else:
                parts.append(str(item))
        return " | ".join(parts)
    return str(content)
