from __future__ import annotations

from collections.abc import Mapping

from agent_app.runtime.state import SessionState


def merge_cookie_jar(existing: Mapping[str, str], updates: Mapping[str, str]) -> dict[str, str]:
    merged = dict(existing)
    for key, value in updates.items():
        if value is None:
            continue
        merged[str(key)] = str(value)
    return merged


def merge_headers(default_headers: Mapping[str, str], request_headers: Mapping[str, str] | None) -> dict[str, str]:
    merged = dict(default_headers)
    if request_headers:
        for key, value in request_headers.items():
            merged[str(key)] = str(value)
    return merged


def apply_session_updates(session: SessionState, updates: Mapping[str, object] | None) -> None:
    if not updates:
        return

    cookie_updates = updates.get("cookie_jar")
    if isinstance(cookie_updates, Mapping):
        session.cookie_jar = merge_cookie_jar(session.cookie_jar, cookie_updates)
        session.last_set_cookie_keys = [str(key) for key in cookie_updates.keys()]

    header_updates = updates.get("default_headers")
    if isinstance(header_updates, Mapping):
        session.default_headers = merge_headers(session.default_headers, header_updates)

    csrf_updates = updates.get("csrf_tokens")
    if isinstance(csrf_updates, Mapping):
        session.csrf_tokens = merge_cookie_jar(session.csrf_tokens, csrf_updates)

    auth_state = updates.get("auth_state")
    if auth_state is not None:
        session.auth_state = str(auth_state)
