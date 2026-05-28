from __future__ import annotations

from agent_app.runtime.state import AgentState, RunConfig, flag_candidates_from_text


def mark_transition(state: AgentState, reason: str) -> None:
    state.runtime.transition_reason = reason


def note_error(state: AgentState, code: str | None, summary: str | None) -> None:
    state.runtime.last_error_code = code
    state.runtime.last_error_summary = summary


def note_progress(state: AgentState, progress_signal: bool) -> None:
    if progress_signal:
        state.runtime.consecutive_no_progress = 0
    else:
        state.runtime.consecutive_no_progress += 1


def mark_completed(state: AgentState, output_text: str) -> None:
    candidates = flag_candidates_from_text(output_text)
    if candidates:
        state.runtime.flag_candidates = list(dict.fromkeys([*state.runtime.flag_candidates, *candidates]))
        state.runtime.verified_flag = candidates[0]
        state.runtime.stop_reason = "flag_verified"
        mark_transition(state, "flag_verified")
        return

    state.runtime.stop_reason = "completed"
    state.runtime.transition_reason = None


def mark_flag_captured_from_state(state: AgentState) -> None:
    if state.runtime.verified_flag:
        state.runtime.stop_reason = "flag_verified"
        mark_transition(state, "flag_verified")
        return

    if state.runtime.flag_candidates:
        state.runtime.verified_flag = state.runtime.flag_candidates[0]
        state.runtime.stop_reason = "flag_captured"
        mark_transition(state, "flag_captured")


def should_stop_after_tool_batch(state: AgentState, config: RunConfig) -> bool:
    if state.planning.phase == "done" and (state.runtime.verified_flag or state.runtime.flag_candidates):
        mark_flag_captured_from_state(state)
        return True

    if state.runtime.stop_reason == "budget_exhausted":
        mark_transition(state, "budget_exhausted")
        return True

    if state.runtime.consecutive_no_progress >= config.max_consecutive_no_progress:
        state.runtime.stop_reason = "no_progress"
        mark_transition(state, "no_progress")
        return True

    return False
