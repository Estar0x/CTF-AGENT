from __future__ import annotations

from dataclasses import asdict

from agent_app.runtime.state import Hypothesis, PlanningState, TodoItem


def make_todo(item_id: str, content: str) -> TodoItem:
    return TodoItem(id=item_id, content=content)


def make_hypothesis(hypothesis_id: str, statement: str) -> Hypothesis:
    return Hypothesis(id=hypothesis_id, statement=statement)


def planning_snapshot(planning: PlanningState) -> dict[str, object]:
    return {
        "phase": planning.phase,
        "challenge_type_guess": planning.challenge_type_guess,
        "todos": [asdict(item) for item in planning.todos],
        "hypotheses": [asdict(item) for item in planning.hypotheses],
        "next_action_hint": planning.next_action_hint,
    }
