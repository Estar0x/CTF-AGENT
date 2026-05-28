from __future__ import annotations

from agent_app.runtime.state import Hypothesis, PlanningState, TodoItem


def add_todo(planning: PlanningState, item: TodoItem) -> None:
    planning.todos.append(item)


def mark_todo_status(planning: PlanningState, todo_id: str, status: str) -> bool:
    for item in planning.todos:
        if item.id == todo_id:
            item.status = status  # type: ignore[assignment]
            return True
    return False


def add_hypothesis(planning: PlanningState, hypothesis: Hypothesis) -> None:
    planning.hypotheses.append(hypothesis)


def upsert_hypothesis(
    planning: PlanningState,
    *,
    hypothesis_id: str,
    statement: str,
    status: str = "active",
    evidence_ids: list[str] | None = None,
) -> Hypothesis:
    merged_evidence_ids = list(dict.fromkeys(evidence_ids or []))
    for item in planning.hypotheses:
        if item.id == hypothesis_id:
            item.statement = statement
            item.status = status  # type: ignore[assignment]
            item.evidence_ids = list(dict.fromkeys([*item.evidence_ids, *merged_evidence_ids]))
            return item

    hypothesis = Hypothesis(
        id=hypothesis_id,
        statement=statement,
        status=status,  # type: ignore[arg-type]
        evidence_ids=merged_evidence_ids,
    )
    planning.hypotheses.append(hypothesis)
    return hypothesis


def mark_hypothesis_status(planning: PlanningState, hypothesis_id: str, status: str) -> bool:
    for item in planning.hypotheses:
        if item.id == hypothesis_id:
            item.status = status  # type: ignore[assignment]
            return True
    return False
