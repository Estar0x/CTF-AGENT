from __future__ import annotations

from collections.abc import Callable
from time import sleep
from typing import TypeVar

T = TypeVar("T")


def retry_sync(
    operation: Callable[[], T],
    *,
    attempts: int = 3,
    delay_seconds: float = 0.0,
    retriable: tuple[type[BaseException], ...] = (TimeoutError, ConnectionError),
    delay_strategy: Callable[[int], float] | None = None,
) -> T:
    if attempts < 1:
        raise ValueError("attempts must be at least 1")

    last_error: BaseException | None = None
    for index in range(attempts):
        try:
            return operation()
        except retriable as error:
            last_error = error
            if index == attempts - 1:
                raise
            delay = delay_strategy(index + 1) if delay_strategy is not None else delay_seconds
            if delay > 0:
                sleep(delay)

    if last_error is None:
        raise RuntimeError("retry_sync exited without running the operation")
    raise last_error


def exponential_backoff_delay(attempt_index: int, *, base_seconds: float = 1.0) -> float:
    return base_seconds * (2 ** max(attempt_index - 1, 0))
