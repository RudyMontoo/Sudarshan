"""The parts of a worker process every part needs (P1-11d, generalised from P1-9d).

`services/twin/src/sudarshan_twin/worker_main.py` worked out what a Sudarshan worker
process is: a loop in the main thread, a health server in a daemon thread whose
`/healthz` reports *the loop* rather than the thread, SIGTERM/SIGINT checked **between**
iterations, and an idle wait that a signal interrupts at once. P1-11d needs the same
three things twice more, so they live here instead of being copied.

What stays in each part: the loop body. The twin drains a Postgres queue, these two
drain Kafka topics, and nothing is gained by pretending those are the same shape.
"""

from __future__ import annotations

import logging
import signal
import threading
import time
from collections.abc import Callable
from types import FrameType

import uvicorn
from fastapi import FastAPI

__all__ = [
    "HEALTH_PORT",
    "STOP_SIGNALS",
    "Heartbeat",
    "install_signal_handlers",
    "serve_health",
]

logger = logging.getLogger(__name__)

HEALTH_PORT = 8000
STOP_SIGNALS: tuple[signal.Signals, ...] = (signal.SIGTERM, signal.SIGINT)


class Heartbeat:
    """When the loop last made progress.

    Monotonic on purpose: a wall clock that steps backwards (NTP, a laptop waking up)
    would make a healthy worker look stalled, or worse, a stalled one look healthy.
    """

    def __init__(
        self,
        *,
        budget_seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._budget = budget_seconds
        self._clock = clock
        # Starts unset, not "now": a process that came up and never completed a pass —
        # a bad DSN, a store that hangs on connect, an unreachable broker — is not
        # alive.
        self._last: float | None = None

    def beat(self) -> None:
        self._last = self._clock()

    def age(self) -> float:
        """Seconds since the last beat; `inf` before the first one."""
        if self._last is None:
            return float("inf")
        return self._clock() - self._last

    def is_alive(self) -> bool:
        return self.age() <= self._budget


def serve_health(
    app: FastAPI, *, port: int = HEALTH_PORT, name: str
) -> threading.Thread:
    """Run a health app in a daemon thread, leaving the main thread to the loop.

    Daemon, so a stopped loop cannot be kept alive by its own healthcheck server: once
    `main` returns, the process exits.
    """
    server = uvicorn.Server(
        uvicorn.Config(app, host="0.0.0.0", port=port, log_level="warning")  # noqa: S104
    )
    thread = threading.Thread(target=server.run, name=f"{name}-health", daemon=True)
    thread.start()
    return thread


def install_signal_handlers(
    stop_event: threading.Event, *, what: str = "the current item"
) -> dict[signal.Signals, Callable[[int, FrameType | None], None] | int | None]:
    """SIGTERM/SIGINT → set the stop event. Returns the handlers they replaced."""
    previous: dict[
        signal.Signals, Callable[[int, FrameType | None], None] | int | None
    ] = {}

    def handle(number: int, frame: FrameType | None) -> None:
        logger.info("received %s; finishing %s", signal.Signals(number).name, what)
        stop_event.set()

    for number in STOP_SIGNALS:
        previous[number] = signal.getsignal(number)
        signal.signal(number, handle)
    return previous
