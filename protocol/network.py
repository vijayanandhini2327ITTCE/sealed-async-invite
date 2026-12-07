"""Opportunistic network simulator.

Messages are queued with a delivery time.  The queue can be perturbed to model
a real asynchronous network:

    * ``delay``      — every message takes a random extra latency
    * ``reorder``    — delivery order is shuffled within a window
    * ``drop``       — a fraction of messages are lost (retransmit manually)

The simulator is deterministic when given a seed, which makes the demo
reproducible.
"""

from __future__ import annotations

import heapq
import random
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .models import Envelope


@dataclass(order=True)
class _Queued:
    deliver_at: float
    seq: int
    envelope: Envelope = field(compare=False)


class Network:
    def __init__(self, seed: int | None = None):
        self._rng = random.Random(seed)
        self._queue: list[_Queued] = []
        self._seq = 0
        self.delay_range: tuple[float, float] = (0.0, 0.0)
        self.reorder_window: float = 0.0
        self.drop_rate: float = 0.0
        self.delivered: list[dict[str, Any]] = []
        self.dropped: list[Envelope] = []

    # ------------------------------------------------------------------ #
    # Configuration
    # ------------------------------------------------------------------ #

    def set_chaos(self, delay: float, reorder: float, drop: float) -> None:
        self.delay_range = (0.0, max(0.0, delay))
        self.reorder_window = max(0.0, reorder)
        self.drop_rate = min(1.0, max(0.0, drop))

    # ------------------------------------------------------------------ #
    # Sending
    # ------------------------------------------------------------------ #

    def send(self, envelope: Envelope) -> bool:
        """Queue an envelope.  Returns False when the network dropped it."""
        if self.drop_rate and self._rng.random() < self.drop_rate:
            self.dropped.append(envelope)
            return False
        latency = self._rng.uniform(*self.delay_range)
        if self.reorder_window:
            latency += self._rng.uniform(0.0, self.reorder_window)
        self._seq += 1
        heapq.heappush(
            self._queue,
            _Queued(deliver_at=time.time() + latency, seq=self._seq, envelope=envelope),
        )
        return True

    # ------------------------------------------------------------------ #
    # Delivering
    # ------------------------------------------------------------------ #

    def pending(self) -> int:
        return len(self._queue)

    def drain(
        self,
        handler: Callable[[Envelope], tuple[bool, str]],
        force: bool = True,
    ) -> list[dict[str, Any]]:
        """Deliver everything that is due (or everything, when ``force``)."""
        now = time.time()
        results: list[dict[str, Any]] = []
        while self._queue and (force or self._queue[0].deliver_at <= now):
            item = heapq.heappop(self._queue)
            ok, reason = handler(item.envelope)
            record = {
                "msg_id": item.envelope.msg_id,
                "msg_type": item.envelope.msg_type,
                "sender": item.envelope.sender,
                "recipient": item.envelope.recipient,
                "ok": ok,
                "reason": reason,
                "at": time.time(),
            }
            self.delivered.append(record)
            results.append(record)
        return results

    def clear(self) -> None:
        self._queue.clear()
        self.delivered.clear()
        self.dropped.clear()
