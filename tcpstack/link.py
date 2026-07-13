"""An unreliable in-memory link, for driving two connections against each other.

This is the adversary. It drops segments, reorders them, and duplicates them --
everything a real network does to make "reliable delivery" the endpoints'
problem. If two Connections can move bytes across this correctly, they have
actually implemented TCP's reliability, not leaned on the channel for it.

It is deterministic given a seed, so a failure can be replayed exactly.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field


@dataclass
class Link:
    drop: float = 0.0            # probability a segment is dropped
    duplicate: float = 0.0       # probability a delivered segment is also duplicated
    reorder: float = 0.0         # probability a segment is delayed behind the next
    rng: random.Random = field(default_factory=random.Random)

    a_to_b: list = field(default_factory=list)
    b_to_a: list = field(default_factory=list)
    delayed: dict = field(default_factory=lambda: {"a": [], "b": []})

    dropped: int = 0
    duplicated: int = 0
    reordered: int = 0

    def send(self, who: str, seg) -> None:
        queue = self.a_to_b if who == "a" else self.b_to_a

        if self.rng.random() < self.drop:
            self.dropped += 1
            return

        if self.rng.random() < self.reorder:
            # Hold this one back; it will be released after the next segment.
            self.delayed[who].append(seg)
            self.reordered += 1
            return

        # Release anything that was held back before this segment.
        while self.delayed[who]:
            queue.append(self.delayed[who].pop(0))

        queue.append(seg)
        if self.rng.random() < self.duplicate:
            queue.append(seg)
            self.duplicated += 1

    def deliver_to_b(self):
        return self._drain("a", self.a_to_b)

    def deliver_to_a(self):
        return self._drain("b", self.b_to_a)

    def _drain(self, who: str, queue: list):
        # Flush any still-delayed segments at the end of a burst.
        while self.delayed[who]:
            queue.append(self.delayed[who].pop(0))
        out, queue[:] = list(queue), []
        return out

    def idle(self) -> bool:
        return not (self.a_to_b or self.b_to_a
                    or self.delayed["a"] or self.delayed["b"])
